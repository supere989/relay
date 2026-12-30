"""Bounded IMAP replay on a disposable pre-write recovery copy."""

import imaplib
import re
from dataclasses import dataclass
from datetime import datetime


MAX_MESSAGES = 32
MAX_MESSAGE_BYTES = 1024 * 1024
MAX_UID_ADVANCE = 32
MAILBOX_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,63}\Z")
FLAG = re.compile(rb"(?:\\[A-Za-z]+|[A-Za-z0-9_.$+!-]+)\Z")
GAP_MESSAGE = b"Subject: Isolated rollback UID gap\r\n\r\nTemporary recovery placeholder.\r\n"


class ReconciliationError(ValueError):
    """Replay was refused or failed on an unpublished recovery copy."""


@dataclass(frozen=True)
class Message:
    uid: int
    flags: tuple[bytes, ...]
    internaldate: datetime
    payload: bytes


@dataclass(frozen=True)
class Mailbox:
    uidvalidity: int
    uidnext: int
    messages: tuple[Message, ...]


@dataclass(frozen=True)
class Replay:
    append: tuple[Message, ...]
    gaps: tuple[int, ...]
    expunge: tuple[int, ...]
    flags: tuple[Message, ...]


def _name(folder):
    if not MAILBOX_NAME.fullmatch(folder):
        raise ReconciliationError("The rehearsal only accepts bounded simple mailbox names")
    return folder


def mailbox_names(client):
    status, rows = client.list()
    if status != "OK" or not rows or len(rows) > 16:
        raise ReconciliationError("Mailbox inventory could not be read within its bound")
    names = []
    for row in rows:
        if not isinstance(row, bytes):
            raise ReconciliationError("Unsupported mailbox inventory entry")
        match = re.fullmatch(rb'\(([^)]*)\) (?:"[^"]+"|NIL) (?:"([^"]+)"|([^ ]+))', row)
        if not match or rb"\NOSELECT" in match[1].upper().split():
            raise ReconciliationError("Unsupported mailbox inventory entry")
        try:
            names.append(_name((match[2] or match[3]).decode("ascii")))
        except UnicodeError as exc:
            raise ReconciliationError("Unsupported mailbox inventory encoding") from exc
    if len(set(names)) != len(names) or "INBOX" not in names:
        raise ReconciliationError("Duplicate or missing mailbox inventory entries")
    return tuple(sorted(names))


def snapshot(client, folder="INBOX"):
    status, count = client.select(_name(folder), readonly=True)
    if status != "OK" or len(count) != 1 or not (count[0] or b"").isdigit():
        raise ReconciliationError("Mailbox selection failed")
    count = int(count[0])
    if count > MAX_MESSAGES:
        raise ReconciliationError("Fixture message count exceeds its bound")
    properties = []
    for key in ("UIDVALIDITY", "UIDNEXT"):
        _, rows = client.response(key)
        if len(rows) != 1 or not (rows[0] or b"").isdigit():
            raise ReconciliationError("Missing mailbox UID metadata")
        properties.append(int(rows[0]))
    messages = []
    for index in range(1, count + 1):
        status, rows = client.fetch(str(index), "(UID FLAGS INTERNALDATE BODY.PEEK[])")
        literals = [row for row in rows if isinstance(row, tuple)]
        if status != "OK" or len(literals) != 1:
            raise ReconciliationError("Fixture message could not be read exactly once")
        metadata, payload = literals[0]
        uid = re.search(rb"\bUID (\d+)\b", metadata)
        date = re.search(rb'\bINTERNALDATE "([^"]+)"', metadata)
        if not uid or not date or len(payload) > MAX_MESSAGE_BYTES:
            raise ReconciliationError("Fixture message violates the fetch contract")
        flags = tuple(sorted(flag for flag in imaplib.ParseFlags(metadata) if flag.upper() != rb"\RECENT"))
        timestamp = datetime.strptime(date[1].decode("ascii").lstrip(), "%d-%b-%Y %H:%M:%S %z")
        messages.append(Message(int(uid[1]), flags, timestamp, payload))
    return Mailbox(*properties, tuple(messages))


def snapshot_account(client):
    return {folder: snapshot(client, folder) for folder in mailbox_names(client)}


def _uids(box):
    uids = [message.uid for message in box.messages]
    if (
        not 1 <= box.uidvalidity < 2**32
        or not 1 <= box.uidnext < 2**32
        or uids != sorted(set(uids))
        or any(not 1 <= uid < box.uidnext for uid in uids)
        or len(uids) > MAX_MESSAGES
    ):
        raise ReconciliationError("Invalid or unbounded mailbox UID sequence")
    return {message.uid: message for message in box.messages}


def _flags(row):
    if any(not FLAG.fullmatch(flag) or flag.upper() == rb"\RECENT" for flag in row.flags):
        raise ReconciliationError("Unsupported persistent flags")
    return "(" + " ".join(flag.decode("ascii") for flag in row.flags) + ")"


def plan_replay(baseline, candidate, recovery):
    if recovery != baseline:
        raise ReconciliationError("Recovery mailbox differs from the pre-write baseline")
    if candidate.uidvalidity != baseline.uidvalidity:
        raise ReconciliationError("Candidate mailbox has a different UIDVALIDITY")
    if not 0 <= candidate.uidnext - baseline.uidnext <= MAX_UID_ADVANCE:
        raise ReconciliationError("Candidate UID allocation is outside the rehearsal bound")
    old, new = _uids(baseline), _uids(candidate)
    append = []
    flag_changes = []
    for uid, row in new.items():
        _flags(row)
        if uid in old:
            if (row.internaldate, row.payload) != (old[uid].internaldate, old[uid].payload):
                raise ReconciliationError("Retained message date or payload changed")
            if row.flags != old[uid].flags:
                flag_changes.append(row)
        elif uid < baseline.uidnext:
            raise ReconciliationError("Candidate reused a previously allocated UID")
        elif (
            row.internaldate.utcoffset() is None
            or len(row.payload) > MAX_MESSAGE_BYTES
            or re.search(rb"(?<!\r)\n|\r(?!\n)", row.payload)
        ):
            raise ReconciliationError("Replaying the message would change its date or bytes")
        else:
            append.append(row)
    return Replay(
        tuple(append),
        tuple(uid for uid in range(baseline.uidnext, candidate.uidnext) if uid not in new),
        tuple(uid for uid in old if uid not in new),
        tuple(flag_changes),
    )


def _ok(result, operation):
    if result[0] != "OK":
        raise ReconciliationError(f"Recovery {operation} failed")


def _select_write(client, folder, expected):
    if snapshot(client, folder) != expected:
        raise ReconciliationError("Recovery mailbox changed after preflight")
    _ok(client.select(folder), "read-write SELECT")


def _append(client, folder, row, validity):
    client.response("APPENDUID")
    _ok(client.append(folder, _flags(row), row.internaldate, row.payload), "APPEND")
    expected = f"{validity} {row.uid}".encode("ascii")
    if client.response("APPENDUID")[1] != [expected]:
        raise ReconciliationError("Recovery failed to acknowledge the expected UID")


def _apply(client, folder, baseline, candidate, plan, counters):
    _select_write(client, folder, baseline)
    row_by_uid = {row.uid: row for row in plan.append}
    for uid in sorted(set(row_by_uid) | set(plan.gaps)):
        row = row_by_uid.get(uid)
        if row is None:
            _append(client, folder, Message(uid, (rb"\Deleted",), None, GAP_MESSAGE), baseline.uidvalidity)
            counters["consumed_uid_gaps"] += 1
        else:
            _append(client, folder, row, baseline.uidvalidity)
            counters["reconciled_messages"] += 1
    for row in plan.flags:
        _ok(client.uid("STORE", str(row.uid), "FLAGS.SILENT", _flags(row)), "flag change")
        counters["changed_retained_flags"] += 1
    if plan.expunge:
        uids = ",".join(map(str, plan.expunge))
        _ok(client.uid("STORE", uids, "+FLAGS.SILENT", r"(\Deleted)"), "delete flag")
    expunge = (*plan.expunge, *plan.gaps)
    if expunge:
        _ok(client.uid("EXPUNGE", ",".join(map(str, expunge))), "targeted UID EXPUNGE")
        counters["removed_baseline_messages"] += len(plan.expunge)
    if snapshot(client, folder) != candidate:
        raise ReconciliationError("Recovery readback differs from the candidate")
    counters["verified_mailboxes"] += 1


def reconcile_store(baseline, candidate, recovery_login, counters):
    """Plan every account before mutating a disconnected recovery copy.

    Any failure invalidates the entire recovery copy. Reuse the immutable
    pre-write snapshot to build another copy instead of resuming writes.
    """
    counters.update(
        accounts=0, mailboxes=0, verified_mailboxes=0, accepted_after_cutover=0,
        reconciled_messages=0, consumed_uid_gaps=0, changed_retained_flags=0,
        removed_baseline_messages=0, failed=0, phase="preflight",
    )
    try:
        if baseline.keys() != candidate.keys() or not 1 <= len(baseline) <= 4:
            raise ReconciliationError("Mailbox accounts changed or exceed their bound")
        plans = {}
        for account, folders in baseline.items():
            with recovery_login(account) as client:
                recovery = snapshot_account(client)
                if folders.keys() != recovery.keys() or folders.keys() != candidate[account].keys():
                    raise ReconciliationError("Candidate or recovery mailbox inventory changed")
                status, capabilities = client.capability()
                if status != "OK" or not any(b"UIDPLUS" in row.upper().split() for row in capabilities if row):
                    raise ReconciliationError("Recovery server does not advertise UIDPLUS")
            plans[account] = {
                folder: plan_replay(baseline_box, candidate[account][folder], recovery[folder])
                for folder, baseline_box in folders.items()
            }
        counters["accounts"] = len(plans)
        counters["mailboxes"] = sum(map(len, plans.values()))
        counters["accepted_after_cutover"] = sum(
            len(plan.append) for folders in plans.values() for plan in folders.values()
        )
        counters["phase"] = "replay"
        for account, folders in plans.items():
            with recovery_login(account) as client:
                for folder, plan in folders.items():
                    _apply(client, folder, baseline[account][folder], candidate[account][folder], plan, counters)
        counters["phase"] = "verified"
    except Exception:
        counters["failed"] += 1
        raise
