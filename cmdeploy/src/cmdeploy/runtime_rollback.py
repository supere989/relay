"""Append-only rollback checks for the disconnected EL10 fixture."""

import imaplib
import re
from dataclasses import dataclass
from datetime import datetime


class ReconciliationError(ValueError):
    """A fixture has diverged from the append-only recovery contract."""


@dataclass(frozen=True)
class Message:
    uid: int
    flags: tuple[bytes, ...]
    internaldate: datetime
    payload: bytes


@dataclass(frozen=True)
class Inbox:
    uidvalidity: int
    uidnext: int
    messages: tuple[Message, ...]


def snapshot(client):
    status, count = client.select("INBOX", readonly=True)
    if status != "OK" or len(count) != 1 or not count[0].isdigit():
        raise ReconciliationError("INBOX selection failed")
    count = int(count[0])
    if count > 16:
        raise ReconciliationError("Fixture message count exceeds its bound")
    validity = int(client.response("UIDVALIDITY")[1][0])
    uidnext = int(client.response("UIDNEXT")[1][0])
    messages = []
    for index in range(1, count + 1):
        status, rows = client.fetch(str(index), "(UID FLAGS INTERNALDATE BODY.PEEK[])")
        literals = [row for row in rows if isinstance(row, tuple)]
        if status != "OK" or len(literals) != 1:
            raise ReconciliationError("Fixture message could not be read exactly once")
        metadata, payload = literals[0]
        uid = re.search(rb"\bUID (\d+)\b", metadata)
        date = re.search(rb'\bINTERNALDATE "([^"]+)"', metadata)
        if not uid or not date or len(payload) > 1024 * 1024:
            raise ReconciliationError("Fixture message violates the fetch contract")
        flags = tuple(sorted(flag for flag in imaplib.ParseFlags(metadata) if flag != rb"\Recent"))
        timestamp = datetime.strptime(date[1].decode("ascii").lstrip(), "%d-%b-%Y %H:%M:%S %z")
        messages.append(Message(int(uid[1]), flags, timestamp, payload))
    return Inbox(validity, uidnext, tuple(messages))


def replay_messages(baseline, candidate, recovery):
    if recovery != baseline:
        raise ReconciliationError("Recovery INBOX differs from the pre-write baseline")
    if candidate.uidvalidity != baseline.uidvalidity:
        raise ReconciliationError("Candidate INBOX has a different UIDVALIDITY")
    boundary = len(baseline.messages)
    if candidate.messages[:boundary] != baseline.messages:
        raise ReconciliationError("Retained messages differ in UID, flags, date or bytes")
    new = candidate.messages[boundary:]
    expected_uids = range(baseline.uidnext, baseline.uidnext + len(new))
    if (
        not new
        or candidate.uidnext != expected_uids.stop
        or tuple(row.uid for row in new) != tuple(expected_uids)
    ):
        raise ReconciliationError("Candidate writes do not form a contiguous append sequence")
    for row in new:
        if re.search(rb"(?<!\r)\n|\r(?!\n)", row.payload):
            raise ReconciliationError("Replaying the message would change its line endings")
        if any(flag.upper() in (rb"\DELETED", rb"\RECENT") for flag in row.flags):
            raise ReconciliationError("An accepted message carries a transient or deleted flag")
    return new


def reconcile(baseline, candidate, recovery_client):
    rows = replay_messages(baseline, candidate, snapshot(recovery_client))
    for row in rows:
        flags = "(" + " ".join(flag.decode("ascii") for flag in row.flags) + ")" if row.flags else None
        status, _ = recovery_client.append("INBOX", flags, row.internaldate, row.payload)
        if status != "OK":
            raise ReconciliationError("Legacy IMAP refused a replayed message")
    if snapshot(recovery_client) != candidate:
        raise ReconciliationError("Replayed INBOX differs from the candidate")
    return len(rows)
