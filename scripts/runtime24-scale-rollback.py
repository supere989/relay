#!/usr/bin/env python3
"""Rehearse rollback with the production mailbox counts on synthetic Maildirs."""

import argparse
import hashlib
import imaplib
import json
import os
import pwd
import re
import secrets
import shutil
import socket
import subprocess
import tempfile
import time
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from chatmaild.doveauth import encrypt_password
from cmdeploy.runtime_rollback import mailbox_names

from runtime24_inventory import MIB, SCHEMA_VERSION

ACCOUNTS = tuple(f"rollback{index:02}@synthetic.test" for index in range(37))
MESSAGE_COUNT = 36_640
TOTAL_BYTES = 277_014_532
BIG_SIZES = (1_323_803, 5_035_795)
MAX_FOLDER = 16_103
FETCH_COUNT = 32
FETCH_BYTES = 8 * 1024 * 1024
STAMP = 1797283200
ARCHIVE_DATE = '"16-Dec-2026 12:00:00 +0000"'
ARTIFACTS = Path("/artifacts")
NATIVE = Path("/opt/chatmail-dovecot/2.4.5")
META = "(UID FLAGS INTERNALDATE RFC822.SIZE)"
FLAG = re.compile(rb"(?:\\[A-Za-z]+|[A-Za-z0-9_.$+!-]+)\Z")


class Failure(RuntimeError):
    """A synthetic rehearsal operation failed."""


class LostAppendAcknowledgement(Failure):
    """The append reached the server before the recovery session was lost."""


@dataclass(frozen=True)
class Header:
    flags: tuple[bytes, ...]
    date: bytes
    size: int


@dataclass(frozen=True)
class Box:
    validity: int
    next_uid: int
    headers: dict[int, Header]
    hashes: dict[int, bytes]


@dataclass(frozen=True)
class Bounds:
    folder_messages: int
    message_bytes: int

    @property
    def fetch_bytes(self):
        return max(FETCH_BYTES, self.message_bytes)


def require(condition, reason):
    if not condition:
        raise Failure(reason)


def checked(reply, reason):
    require(reply[0] == "OK", reason)
    return reply[1]


def layout():
    folders = [(account, "INBOX") for account in ACCOUNTS]
    folders += [(ACCOUNTS[0], "Archive"), (ACCOUNTS[1], "Sent")]
    small, extra = divmod(MESSAGE_COUNT - MAX_FOLDER, len(folders) - 1)
    return {
        key: MAX_FOLDER if index == 0 else small + (index <= extra)
        for index, key in enumerate(folders)
    }


def sizes():
    average, extra = divmod(TOTAL_BYTES - sum(BIG_SIZES), MESSAGE_COUNT - len(BIG_SIZES))
    for index in range(MESSAGE_COUNT - len(BIG_SIZES)):
        yield average + (index < extra)
    yield from BIG_SIZES


def fixed_shape():
    lengths = iter(sizes())
    return {key: tuple(next(lengths) for _ in range(count)) for key, count in layout().items()}


def dynamic_shape(inventory, headroom):
    require(inventory.get("schema_version") == SCHEMA_VERSION, "unsupported inventory schema")
    captured = datetime.fromisoformat(inventory["captured_at"])
    age = datetime.now(timezone.utc) - captured
    require(timedelta(0) <= age <= timedelta(hours=8), "inventory is stale or future dated")
    groups = inventory["accounts"]
    summary = inventory["summary"]
    require(
        len(groups) == summary["accounts"] and 1 <= len(groups) <= 512
        and sum(map(len, groups)) == summary["folders"] <= 2048
        and summary["unsupported_entries"] == 0,
        "invalid or unsupported account and Maildir inventory",
    )
    require(0 <= headroom <= 50, "sizing headroom must be between 0 and 50 percent")
    require(headroom > 0 or summary["disappeared_entries"] == 0, "changing directories require sizing headroom")

    def padded(number):
        require(type(number) is int and number >= 0, "inventory counters must be nonnegative integers")
        return (number * (100 + headroom) + 99) // 100

    result = {}
    source_counts = source_bytes = 0
    for index, account in enumerate(groups):
        user = f"rollback{index:03}@synthetic.test"
        for folder_index, folder in enumerate(account or [{"messages": 0, "projected_wire_bytes": 0,
                                                          "largest_message_bytes": 0, "messages_over_mib": 0}]):
            name = "INBOX" if folder_index == 0 else f"Archive{folder_index:03}"
            count, total = padded(folder["messages"]), padded(folder["projected_wire_bytes"])
            largest = padded(folder["largest_message_bytes"])
            large_count = padded(folder["messages_over_mib"])
            require(large_count <= count and count <= 250_000, "folder inventory exceeds the rehearsal bound")
            if count:
                regular = count - max(1, large_count)
                lengths = [max(512, largest)] + [MIB + 1] * max(0, large_count - 1)
                if regular:
                    mean, extra = divmod(max(regular * 512, total - sum(lengths)), regular)
                    lengths.extend(mean + (offset < extra) for offset in range(regular))
                elif total > sum(lengths):
                    lengths[0] += total - sum(lengths)
            else:
                lengths = []
            require(sum(lengths) >= total and max(lengths, default=0) >= largest, "staging sizing would undershoot inventory")
            result[user, name] = lengths
            source_counts += folder["messages"]
            source_bytes += folder["projected_wire_bytes"]
            require(sum(map(len, result.values())) <= 500_000, "staging profile exceeds the rehearsal message bound")
    require(source_counts == summary["message_entries"] and source_bytes == summary["projected_wire_bytes"],
            "inventory summary differs from its mailbox profiles")
    require(source_counts > 0, "cannot stage a live-size rehearsal from an empty inventory")
    return result


def payload(identifier, size):
    header = (
        "From: fixture@synthetic.test\r\nTo: fixture@synthetic.test\r\n"
        f"Subject: rollback fixture {identifier}\r\nMessage-ID: <{identifier}@synthetic.test>\r\n"
        "Date: Tue, 15 Dec 2026 12:00:00 +0000\r\n\r\n"
    ).encode("ascii")
    repeats, tail = divmod(size - len(header) - 2, 80)
    require(repeats >= 0, "synthetic payload length too small")
    line = (hashlib.sha256(header).hexdigest() + "abcdefghijklmno").encode("ascii")
    return header + (line[:78] + b"\r\n") * repeats + line[:tail] + b"\r\n"


def owned_directory(path, owner):
    path.mkdir(mode=0o700)
    os.chown(path, *owner)


def seed_store(store, owner, shape, link_goal):
    owned_directory(store, owner)
    expected = {key: len(lengths) for key, lengths in shape.items()}
    sequence = 0
    expected_bytes = 0
    link_sources = {}
    hard_links = 0
    for (account, folder), lengths in shape.items():
        user = store / account
        if not user.exists():
            owned_directory(user, owner)
        maildir = user if folder == "INBOX" else user / f".{folder}"
        if maildir != user:
            owned_directory(maildir, owner)
            (maildir / "maildirfolder").touch()
            os.chown(maildir / "maildirfolder", *owner)
        for part in ("cur", "new", "tmp"):
            owned_directory(maildir / part, owner)
        for length in lengths:
            sequence += 1
            expected_bytes += length
            path = maildir / "cur" / f"{STAMP}.{sequence:06}.synthetic,S={length},W={length}:2,S"
            source = link_sources.get(length)
            if source is not None and source.parent != path.parent and hard_links < link_goal:
                os.link(source, path)
                hard_links += 1
            else:
                data = payload(f"seed-{sequence}", length)
                require(len(data) == length, "synthetic payload length differs from its plan")
                path.write_bytes(data)
                os.chown(path, *owner)
                os.utime(path, (STAMP, STAMP))
                link_sources.setdefault(length, path)
    require(sequence == sum(map(len, shape.values())) and expected_bytes == sum(map(sum, shape.values())),
            "synthetic inventory differs from its plan")
    return expected, hard_links


def seed_copy(source, target, owner):
    linked_files = {}

    def copy_payload(origin, destination):
        stat = os.stat(origin)
        identity = stat.st_dev, stat.st_ino
        if stat.st_nlink > 1 and identity in linked_files:
            os.link(linked_files[identity], destination)
            return destination
        if stat.st_nlink > 1:
            linked_files[identity] = destination
        return shutil.copy2(origin, destination)

    shutil.copytree(source, target, copy_function=copy_payload)
    for path in (target, *target.rglob("*")):
        os.chown(path, *owner)


def loopback_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def config_for(run, store, password_hash, port, version, owner):
    users = run / "users"
    uid, gid = owner
    users.write_text(
        "".join(f"{account.name}:{password_hash}:{uid}:{gid}::{account}::\n" for account in sorted(store.iterdir()))
    )
    users.chmod(0o644)
    config = run / "dovecot.conf"
    common = f"""base_dir = {run}/base
state_dir = {run}/state
instance_name = synthetic-scale-{run.name}
log_path = {run}/server.log
info_log_path = {run}/server.log
listen = 127.0.0.1
ssl = no
auth_mechanisms = plain
mail_uid = {uid}
mail_gid = {gid}
service imap-login {{
  inet_listener imap {{
    port = {port}
  }}
  inet_listener imaps {{
    port = 0
  }}
}}
"""
    if version == "2.4":
        config.write_text(
            "dovecot_config_version = 2.4.5\ndovecot_storage_version = 2.4.5\n"
            + common
            + f"""protocols {{
  imap = yes
}}
auth_allow_cleartext = yes
mail_driver = maildir
mail_path = {store}/%{{user}}
passdb passwd-file {{
  passwd_file_path = {users}
}}
userdb passwd-file {{
  passwd_file_path = {users}
}}
mail_plugins {{
  mail_compress = yes
}}
mail_compress_write_method = gz
"""
        )
    else:
        config.write_text(
            common
            + f"""protocols = imap
disable_plaintext_auth = no
mail_location = maildir:{store}/%u
passdb {{
  driver = passwd-file
  args = {users}
}}
userdb {{
  driver = passwd-file
  args = {users}
}}
mail_plugins = zlib
plugin {{
  zlib_save = gz
}}
"""
        )
    return config


@contextmanager
def daemon(root, store, label, version, secret_hash, owner):
    run = root / label
    run.mkdir(mode=0o755)
    # The guest wrapper uses umask 077. Auth workers need to traverse
    # this directory to read the synthetic passwd-file.
    run.chmod(0o711)
    port = loopback_port()
    config = config_for(run, store, secret_hash, port, version, owner)
    if version == "2.4":
        doveconf, dovecot = NATIVE / "bin/doveconf", NATIVE / "sbin/dovecot"
    else:
        doveconf, dovecot = Path("/usr/bin/doveconf"), Path("/usr/sbin/dovecot")
    subprocess.run([doveconf, "-c", config, "-n"], check=True, stdout=subprocess.DEVNULL, timeout=10)
    with (run / "process.log").open("wb") as log:
        process = subprocess.Popen([dovecot, "-F", "-c", config], stdout=log, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 15
            while True:
                require(process.poll() is None and time.monotonic() < deadline, f"{label} startup failed")
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                        break
                except OSError:
                    time.sleep(0.05)
            yield port
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)


@contextmanager
def login(port, account, password):
    with imaplib.IMAP4("127.0.0.1", port, timeout=30) as client:
        checked(client.login(account, password), "synthetic account login failed")
        capabilities = checked(client.capability(), "IMAP CAPABILITY failed")
        require(any(b"UIDPLUS" in row.upper().split() for row in capabilities if row), "UIDPLUS unavailable")
        yield client


def uid_selection(client, folder, readonly=True):
    checked(client.select(folder, readonly=readonly), "IMAP mailbox selection failed")
    values = []
    for code in ("UIDVALIDITY", "UIDNEXT"):
        _, rows = client.response(code)
        require(len(rows) == 1 and (rows[0] or b"").isdigit(), f"missing {code}")
        values.append(int(rows[0]))
    return values


def parse_header(row, bounds):
    uid = re.search(rb"\bUID (\d+)", row)
    date = re.search(rb'\bINTERNALDATE ("[^"]+")', row)
    octets = re.search(rb"\bRFC822\.SIZE (\d+)", row)
    require(uid and date and octets, "IMAP FETCH lacks UID, date or size")
    flags = tuple(sorted(flag for flag in imaplib.ParseFlags(row) if flag.upper() != rb"\RECENT"))
    require(all(FLAG.fullmatch(flag) for flag in flags), "unsupported persistent flag")
    size = int(octets[1])
    require(0 < size <= bounds.message_bytes, "FETCH size outside the fixture's bound")
    return int(uid[1]), Header(flags, date[1], size)


def batches(headers, maximum_bytes=FETCH_BYTES):
    uids = []
    octets = 0
    for uid, row in headers.items():
        if len(uids) == FETCH_COUNT or octets + row.size > maximum_bytes:
            yield uids
            uids, octets = [], 0
        uids.append(uid)
        octets += row.size
    if uids:
        yield uids


def read_mailbox(client, folder, bounds, *, new_from=None, payloads=None):
    validity, next_uid = uid_selection(client, folder)
    rows = checked(client.uid("FETCH", "1:*", META), "metadata FETCH failed")
    require(len(rows) <= bounds.folder_messages + 2, "metadata FETCH exceeds the maximum folder size")
    parsed = [parse_header(row, bounds) for row in rows if row]
    headers = dict(sorted(parsed))
    require(len(parsed) == len(headers) and all(0 < uid < next_uid for uid in headers), "invalid mailbox UID sequence")
    hashes = {}
    for uids in batches(headers, bounds.fetch_bytes):
        wanted = set(uids)
        body_rows = checked(client.uid("FETCH", ",".join(map(str, uids)), "(UID BODY.PEEK[])"), "message FETCH failed")
        for row in body_rows:
            if not isinstance(row, tuple):
                continue
            prefix, data = row
            uid_match = re.search(rb"\bUID (\d+)", prefix)
            require(uid_match, "FETCH literal has no UID")
            uid = int(uid_match[1])
            require(uid in wanted and len(data) == headers[uid].size, "FETCH literal inventory or byte count differs")
            wanted.remove(uid)
            hashes[uid] = hashlib.sha256(data).digest()
            if new_from is not None and uid >= new_from:
                require(len(payloads) < 4, "too many post-cutover messages in a single folder")
                payloads[uid] = data
        require(not wanted, "message FETCH omitted requested UIDs")
    return Box(validity, next_uid, headers, hashes)


def scan(port, password, expected, bounds, *, baseline=None, later=None, phase):
    boxes, retained = {}, {}
    for account in sorted({account for account, _ in expected}):
        expected_folders = tuple(sorted(folder for user, folder in expected if user == account))
        with login(port, account, password) as client:
            require(mailbox_names(client) == expected_folders, f"{phase} folder topology differs")
            for folder in expected_folders:
                key = account, folder
                new = retained[key] = {}
                boxes[key] = read_mailbox(
                    client,
                    folder,
                    bounds,
                    new_from=baseline[key].next_uid if baseline else None,
                    payloads=new,
                )
                if later is not None:
                    require(boxes[key] == later[key], f"{phase} exact mailbox readback differs at {account}/{folder}")
    return boxes, retained


def flag_list(flags):
    return "(" + " ".join(flag.decode("ascii") for flag in flags) + ")"


def append(client, folder, flags, date, data, validity, uid, *, interrupt=False):
    client.response("APPENDUID")
    checked(client.append(folder, flag_list(flags), date, data), "APPEND failed")
    if interrupt:
        raise LostAppendAcknowledgement("simulated interruption after server APPEND acknowledgement")
    expected = f"{validity} {uid}".encode("ascii")
    require(client.response("APPENDUID")[1] == [expected], "APPENDUID does not match the expected UID")


def update_flags(client, uid, operation, flags):
    checked(client.uid("STORE", str(uid), operation, flag_list(flags)), "UID STORE failed")


def expunge(client, uids):
    checked(client.uid("EXPUNGE", ",".join(map(str, uids))), "targeted UID EXPUNGE failed")


def mutate(port, password, baseline, bounds):
    for index, ((account, folder), prior) in enumerate(baseline.items()):
        with login(port, account, password) as client:
            require(uid_selection(client, folder, False) == [prior.validity, prior.next_uid], "candidate UID drift before changes")
            retained = list(prior.headers)[:2]
            if retained:
                update_flags(client, retained[0], "+FLAGS.SILENT", (rb"\Deleted",))
                expunge(client, retained[:1])
            if len(retained) == 2:
                update_flags(client, retained[1], "FLAGS.SILENT", (rb"\Deleted", b"stageflag"))
            for offset in range(3):
                deleted = offset != 1
                flags = (rb"\Deleted",) if deleted else (rb"\Flagged", rb"\Seen")
                size = bounds.message_bytes if offset == 1 and index == 0 else 2048
                allocated = prior.next_uid + offset
                append(client, folder, flags, ARCHIVE_DATE, payload(f"write-{index}-{offset}", size), prior.validity, allocated)
                if deleted:
                    expunge(client, [allocated])


def plan(baseline, candidate, new_bodies):
    planned = {}
    for key, old in baseline.items():
        new = candidate[key]
        require(old.validity == new.validity and 0 <= new.next_uid - old.next_uid <= 4, "candidate UID state outside review")
        changed = []
        for uid in old.headers.keys() & new.headers.keys():
            before, after = old.headers[uid], new.headers[uid]
            require(before.date == after.date and before.size == after.size and old.hashes[uid] == new.hashes[uid],
                    "retained message date or bytes changed")
            if before.flags != after.flags:
                changed.append(uid)
        new_ids = new.headers.keys() - old.headers.keys()
        require(new_ids == new_bodies[key].keys() and all(old.next_uid <= uid < new.next_uid for uid in new_ids),
                "new UID or captured payload inventory differs")
        removed = sorted(old.headers.keys() - new.headers.keys())
        gaps = [uid for uid in range(old.next_uid, new.next_uid) if uid not in new.headers]
        planned[key] = sorted(new_ids), removed, sorted(changed), gaps
    return planned


def replay(port, password, baseline, candidate, new_bodies, planned, counters, bounds, *, interrupt=False):
    # All mailboxes must match before any recovery copy is edited.
    scan(port, password, baseline, bounds, later=baseline, phase="recovery preflight")
    for (account, folder), (new_ids, removed, changed, gaps) in planned.items():
        key = account, folder
        old, new = baseline[key], candidate[key]
        with login(port, account, password) as client:
            require(uid_selection(client, folder, False) == [old.validity, old.next_uid], "recovery UID state changed after preflight")
            for uid in sorted(new_ids + gaps):
                if uid in new_bodies[key]:
                    row = new.headers[uid]
                    data = new_bodies[key][uid]
                    require(hashlib.sha256(data).digest() == new.hashes[uid], "replay payload digest differs")
                    append(client, folder, row.flags, row.date.decode("ascii"), data, old.validity, uid, interrupt=interrupt)
                    counters["reconciled_messages"] += 1
                else:
                    append(client, folder, (rb"\Deleted",), ARCHIVE_DATE, payload("uid-gap", 512), old.validity, uid, interrupt=interrupt)
                    counters["consumed_uid_gaps"] += 1
            for uid in changed:
                update_flags(client, uid, "FLAGS.SILENT", new.headers[uid].flags)
                counters["changed_flags"] += 1
            for uid in removed:
                update_flags(client, uid, "+FLAGS.SILENT", (rb"\Deleted",))
            if removed or gaps:
                expunge(client, removed + gaps)
                counters["expunges"] += len(removed)


def tree_hash(root):
    result = hashlib.sha256()
    for path in sorted(root.rglob("*")):
        require(not path.is_symlink(), "unexpected link in the synthetic Maildir")
        if path.is_file():
            result.update(str(path.relative_to(root)).encode("ascii") + b"\0")
            with path.open("rb") as source:
                result.update(hashlib.file_digest(source, "sha256").digest())
    return result.hexdigest()


def corpus_stats(boxes):
    return {
        "accounts": len({account for account, _ in boxes}),
        "mailboxes": len(boxes),
        "messages": sum(len(box.headers) for box in boxes.values()),
        "message_bytes": sum(row.size for box in boxes.values() for row in box.headers.values()),
        "largest_mailbox_messages": max(len(box.headers) for box in boxes.values()),
        "largest_message_bytes": max(row.size for box in boxes.values() for row in box.headers.values()),
        "messages_over_mib": sum(row.size > 1024 * 1024 for box in boxes.values() for row in box.headers.values()),
    }


def tested_envelope(boxes):
    return {
        "folders_per_account": sorted(
            (sum(user == account for user, _ in boxes) for account in {user for user, _ in boxes}),
            reverse=True,
        ),
        "messages_per_folder": sorted((len(box.headers) for box in boxes.values()), reverse=True),
        "bytes_per_folder": sorted(
            (sum(row.size for row in box.headers.values()) for box in boxes.values()), reverse=True
        ),
        "largest_per_folder": sorted(
            (max((row.size for row in box.headers.values()), default=0) for box in boxes.values()), reverse=True
        ),
        "large_per_folder": sorted(
            (sum(row.size > MIB for row in box.headers.values()) for box in boxes.values()), reverse=True
        ),
    }


def verify_capacity(inventory, receipt):
    require(receipt.get("passed") is True and receipt.get("sizing_inventory"), "live-sized rehearsal evidence is missing")
    # Validate schema, freshness and summary independently on the new input.
    dynamic_shape(inventory, 0)
    accounts = inventory["accounts"]
    folders = [folder for group in accounts for folder in group]
    dimensions = {
        "folders_per_account": sorted(map(len, accounts), reverse=True),
        "messages_per_folder": sorted((folder["messages"] for folder in folders), reverse=True),
        "bytes_per_folder": sorted((folder["projected_wire_bytes"] for folder in folders), reverse=True),
        "largest_per_folder": sorted((folder["largest_message_bytes"] for folder in folders), reverse=True),
        "large_per_folder": sorted((folder["messages_over_mib"] for folder in folders), reverse=True),
    }
    for dimension, current in dimensions.items():
        tested = receipt["tested_envelope"][dimension]
        require(len(current) <= len(tested) and all(new <= old for new, old in zip(current, tested)),
                f"current inventory exceeds the tested envelope for {dimension}")


def run(root, receipt, shape, link_goal):
    root.chmod(0o755)
    vmail = pwd.getpwnam("vmail")
    owner = vmail.pw_uid, vmail.pw_gid
    password = secrets.token_hex(32)
    password_hash = encrypt_password(password)
    candidate_store = root / "candidate"
    backup = root / "prewrite"
    interrupted = root / "interrupted"
    recovery = root / "recovery"
    receipt["phase"] = "seed"
    target = {
        "accounts": len({account for account, _ in shape}),
        "mailboxes": len(shape),
        "messages": sum(map(len, shape.values())),
        "message_bytes": sum(map(sum, shape.values())),
        "largest_mailbox_messages": max(map(len, shape.values())),
        "largest_message_bytes": max(max(lengths, default=0) for lengths in shape.values()),
        "messages_over_mib": sum(length > MIB for lengths in shape.values() for length in lengths),
    }
    bounds = Bounds(target["largest_mailbox_messages"], max(2048, target["largest_message_bytes"]))
    scratch_required = 5 * (target["message_bytes"] + target["messages"] * 4096) + 64 * MIB
    receipt["sizing_target"] = target
    receipt["scratch_required_bytes"] = scratch_required
    receipt["bounds"] = {
        "max_fetch_messages": FETCH_COUNT,
        "max_fetch_bytes": bounds.fetch_bytes,
        "max_fixture_message_bytes": bounds.message_bytes,
    }
    require(0 < target["messages"] and bounds.message_bytes <= 64 * MIB, "message count or size outside lab limits")
    require(shutil.disk_usage(root).free >= scratch_required, "insufficient writable scratch for full rollback rehearsal")
    expected, receipt["cross_folder_hard_links_seeded"] = seed_store(candidate_store, owner, shape, link_goal)
    with daemon(root, candidate_store, "legacy", "2.3", password_hash, owner) as port:
        baseline, _ = scan(port, password, expected, bounds, phase="legacy baseline")
    receipt["baseline"] = corpus_stats(baseline)
    receipt["tested_envelope"] = tested_envelope(baseline)
    require(
        receipt["baseline"] == target
        and all(len(baseline[key].headers) == len(lengths)
                and sum(row.size for row in baseline[key].headers.values()) == sum(lengths)
                for key, lengths in shape.items()),
        f"IMAP baseline does not match the synthetic production profile: {receipt['baseline']}",
    )
    receipt["phase"] = "prewrite_copy"
    seed_copy(candidate_store, backup, owner)
    backup_hash = tree_hash(backup)
    seed_copy(backup, interrupted, owner)
    seed_copy(backup, recovery, owner)
    receipt["phase"] = "candidate_transition"
    with daemon(root, candidate_store, "candidate-server", "2.4", password_hash, owner) as port:
        scan(port, password, expected, bounds, later=baseline, phase="candidate baseline")
        mutate(port, password, baseline, bounds)
        candidate, new_bodies = scan(port, password, expected, bounds, baseline=baseline, phase="candidate snapshot")
    receipt["candidate"] = corpus_stats(candidate)
    candidate_hash = tree_hash(candidate_store)
    planned = plan(baseline, candidate, new_bodies)
    receipt["phase"] = "interruption"
    receipt["failed_replays"] = 0
    counters = {"reconciled_messages": 0, "consumed_uid_gaps": 0, "changed_flags": 0, "expunges": 0}
    with daemon(root, interrupted, "interrupted-server", "2.3", password_hash, owner) as port:
        try:
            replay(port, password, baseline, candidate, new_bodies, planned, counters.copy(), bounds, interrupt=True)
        except LostAppendAcknowledgement:
            receipt["failed_replays"] += 1
        else:
            raise Failure("replay interruption was not observed")
        try:
            replay(port, password, baseline, candidate, new_bodies, planned, counters.copy(), bounds)
        except Failure as exc:
            require(str(exc).startswith("recovery preflight exact mailbox readback differs"), "wrong partial-copy failure")
            receipt["failed_separate_copy_rejected"] = True
        else:
            raise Failure("partial recovery copy was accepted")
    receipt["phase"] = "replay"
    receipt["replay"] = counters
    with daemon(root, recovery, "recovery-server", "2.3", password_hash, owner) as port:
        replay(port, password, baseline, candidate, new_bodies, planned, counters, bounds)
        scan(port, password, expected, bounds, later=candidate, phase="recovery")
    receipt["phase"] = "restart_readback"
    with daemon(root, recovery, "restarted-server", "2.3", password_hash, owner) as port:
        scan(port, password, expected, bounds, later=candidate, phase="restart")
    require(tree_hash(backup) == backup_hash and tree_hash(candidate_store) == candidate_hash,
            "replay altered the candidate or pre-write snapshot")
    require(counters == {
        "reconciled_messages": len(expected),
        "consumed_uid_gaps": 2 * len(expected),
        "changed_flags": sum(count >= 2 for count in expected.values()),
        "expunges": sum(count >= 1 for count in expected.values()),
    },
            f"replay counts differ: {counters}")
    receipt.update(counters)
    receipt.update(
        phase="verified",
        passed=True,
        contracts={
            "quiesced_snapshot": True,
            "recovery_isolation": True,
            "staged_upgrade": True,
            "postwrite_reconciliation": True,
            "restored_restart_readback": True,
            "exact_mailbox_readback": True,
        },
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--inventory", type=Path, help="recent anonymous Maildir inventory from runtime24_inventory.py")
    parser.add_argument("--headroom-percent", type=int, default=10)
    parser.add_argument("--verify-size", type=Path, help="compare a rehearsal receipt with a fresh inventory without host writes")
    args = parser.parse_args()
    if args.verify_size:
        require(args.inventory and args.inventory.stat().st_size <= 4 * MIB
                and args.verify_size.stat().st_size <= 4 * MIB, "inventory and rehearsal receipt are required")
        verify_capacity(json.loads(args.inventory.read_text()), json.loads(args.verify_size.read_text()))
        print("Current inventory fits the verified rehearsal envelope")
        return
    guest = False
    if os.environ.get("CHATMAIL_ISOLATED_KVM_GUEST") == "1":
        guest_uuid = os.environ.get("CHATMAIL_RUNTIME_GUEST_UUID", "").lower()
        detected = subprocess.run(
            ["systemd-detect-virt", "--vm"], timeout=5, capture_output=True, text=True
        )
        guest = (
            detected.returncode == 0
            and detected.stdout.strip() == "kvm"
            and re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", guest_uuid)
            and Path("/sys/class/dmi/id/product_uuid").read_text().strip().lower() == guest_uuid
            and Path("/etc/hostname").read_text().strip() == "dc-stage.ansrlabs.org"
        )
    require(
        os.geteuid() == 0
        and os.environ.get("CHATMAIL_ISOLATED_LAB") == "1"
        and (guest or any(Path(path).exists() for path in ("/run/.containerenv", "/.dockerenv")))
        and {name for _, name in socket.if_nameindex()} == {"lo"}
        and args.manifest is not None
        and args.manifest.resolve() == ARTIFACTS / "manifest.json",
        "use the isolated signed-candidate lab",
    )
    manifest = json.loads(args.manifest.read_text())
    receipt = {
        "schema_version": 1,
        "production_ready": False,
        "synthetic_only": True,
        "scope": "production-size shape with synthetic messages, preexisting account and folder topology",
        "manifest_sha256": hashlib.sha256(args.manifest.read_bytes()).hexdigest(),
        "harness_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "rpm_sha256": manifest["rpm"]["sha256"],
        "profile": manifest["profile"],
        "passed": False,
    }
    start = time.monotonic()
    try:
        if args.inventory:
            require(args.inventory.is_file() and args.inventory.stat().st_size <= 4 * MIB, "invalid inventory input")
            source = args.inventory.read_bytes()
            inventory = json.loads(source)
            shape = dynamic_shape(inventory, args.headroom_percent)
            link_goal = inventory["summary"]["additional_hard_links"]
            receipt["sizing_inventory"] = {
                "sha256": hashlib.sha256(source).hexdigest(),
                "captured_at": inventory["captured_at"],
                "headroom_percent": args.headroom_percent,
                **inventory["summary"],
            }
        else:
            shape, link_goal = fixed_shape(), 1
        with tempfile.TemporaryDirectory(prefix="runtime24-scale-") as work:
            run(Path(work), receipt, shape, link_goal)
    except Exception as exc:
        receipt["error"] = f"{type(exc).__name__}: {exc}"
        raise
    finally:
        receipt["elapsed_seconds"] = round(time.monotonic() - start, 2)
        with (ARTIFACTS / "runtime24-scale-rollback.json").open("x") as result:
            json.dump(receipt, result, indent=2, sort_keys=True)
            result.write("\n")


if __name__ == "__main__":
    main()
