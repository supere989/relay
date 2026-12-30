"""Extend the pinned native Dovecot lab with an append-only rollback case."""

import hashlib
import os
from pathlib import Path

HARNESS = Path("/project/tests/integration_runtime24.py")
HARNESS_SHA256 = "1ccdc36f600691b33896438e369dfbae6fd2072e53a9ce7981b3b8221cbc3a60"


def replace_once(source, old, new):
    if source.count(old) != 1:
        raise SystemExit("The native harness no longer matches the rollback extension")
    return source.replace(old, new, 1)


def main():
    if (
        os.getuid() != 0
        or os.environ.get("CHATMAIL_ISOLATED_LAB") != "1"
        or not any(Path(p).exists() for p in ("/run/.containerenv", "/.dockerenv"))
        or {device.name for device in Path("/sys/class/net").iterdir()} != {"lo"}
        or os.environ.get("ARTIFACT_DIR") != "/artifacts"
    ):
        raise SystemExit("Run this rehearsal only in the disconnected synthetic EL10 lab")

    native_code = HARNESS.read_bytes()
    if hashlib.sha256(native_code).hexdigest() != HARNESS_SHA256:
        raise SystemExit("The native harness differs from the reviewed input")
    source = native_code.decode("utf-8")
    source = replace_once(
        source,
        "from cmdeploy.runtime24 import Runtime24Paths, render",
        "from cmdeploy.runtime24 import Runtime24Paths, render\n"
        "from cmdeploy.runtime_rollback import reconcile, snapshot",
    )
    source = replace_once(
        source,
        'def legacy_storage(root, mailroot, user, password, children, seed=True, label="legacy"):',
        'def legacy_storage(root, mailroot, user, password, children, seed=True, label="legacy", inspect=None):',
    )
    source = replace_once(
        source,
        "        before = mailbox_snapshot(client)\n    if seed:",
        "        before = mailbox_snapshot(client)\n"
        "        if inspect is not None:\n"
        "            inspect(client)\n"
        "    if seed:",
    )
    source = replace_once(
        source,
        '        checks.append("existing and new gzip-stored messages remain readable")',
        '''        checks.append("existing and new gzip-stored messages remain readable")
        with login(legacy_user, auth_secret) as client:
            baseline = snapshot(client)
        assert lmtp(paths.lmtp_socket, legacy_user, payload=message("rollback-lmtp")).startswith("250")
        with login(legacy_user, auth_secret) as client:
            assert client.append(
                "INBOX", "(\\\\Seen \\\\Flagged)", None, message("rollback-imap")
            )[0] == "OK"
            candidate = snapshot(client)
        assert len(candidate.messages) == len(baseline.messages) + 2
        accepted_dir = mailroot / legacy_user
        candidate_files = {
            path: digest(path.read_bytes())
            for directory in ("new", "cur")
            for path in (accepted_dir / directory).iterdir()
            if path.is_file()
        }''',
    )
    source = replace_once(
        source,
        "        receipt = {",
        '''        replay_counts = []
        legacy_storage(
            root, backup, legacy_user, auth_secret, children, seed=False, label="reconciled",
            inspect=lambda client: replay_counts.append(reconcile(baseline, candidate, client)),
        )
        reopened = []
        legacy_storage(
            root, backup, legacy_user, auth_secret, children, seed=False, label="reconciled-reopen",
            inspect=lambda client: reopened.append(snapshot(client)),
        )
        assert replay_counts == [2]
        assert reopened == [candidate]
        assert candidate_files == {
            path: digest(path.read_bytes())
            for directory in ("new", "cur")
            for path in (accepted_dir / directory).iterdir()
            if path.is_file()
        }
        checks.append("2.3 recovery restored 2.4-accepted mail with original UIDs, flags, dates and bytes")
        receipt = {''',
    )
    source = replace_once(
        source,
        '                "postwrite_downgrade": "not attempted or qualified; reconcile new mail before production rollback",',
        '''                "postwrite_downgrade": "append-only synthetic reconciliation on a separate 2.3 copy",
                "postwrite_reconciliation": {
                    "legacy_baseline_messages": len(baseline.messages),
                    "accepted_after_cutover": 2,
                    "reconciled_messages": replay_counts[0],
                    "uidvalidity_uid_flags_date_and_payload_preserved": True,
                    "legacy_restart_readback_passed": True,
                    "candidate_maildir_unchanged": True,
                    "scope": "one preexisting INBOX, contiguous append only",
                },''',
    )
    source = replace_once(
        source,
        '            "harness_sha256": digest(Path(__file__).read_bytes()),',
        '''            "harness_sha256": digest(Path(__file__).read_bytes()),
            "rollback_extension_sha256": extension_sha256,
            "rollback_helper_sha256": rollback_helper_sha256,
            "augmented_harness_sha256": augmented_sha256,''',
    )
    helper = Path("/relay/cmdeploy/src/cmdeploy/runtime_rollback.py")
    namespace = {
        "__file__": str(HARNESS),
        "__name__": "__main__",
        "extension_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "rollback_helper_sha256": hashlib.sha256(helper.read_bytes()).hexdigest(),
        "augmented_sha256": hashlib.sha256(source.encode()).hexdigest(),
    }
    exec(compile(source, str(HARNESS), "exec"), namespace)


if __name__ == "__main__":
    main()
