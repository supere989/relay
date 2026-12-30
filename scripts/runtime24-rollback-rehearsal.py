"""Exercise post-write recovery in the pinned, disconnected native lab."""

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
        "from cmdeploy.runtime_rollback import ReconciliationError, reconcile_store, snapshot_account",
    )
    source = replace_once(
        source,
        'def legacy_storage(root, mailroot, user, password, children, seed=True, label="legacy"):',
        'def legacy_storage(root, mailroot, user, password, children, seed=True, label="legacy",\n'
        '                   extra_user=None, inspect=None):',
    )
    source = replace_once(
        source,
        '    passwords.write_text(f"{user}:{encrypt_password(password)}\\n")',
        '    authorized = (user, extra_user) if extra_user else (user,)\n'
        '    passwords.write_text("".join(f"{account}:{encrypt_password(password)}\\n"\n'
        '                                 for account in authorized))',
    )
    source = replace_once(
        source,
        '    stop(process)\n    thread_path = mailroot / user',
        '''    if inspect is not None:
        def connect(account):
            assert account in authorized
            session = imaplib.IMAP4("127.0.0.1", legacy_port, timeout=10)
            try:
                assert session.login(account, password)[0] == "OK"
                return session
            except BaseException:
                session.shutdown()
                raise
        inspect(connect)
    stop(process)
    thread_path = mailroot / user''',
    )
    source = replace_once(
        source,
        '''        before, thread_path, probe_body = legacy_storage(
            root, mailroot, legacy_user, auth_secret, children
        )''',
        r'''        rollback_user = f"legacy008@{DOMAIN}"
        rollback_accounts = (legacy_user, rollback_user)
        rollback_dir = mailroot / rollback_user
        rollback_dir.mkdir(mode=0o700)
        os.chown(rollback_dir, 5000, 5000)
        (rollback_dir / "password").write_text(encrypt_password(auth_secret))
        os.chown(rollback_dir / "password", 5000, 5000)
        (rollback_dir / "password").chmod(0o600)
        baseline = {}

        def seed_rollback(connect):
            for account in rollback_accounts:
                with connect(account) as client:
                    assert client.create("Archive")[0] == "OK"
                    for folder in ("Archive", "INBOX"):
                        if account == legacy_user and folder == "INBOX":
                            continue
                        assert client.append(folder, None, None, message("rollback-baseline-one"))[0] == "OK"
                        assert client.append(folder, None, None, message("rollback-baseline-two"))[0] == "OK"
                    baseline[account] = snapshot_account(client)

        before, thread_path, probe_body = legacy_storage(
            root, mailroot, legacy_user, auth_secret, children,
            extra_user=rollback_user, inspect=seed_rollback,
        )''',
    )
    source = replace_once(
        source,
        '''        checks.append("existing and new gzip-stored messages remain readable")
        stop(dovecot)''',
        r'''        checks.append("existing and new gzip-stored messages remain readable")
        candidate = {}
        for account in rollback_accounts:
            assert lmtp(paths.lmtp_socket, account, payload=message("rollback-lmtp")).startswith("250")
            with login(account, auth_secret) as client:
                for folder, prewrite in baseline[account].items():
                    assert client.select(folder)[0] == "OK"
                    first, second = (entry.uid for entry in prewrite.messages)
                    # Remove a baseline message and alter the other one.
                    assert client.uid("STORE", str(first), "+FLAGS.SILENT", r"(\Deleted)")[0] == "OK"
                    assert client.uid("EXPUNGE", str(first))[0] == "OK"
                    # The retained deleted flag verifies targeted EXPUNGE.
                    assert client.uid("STORE", str(second), "FLAGS.SILENT", r"(\Seen \Deleted stageflag)")[0] == "OK"
                    transient_uid = snapshot_account(client)[folder].uidnext
                    assert client.append(folder, r"(\Deleted)", None, message("rollback-expunged-new"))[0] == "OK"
                    assert client.select(folder)[0] == "OK"
                    assert client.uid("EXPUNGE", str(transient_uid))[0] == "OK"
                    assert client.append(folder, r"(\Seen \Flagged)", None, message("rollback-imap"))[0] == "OK"
                    # A trailing gap must preserve UIDNEXT as well.
                    assert client.append(folder, r"(\Deleted)", None, message("rollback-trailing-gap"))[0] == "OK"
                    assert client.select(folder)[0] == "OK"
                    assert client.uid("EXPUNGE", str(transient_uid + 2))[0] == "OK"
                candidate[account] = snapshot_account(client)
        stop(dovecot)''',
    )
    source = replace_once(
        source,
        "        receipt = {",
        '''        def tree_hashes(directory):
            return {
                str(path.relative_to(directory)): digest(path.read_bytes())
                for path in directory.rglob("*") if path.is_file() and not path.is_symlink()
            }

        source_hashes = {account: tree_hashes(mailroot / account) for account in rollback_accounts}
        backup_hashes = tree_hashes(backup)

        def recovery_copy(label):
            copy = root / label
            shutil.copytree(backup, copy, symlinks=True)
            for path in (copy, *copy.rglob("*")):
                os.chown(path, 5000, 5000, follow_symlinks=False)
            return copy

        interrupted = recovery_copy("unused-interrupted-store")
        recovered = recovery_copy("unused-verified-store")
        interrupted_counts = {}

        class LostAppendAcknowledgement:
            def __init__(self, client):
                self.client = client

            def __enter__(self):
                self.client.__enter__()
                return self

            def __exit__(self, *exception):
                return self.client.__exit__(*exception)

            def __getattr__(self, name):
                return getattr(self.client, name)

            def append(self, *args):
                assert self.client.append(*args)[0] == "OK"
                raise ReconciliationError("Simulated lost APPEND acknowledgement")

        def fail_after_append(connect):
            try:
                reconcile_store(
                    baseline, candidate, lambda account: LostAppendAcknowledgement(connect(account)),
                    interrupted_counts,
                )
            except ReconciliationError as failure:
                assert str(failure) == "Simulated lost APPEND acknowledgement"
            else:
                raise AssertionError("Reconciliation did not detect the lost acknowledgement")
            assert interrupted_counts["phase"] == "replay" and interrupted_counts["failed"] == 1
            # The operation might have taken effect. Reuse must fail
            # preflight, including any attempts to replay unaffected folders.
            rejected_counts = {}
            try:
                reconcile_store(baseline, candidate, connect, rejected_counts)
            except ReconciliationError:
                assert rejected_counts["phase"] == "preflight"
                assert rejected_counts["reconciled_messages"] == 0
            else:
                raise AssertionError("A partial recovery copy was accepted")

        legacy_storage(
            root, interrupted, legacy_user, auth_secret, children, seed=False, label="recovery-interrupted",
            extra_user=rollback_user, inspect=fail_after_append,
        )
        replay_counts = {}
        legacy_storage(
            root, recovered, legacy_user, auth_secret, children, seed=False, label="reconciled",
            extra_user=rollback_user,
            inspect=lambda connect: reconcile_store(baseline, candidate, connect, replay_counts),
        )
        reopened = {}

        def read_after_restart(connect):
            for account in rollback_accounts:
                with connect(account) as client:
                    reopened[account] = snapshot_account(client)

        legacy_storage(
            root, recovered, legacy_user, auth_secret, children, seed=False, label="reconciled-reopen",
            extra_user=rollback_user, inspect=read_after_restart,
        )
        assert reopened == candidate
        assert tree_hashes(backup) == backup_hashes
        assert source_hashes == {account: tree_hashes(mailroot / account) for account in rollback_accounts}
        assert replay_counts == {
            "accounts": 2, "mailboxes": 4, "verified_mailboxes": 4,
            "accepted_after_cutover": 6, "reconciled_messages": 6, "consumed_uid_gaps": 8,
            "changed_retained_flags": 4, "removed_baseline_messages": 4,
            "failed": 0, "phase": "verified",
        }, replay_counts
        checks.append("2.3 recovery preserved exact mail state across two users, four folders and restart")
        checks.append("an interrupted replay invalidated its copy while the pre-write snapshot stayed unchanged")
        receipt = {''',
    )
    source = replace_once(
        source,
        '                "postwrite_downgrade": "not attempted or qualified; reconcile new mail before production rollback",',
        '''                "postwrite_downgrade": "synthetic reconciliation on a separate 2.3 copy",
                "postwrite_reconciliation": {
                    "schema_version": 2,
                    "legacy_baseline_messages": sum(len(folder.messages) for folders in baseline.values()
                                                    for folder in folders.values()),
                    **replay_counts,
                    "uidvalidity_uid_flags_date_and_payload_preserved": True,
                    "legacy_restart_readback_passed": True,
                    "candidate_maildir_unchanged": True,
                    "prewrite_snapshot_unchanged": True,
                    "failed_separate_copy_rejected": True,
                    "failed_replay": interrupted_counts,
                    "scope": "multiple preexisting mailboxes, preserved UID gaps and expunges",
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
