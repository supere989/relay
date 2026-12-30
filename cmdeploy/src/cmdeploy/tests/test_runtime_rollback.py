from contextlib import nullcontext
from dataclasses import replace
from datetime import datetime, timezone
from unittest.mock import Mock, patch

import pytest

from cmdeploy.runtime_rollback import Mailbox, Message, ReconciliationError, plan_replay, reconcile_store


def fixtures():
    date = datetime(2026, 12, 15, tzinfo=timezone.utc)
    first = Message(1, (rb"\Seen",), date, b"Subject: first\r\n\r\nold\r\n")
    second = Message(3, (rb"\Flagged",), date, b"Subject: second\r\n\r\nold\r\n")
    third = Message(5, (rb"\Seen",), date, b"Subject: third\r\n\r\nnew\r\n")
    baseline = Mailbox(42, 4, (first, second))
    candidate = Mailbox(42, 7, (replace(second, flags=(rb"\Deleted", b"recentlychanged")), third))
    return baseline, candidate


def test_replay_plans_expunges_gaps_and_flag_changes():
    baseline, candidate = fixtures()
    plan = plan_replay(baseline, candidate, baseline)
    assert plan.append == candidate.messages[1:]
    assert plan.expunge == (1,)
    assert plan.gaps == (4, 6)
    assert plan.flags == candidate.messages[:1]


@pytest.mark.parametrize(
    "change",
    ("uidvalidity", "reused_uid", "changed_date", "changed_bytes", "unsafe_flag", "line_endings", "unbounded_gap"),
)
def test_divergence_rejected_before_replay(change):
    baseline, candidate = fixtures()
    second, third = candidate.messages
    if change == "uidvalidity":
        candidate = replace(candidate, uidvalidity=43)
    elif change == "reused_uid":
        candidate = replace(candidate, messages=(replace(third, uid=2), second))
    elif change == "changed_date":
        candidate = replace(candidate, messages=(replace(second, internaldate=second.internaldate.replace(day=14)), third))
    elif change == "changed_bytes":
        candidate = replace(candidate, messages=(replace(second, payload=b"different"), third))
    elif change == "unsafe_flag":
        candidate = replace(candidate, messages=(second, replace(third, flags=(b"flag) BAD",))))
    elif change == "line_endings":
        candidate = replace(candidate, messages=(second, replace(third, payload=b"line\n")))
    else:
        candidate = replace(candidate, uidnext=10_000)
    with pytest.raises(ReconciliationError):
        plan_replay(baseline, candidate, baseline)


@pytest.mark.parametrize("mode", ("stale", "topology", "uidplus"))
def test_all_mailboxes_preflight_before_the_first_append(mode):
    baseline, candidate = fixtures()
    first, second = Mock(), Mock()
    first.capability.return_value = "OK", [b"IMAP4rev1 UIDPLUS"]
    second.capability.return_value = "OK", [b"IMAP4rev1" if mode == "uidplus" else b"UIDPLUS"]
    login = lambda user: nullcontext({"a": first, "b": second}[user])
    later_recovery = {"INBOX": candidate if mode == "stale" else baseline}
    if mode == "topology":
        later_recovery["Drafts"] = baseline
    counters = {}
    with patch("cmdeploy.runtime_rollback.snapshot_account", side_effect=[{"INBOX": baseline}, later_recovery]):
        with pytest.raises(ReconciliationError):
            reconcile_store(
                {"a": {"INBOX": baseline}, "b": {"INBOX": baseline}},
                {"a": {"INBOX": candidate}, "b": {"INBOX": candidate}},
                login, counters,
            )
    first.append.assert_not_called()
    second.append.assert_not_called()
    assert counters["phase"] == "preflight" and counters["failed"] == 1


@pytest.mark.parametrize("failure", (None, "appenduid", "readback"))
def test_replay_checks_uid_acknowledgements_and_targeted_expunge(failure):
    baseline, candidate = fixtures()
    client = Mock()
    client.capability.return_value = "OK", [b"IMAP4rev1 UIDPLUS"]
    client.select.return_value = client.uid.return_value = client.append.return_value = ("OK", [])
    uid_validity = 41 if failure == "appenduid" else 42
    client.response.side_effect = [
        ("APPENDUID", [None]), ("APPENDUID", [f"{uid_validity} 4".encode()]),
        ("APPENDUID", [None]), ("APPENDUID", [b"42 5"]),
        ("APPENDUID", [None]), ("APPENDUID", [b"42 6"]),
    ]
    counters = {}
    with (
        patch("cmdeploy.runtime_rollback.snapshot_account", return_value={"INBOX": baseline}),
        patch("cmdeploy.runtime_rollback.snapshot", side_effect=[baseline, baseline if failure == "readback" else candidate]),
    ):
        args = ({"a": {"INBOX": baseline}}, {"a": {"INBOX": candidate}}, lambda _: nullcontext(client), counters)
        if failure:
            with pytest.raises(ReconciliationError):
                reconcile_store(*args)
            assert counters["phase"] == "replay" and counters["failed"] == 1
        else:
            reconcile_store(*args)
            assert counters["phase"] == "verified" and counters["failed"] == 0
            assert counters["verified_mailboxes"] == counters["reconciled_messages"] == 1
    if failure == "appenduid":
        assert client.append.call_count == 1
        client.uid.assert_not_called()
        return
    assert client.append.call_count == 3
    client.uid.assert_any_call("STORE", "3", "FLAGS.SILENT", r"(\Deleted recentlychanged)")
    client.uid.assert_called_with("EXPUNGE", "1,4,6")
