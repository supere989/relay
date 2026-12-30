from dataclasses import replace
from datetime import datetime, timezone
from unittest.mock import Mock, patch

import pytest

from cmdeploy.runtime_rollback import Inbox, Message, ReconciliationError, reconcile


def fixtures():
    date = datetime(2026, 12, 15, tzinfo=timezone.utc)
    first = Message(1, (rb"\Seen",), date, b"Subject: first\r\n\r\nold\r\n")
    second = Message(2, (rb"\Flagged",), date, b"Subject: second\r\n\r\nnew\r\n")
    baseline = Inbox(42, 2, (first,))
    candidate = Inbox(42, 3, (first, second))
    return baseline, candidate


def test_replay_verifies_mailbox_identity_and_entire_message():
    baseline, candidate = fixtures()
    legacy = Mock()
    legacy.append.return_value = ("OK", [])
    with patch("cmdeploy.runtime_rollback.snapshot", side_effect=[baseline, candidate]):
        assert reconcile(baseline, candidate, legacy) == 1
    row = candidate.messages[-1]
    legacy.append.assert_called_once_with("INBOX", r"(\Flagged)", row.internaldate, row.payload)


@pytest.mark.parametrize(
    "change",
    ("uidvalidity", "gap", "deleted", "deleted_flag", "changed_flags", "changed_date", "line_endings"),
)
def test_divergence_rejected_before_append(change):
    baseline, candidate = fixtures()
    first, second = candidate.messages
    if change == "uidvalidity":
        candidate = replace(candidate, uidvalidity=43)
    elif change == "gap":
        candidate = replace(candidate, uidnext=4, messages=(first, replace(second, uid=3)))
    elif change == "deleted":
        candidate = replace(candidate, messages=(second,))
    elif change == "deleted_flag":
        candidate = replace(candidate, messages=(first, replace(second, flags=(rb"\Deleted",))))
    elif change == "changed_flags":
        candidate = replace(candidate, messages=(replace(first, flags=()), second))
    elif change == "changed_date":
        candidate = replace(
            candidate, messages=(replace(first, internaldate=first.internaldate.replace(day=14)), second)
        )
    else:
        candidate = replace(candidate, messages=(first, replace(second, payload=b"line\n")))
    legacy = Mock()
    with patch("cmdeploy.runtime_rollback.snapshot", return_value=baseline):
        with pytest.raises(ReconciliationError):
            reconcile(baseline, candidate, legacy)
    legacy.append.assert_not_called()


def test_append_acknowledgement_requires_readback():
    baseline, candidate = fixtures()
    legacy = Mock()
    legacy.append.return_value = ("OK", [])
    with patch("cmdeploy.runtime_rollback.snapshot", side_effect=[baseline, baseline]):
        with pytest.raises(ReconciliationError, match="Replayed INBOX differs"):
            reconcile(baseline, candidate, legacy)
    assert legacy.append.call_count == 1


def test_partial_recovery_needs_new_copy_after_interruption():
    baseline, candidate = fixtures()
    legacy = Mock()
    with patch("cmdeploy.runtime_rollback.snapshot", return_value=candidate):
        with pytest.raises(ReconciliationError, match="Recovery INBOX differs"):
            reconcile(baseline, candidate, legacy)
    legacy.append.assert_not_called()
