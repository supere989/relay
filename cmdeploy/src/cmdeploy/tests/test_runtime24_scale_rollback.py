import hashlib
import importlib.util
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest


@pytest.fixture
def scale(monkeypatch):
    path = Path(__file__).resolve().parents[4] / "scripts/runtime24-scale-rollback.py"
    monkeypatch.syspath_prepend(str(path.parent))
    spec = importlib.util.spec_from_file_location("runtime24_scale_rollback", path)
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, module)
    spec.loader.exec_module(module)
    return module


def test_seed_shape_matches_production_sizes(scale):
    layout = scale.layout()
    lengths = list(scale.sizes())
    assert len({account for account, _ in layout}) == 37
    assert len(layout) == 39
    assert sum(layout.values()) == len(lengths) == 36_640
    assert max(layout.values()) == 16_103
    assert sum(lengths) == 277_014_532
    assert max(lengths) == 5_035_795
    assert sum(size > 1024 * 1024 for size in lengths) == 2


def test_payload_exact_size_for_every_trailing_line_length(scale):
    for size in range(1200, 1280):
        data = scale.payload("unit", size)
        assert len(data) == size
        assert data.endswith(b"\r\n")
        assert all(len(line) <= 998 for line in data.split(b"\r\n"))
    assert len(scale.payload("large", scale.BIG_SIZES[-1])) == scale.BIG_SIZES[-1]


def test_fetch_batches_bound_bytes_and_message_count(scale):
    small = scale.Header((), b'"16-Dec-2026 12:00:00 +0000"', 2000)
    large = scale.Header((), small.date, scale.BIG_SIZES[-1])
    rows = {uid: small for uid in range(1, 65)} | {65: large, 66: large}
    groups = list(scale.batches(rows))
    assert [len(group) for group in groups] == [32, 32, 1, 1]
    assert all(sum(rows[uid].size for uid in group) <= 8 * 1024 * 1024 for group in groups)


def test_plan_checks_retained_bytes_and_accepts_new_uid_gaps(scale):
    flag = (rb"\Seen",)
    stamp = b'"16-Dec-2026 12:00:00 +0000"'
    unchanged = scale.Header(flag, stamp, 1)
    changed = scale.Header((rb"\Deleted",), stamp, 1)
    before = scale.Box(11, 4, {1: unchanged, 3: unchanged}, {1: b"1", 3: b"3"})
    after = scale.Box(11, 7, {3: changed, 5: unchanged}, {3: b"3", 5: hashlib.sha256(b"x").digest()})
    key = "account", "INBOX"
    assert scale.plan({key: before}, {key: after}, {key: {5: b"x"}}) == {
        key: ([5], [1], [3], [4, 6])
    }
    after.hashes[3] = b"changed"
    with pytest.raises(scale.Failure, match="retained message"):
        scale.plan({key: before}, {key: after}, {key: {5: b"x"}})


def inventory(messages=10, octets=10_000):
    return {
        "schema_version": 1,
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "accounts": [[{
            "messages": messages,
            "projected_wire_bytes": octets,
            "largest_message_bytes": 2000,
            "messages_over_mib": 0,
        }], []],
        "summary": {
            "accounts": 2,
            "folders": 1,
            "unsupported_entries": 0,
            "disappeared_entries": 0,
            "message_entries": messages,
            "projected_wire_bytes": octets,
        },
    }


def test_dynamic_profile_pads_each_folder_and_counts_empty_accounts(scale):
    shape = scale.dynamic_shape(inventory(), 10)
    assert list(map(len, shape.values())) == [11, 0]
    slots = list(shape.values())[0]
    assert sum(slots) == 11_000
    assert max(slots) == 2200


@pytest.mark.parametrize("messages,octets", [(12, 11_000), (11, 11_001)])
def test_growth_above_the_exercised_envelope_is_rejected(scale, messages, octets):
    receipt = {
        "passed": True,
        "sizing_inventory": {"sha256": "reviewed-profile"},
        "tested_envelope": {
            "folders_per_account": [1, 1],
            "messages_per_folder": [11, 0],
            "bytes_per_folder": [11_000, 0],
            "largest_per_folder": [2200, 0],
            "large_per_folder": [0, 0],
        },
    }
    scale.verify_capacity(inventory(), receipt)
    with pytest.raises(scale.Failure, match="exceeds the tested envelope"):
        scale.verify_capacity(inventory(messages, octets), receipt)


def test_collector_emits_anonymous_totals_and_tracks_hardlinks(tmp_path, scale):
    from runtime24_inventory import profile

    account = tmp_path / "private-canary@synthetic.test"
    folder = account / ".Archive"
    for maildir in (account, folder):
        (maildir / "new").mkdir(parents=True)
        (maildir / "cur").mkdir()
    path = account / "new/123.fixture,S=512,W=766"
    path.write_bytes(b"b" * 512)
    arch_copy = folder / "cur/124.fixture,S=512,W=766:2,S"
    arch_copy.hardlink_to(path)
    collected = profile(tmp_path)
    assert "private-canary" not in str(collected)
    assert collected["summary"]["accounts"] == 1
    assert collected["summary"]["folders"] == 2
    assert collected["summary"]["message_entries"] == 2
    assert collected["summary"]["unique_files"] == 1
    assert collected["summary"]["additional_hard_links"] == 1
    assert collected["summary"]["apparent_bytes"] == 1024
    assert collected["summary"]["projected_wire_bytes"] == 1532
