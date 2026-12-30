import hashlib
import json
from copy import deepcopy
from datetime import datetime, timezone

import pytest

from cmdeploy import runtime_bundle
from cmdeploy.runtime_bundle import CONTRACTS, PROMOTION_CONTRACTS, check, sha, verify
from cmdeploy.runtime_security import load_lock

ID = "upstream-2.4.5-alma10-x86_64"
NOW = datetime(2026, 11, 16, tzinfo=timezone.utc)
FINGERPRINT = "0123456789ABCDEF0123456789ABCDEF01234567"


def setup_bundle(tmp_path):
    profile = deepcopy(load_lock()["profiles"][ID])
    runtime = profile["runtime"]
    rpm = tmp_path / "synthetic.rpm"
    rpm.write_bytes(b"synthetic candidate payload")
    manifest = {
        "profile": ID,
        "version": runtime["version"],
        "prefix": runtime["prefix"],
        "source_archives": runtime["source_archives"],
        "source_signer": runtime["source_signer"],
        "config_version": runtime["config_version"],
        "storage_version": runtime["storage_version"],
        "source_revision": "a" * 40,
        "source_files": {"recipe.py": "b" * 64},
        "native_tests": {"core": "passed", "pigeonhole": "passed"},
        "modules": {name: "private/" + name for name in profile["required_modules"]},
        "rpm": {
            "name": rpm.name,
            "sha256": hashlib.sha256(rpm.read_bytes()).hexdigest(),
            "signed": False,
        },
    }
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(manifest))
    return profile, path, rpm, manifest


def facts(profile):
    runtime = profile["runtime"]
    return {
        "profile": ID,
        "_file_sha256": profile["source_dispositions_sha256"],
        "checked_at": "2026-11-16",
        "fetch_status": "ok",
        "source_archives": runtime["source_archives"],
        "source_signer": runtime["source_signer"],
        "required_config": {
            "dovecot_config_version": "2.4.5",
            "dovecot_storage_version": "2.4.5",
        },
        "sources": [{"url": "https://publisher.test/advisory"}],
        "inventory": {"package": "dovecot", "required_ids": ["CVE-2026-40017"]},
        "advisories": [
            {
                "id": "CVE-2026-40017",
                "claim": "fixed",
                "component": "core",
                "reason": "reviewed publisher/source disposition",
                "source_evidence": [
                    {
                        "url": "https://publisher.test/advisory",
                        "path_or_boundary": "/fixed",
                    }
                ],
            }
        ],
    }


def test_source_dispositions_alone_cannot_qualify_binary(tmp_path):
    profile, _, _, _ = setup_bundle(tmp_path)
    report = check(profile, facts(profile), NOW)
    assert report["security_counts"]["unknown"] == 1
    assert not report["security_qualified"]


def test_native_source_linkage_without_storage_runtime_proof_is_not_full_security(
    tmp_path,
):
    profile, path, rpm, _ = setup_bundle(tmp_path)
    source = facts(profile)
    source["build_evidence"] = verify(profile, path, rpm)
    report = check(profile, source, NOW)
    assert report["security_counts"]["fixed"] == 1
    assert report["source_security_qualified"]
    assert not report["security_qualified"]
    assert not report["runtime_qualified"] and not report["deployable"]
    assert "candidate runtime package is unsigned" in report["unresolved"]


def test_runtime_requires_exact_build_hash_and_all_contracts(tmp_path):
    profile, path, rpm, _ = setup_bundle(tmp_path)
    regression = tmp_path / "regression.json"
    result = {
        "profile": ID,
        "relay_oid": profile["relay_oid"],
        "relay_profile_sources": profile["relay_profile_sources"],
        "build_manifest_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "passed": 20,
        "synthetic_only": True,
        "external_network": False,
        "contracts": dict.fromkeys(CONTRACTS, True),
    }
    regression.write_text(json.dumps(result))
    evidence = verify(profile, path, rpm, regression)
    assert evidence["runtime_qualified"]
    source = facts(profile)
    source["build_evidence"] = evidence
    report = check(profile, source, NOW)
    assert report["source_security_qualified"] and report["security_qualified"]
    assert not report["deployable"]
    for key, value in (
        ("build_manifest_sha256", "wrong"),
        ("relay_oid", "a" * 40),
        ("relay_profile_sources", {}),
        ("contracts", {}),
        ("failed", 1),
    ):
        changed = {**result, key: value}
        regression.write_text(json.dumps(changed))
        with pytest.raises(ValueError, match="regression"):
            verify(profile, path, rpm, regression)


def test_changed_rpm_missing_module_storage_and_signer_rejected(tmp_path):
    profile, path, rpm, manifest = setup_bundle(tmp_path)
    for key, value in (
        ("modules", {}),
        ("storage_version", "2.4.0"),
        ("source_signer", "wrong"),
    ):
        path.write_text(json.dumps({**manifest, key: value}))
        with pytest.raises(ValueError):
            verify(profile, path, rpm)
    path.write_text(json.dumps(manifest))
    rpm.write_bytes(b"changed payload")
    with pytest.raises(ValueError, match="RPM bytes"):
        verify(profile, path, rpm)


def test_synthetic_reconciliation_receipt_preserves_production_hold(tmp_path):
    profile, path, rpm, _ = setup_bundle(tmp_path)
    reconciliation = {
        "legacy_baseline_messages": 2,
        "accepted_after_cutover": 2,
        "reconciled_messages": 2,
        "uidvalidity_uid_flags_date_and_payload_preserved": True,
        "legacy_restart_readback_passed": True,
        "candidate_maildir_unchanged": True,
        "scope": "one preexisting INBOX, contiguous append only",
    }
    receipt = {
        "profile": ID,
        "relay_oid": profile["relay_oid"],
        "relay_profile_sources": profile["relay_profile_sources"],
        "build_manifest_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "passed": 21,
        "synthetic_only": True,
        "external_network": False,
        "production_ready": False,
        "contracts": dict.fromkeys(CONTRACTS, True),
        "storage_transition": {"postwrite_reconciliation": reconciliation},
        "rollback_extension_sha256": "a" * 64,
        "rollback_helper_sha256": "b" * 64,
        "augmented_harness_sha256": "c" * 64,
    }
    regression = tmp_path / "rollback-regression.json"
    regression.write_text(json.dumps(receipt))
    evidence = verify(profile, path, rpm, regression)
    assert evidence["synthetic_postwrite_reconciliation"] == reconciliation
    source = facts(profile)
    source["build_evidence"] = evidence
    report = check(profile, source, NOW)
    assert not report["deployable"]
    assert "production storage transition and post-write rollback require operator review" in report["unresolved"]

    reconciliation["reconciled_messages"] = 1
    regression.write_text(json.dumps(receipt))
    with pytest.raises(ValueError, match="rollback reconciliation evidence"):
        verify(profile, path, rpm, regression)


def test_multi_mailbox_receipt_requires_resume_and_snapshot_checks():
    receipt = {
        "schema_version": 2,
        "scope": "multiple preexisting mailboxes, preserved UID gaps and expunges",
        "legacy_baseline_messages": 12,
        "accounts": 2,
        "mailboxes": 4,
        "verified_mailboxes": 4,
        "accepted_after_cutover": 6,
        "reconciled_messages": 6,
        "removed_baseline_messages": 4,
        "changed_retained_flags": 4,
        "consumed_uid_gaps": 8,
        "failed": 0,
        "phase": "verified",
        "prewrite_snapshot_unchanged": True,
        "failed_separate_copy_rejected": True,
        "failed_replay": {"phase": "replay", "failed": 1},
        "uidvalidity_uid_flags_date_and_payload_preserved": True,
        "legacy_restart_readback_passed": True,
        "candidate_maildir_unchanged": True,
    }
    regression = {
        "production_ready": False,
        "rollback_extension_sha256": "a" * 64,
        "rollback_helper_sha256": "b" * 64,
        "augmented_harness_sha256": "c" * 64,
    }
    assert runtime_bundle._valid_reconciliation(regression, receipt)
    for field, value in (
        ("verified_mailboxes", 3),
        ("prewrite_snapshot_unchanged", False),
        ("consumed_uid_gaps", 0),
        ("failed_replay", {}),
    ):
        assert not runtime_bundle._valid_reconciliation(regression, {**receipt, field: value})


def test_stale_failed_missing_inventory_or_changed_fact_receipt_is_unknown(tmp_path):
    profile, path, rpm, _ = setup_bundle(tmp_path)
    original = facts(profile)
    original["build_evidence"] = verify(profile, path, rpm)
    for key, value in (
        ("fetch_status", "network-failed"),
        ("checked_at", "2026-01-01"),
        ("_file_sha256", "0" * 64),
        ("inventory", {}),
    ):
        changed = {**original, key: value}
        assert check(profile, changed, NOW)["security_counts"]["unknown"] >= 1


def signed_bundle(tmp_path):
    profile, path, rpm, manifest = setup_bundle(tmp_path)
    profile["promotion"]["rpm_signer_fingerprint"] = FINGERPRINT
    manifest["rpm"].update(
        signed=True, unsigned_sha256="f" * 64,
        unsigned_manifest_sha256="e" * 64,
        signer_primary_fingerprint=FINGERPRINT,
    )
    path.write_text(json.dumps(manifest))
    public_key = tmp_path / "release.asc"
    public_key.write_text("fixture public key")
    return profile, path, rpm, public_key


def test_manifest_signature_flag_needs_independent_verification(tmp_path, monkeypatch):
    profile, path, rpm, key = signed_bundle(tmp_path)
    assert not verify(profile, path, rpm)["rpm_signed"]

    calls = []
    signature = "    Header V4 RSA/SHA256 Signature, key ID 23456789: OK"

    def command(arguments):
        calls.append(arguments)
        if arguments[0] == "gpg":
            return f"pub:-:3072:1::::::::\nfpr:::::::::{FINGERPRINT}:"
        if "--checksig" in arguments:
            return signature
        return ""

    monkeypatch.setattr(runtime_bundle, "_command", command)
    evidence = verify(profile, path, rpm, release_key=key)
    assert evidence["rpm_signed"] and evidence["rpm_signer_fingerprint"] == FINGERPRINT
    assert [call[0] for call in calls] == ["gpg", "rpmkeys", "rpmkeys"]
    assert calls[1][1:3] == calls[2][1:3]
    assert calls[1][1] == "--dbpath"

    signature = "    Payload SHA256 digest: OK"
    with pytest.raises(ValueError, match="verified release signature"):
        verify(profile, path, rpm, release_key=key)


def test_signature_rejects_extra_or_untrusted_public_keys(tmp_path, monkeypatch):
    profile, path, rpm, key = signed_bundle(tmp_path)
    for extra_listing in ("", f"\npub:-:3072:1::::::::\nfpr:::::::::{FINGERPRINT}:"):
        monkeypatch.setattr(
            runtime_bundle, "_command",
            lambda arguments: f"pub:-:3072:1::::::::\nfpr:::::::::{'A' * 40}:" + extra_listing,
        )
        with pytest.raises(ValueError, match="release key fingerprint"):
            verify(profile, path, rpm, release_key=key)


def reviewed_promotion(tmp_path, monkeypatch):
    profile, path, rpm, key = signed_bundle(tmp_path)
    regression = tmp_path / "signed-regression.json"
    regression.write_text(json.dumps({
        "profile": ID,
        "relay_oid": profile["relay_oid"],
        "relay_profile_sources": profile["relay_profile_sources"],
        "build_manifest_sha256": sha(path),
        "passed": 21,
        "synthetic_only": True,
        "external_network": False,
        "contracts": dict.fromkeys(CONTRACTS, True),
    }))
    monkeypatch.setattr(runtime_bundle, "_verify_rpm_signature", lambda *args: None)
    build = verify(profile, path, rpm, regression, release_key=key)
    promotion = profile["promotion"]
    promotion.update(
        approved=True,
        reviewed_manifest_sha256=sha(path),
        reviewed_rpm_sha256=sha(rpm),
        reviewed_regression_sha256=sha(regression),
        staging_target="staging.example.invalid",
        production_target="production.example.invalid",
        relay_revision="b" * 40,
        receipt_sha256={},
        mobile_device_waived=False,
    )
    receipts = {}
    for name, required in PROMOTION_CONTRACTS.items():
        receipt_path = tmp_path / f"{name}.json"
        contracts = dict.fromkeys(required, True)
        if name == "push_delivery":
            contracts["mobile_device_confirmed"] = True
        receipt_path.write_text(json.dumps({
            "check": name,
            "schema_version": 1,
            "checked_at": "2026-11-16T00:00:00Z",
            "profile": ID,
            "staging_target": promotion["staging_target"],
            "relay_revision": promotion["relay_revision"],
            "rpm_sha256": sha(rpm),
            "manifest_sha256": sha(path),
            "contracts": contracts,
        }))
        receipts[name] = receipt_path
        promotion["receipt_sha256"][name] = sha(receipt_path)
    return profile, build, receipts


def test_promotion_requires_reviewed_exact_artifact_and_target(tmp_path, monkeypatch):
    profile, build, receipts = reviewed_promotion(tmp_path, monkeypatch)
    source = facts(profile)
    arguments = {
        "verified_build": build,
        "promotion_receipts": receipts,
        "production_target": profile["promotion"]["production_target"],
    }
    report = check(profile, source, NOW, **arguments)
    assert report["deployable"]
    assert report["rpm_signature_verified"]
    assert all(item["state"] == "verified" for item in report["promotion_checks"].values())
    assert not check(profile, source, NOW, **{**arguments, "production_target": "other"})["deployable"]
    profile["promotion"]["reviewed_regression_sha256"] = "0" * 64
    assert not check(profile, source, NOW, **arguments)["deployable"]


def test_captured_facts_cannot_assert_rpm_signature_for_promotion(tmp_path, monkeypatch):
    profile, build, receipts = reviewed_promotion(tmp_path, monkeypatch)
    source = facts(profile)
    source["build_evidence"] = build
    report = check(
        profile, source, NOW, promotion_receipts=receipts,
        production_target=profile["promotion"]["production_target"],
    )
    assert report["runtime_qualified"]
    assert not report["rpm_signature_verified"]
    assert not report["deployable"]


@pytest.mark.parametrize(
    "field,value",
    [
        ("manifest_sha256", "0" * 64),
        ("rpm_sha256", "0" * 64),
        ("relay_revision", "b" * 39 + "c"),
        ("staging_target", "production.example.invalid"),
        ("checked_at", "2026-11-01"),
        ("contracts", {}),
    ],
)
def test_pin_does_not_override_failed_or_stale_stage_checks(tmp_path, monkeypatch, field, value):
    profile, build, receipts = reviewed_promotion(tmp_path, monkeypatch)
    name = "el10_deployment"
    path = receipts[name]
    receipt = {**json.loads(path.read_text()), field: value}
    path.write_text(json.dumps(receipt))
    profile["promotion"]["receipt_sha256"][name] = sha(path)
    report = check(
        profile, facts(profile), NOW, verified_build=build, promotion_receipts=receipts,
        production_target=profile["promotion"]["production_target"],
    )
    assert report["promotion_checks"][name]["state"] == "invalid"
    assert not report["deployable"]


def test_device_waiver_preserves_actual_result_and_requires_review(tmp_path, monkeypatch):
    profile, build, receipts = reviewed_promotion(tmp_path, monkeypatch)
    name = "push_delivery"
    path = receipts[name]
    receipt = json.loads(path.read_text())
    receipt["contracts"]["mobile_device_confirmed"] = False
    path.write_text(json.dumps(receipt))
    profile["promotion"]["receipt_sha256"][name] = sha(path)
    arguments = {
        "verified_build": build,
        "promotion_receipts": receipts,
        "production_target": profile["promotion"]["production_target"],
    }
    assert not check(profile, facts(profile), NOW, **arguments)["deployable"]
    profile["promotion"]["mobile_device_waived"] = True
    result = check(profile, facts(profile), NOW, **arguments)
    assert result["deployable"]
    observation = result["promotion_checks"][name]
    assert not observation["mobile_device_confirmed"]
    assert observation["mobile_device_waived"]

    # A valid observation needs matching review of its exact bytes.
    path.write_text(json.dumps(receipt, indent=2))
    result = check(profile, facts(profile), NOW, **arguments)
    assert result["promotion_checks"][name]["state"] == "unreviewed"
    assert not result["deployable"]
