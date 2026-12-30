"""Offline linkage of signed source dispositions to the private native RPM.

Security qualification and production promotion are separate. Reading verified
candidate artifacts never edits a lock, signs a package or approves deployment.
"""

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

CONTRACTS = (
    "authentication",
    "notification",
    "metadata",
    "storage_transition",
    "compression_reset",
    "quota",
    "standard_users",
)

PROMOTION_CONTRACTS = {
    "el10_deployment": (
        "package_install",
        "service_start",
        "service_restart",
        "reboot_persistence",
        "selinux_enforcing",
        "no_unexpected_denials",
    ),
    "push_delivery": (
        "candidate_smtp_delivery",
        "filtermail_delivery",
        "lmtp_delivery",
        "lua_hook",
        "notification_receiver",
        "staging_only",
    ),
    "legacy_updater": (
        "legacy_writer_inactive",
        "report_only_timer_active",
        "no_package_writes",
        "boot_state_preserved",
    ),
    "storage_rollback": (
        "quiesced_snapshot",
        "recovery_isolation",
        "staged_upgrade",
        "postwrite_reconciliation",
        "restored_restart_readback",
        "exact_mailbox_readback",
    ),
}
PROMOTION_HOLDS = {
    "el10_deployment": "full EL10 deployment package/service/SELinux acceptance is separate from the isolated native runtime",
    "push_delivery": "candidate SMTP, Filtermail and notification delivery require staging",
    "legacy_updater": "legacy updater must be migrated before production publication",
    "storage_rollback": "production storage transition and post-write rollback require operator review",
}
FINGERPRINT = re.compile(r"[0-9A-F]{40}")
SIGNATURE_OK = re.compile(
    r"^\s*(?:Header )?V\d+ \S+ Signature, key ID [0-9a-fA-F]+: OK\s*$",
    re.MULTILINE,
)


def sha(path):
    with Path(path).open("rb") as source:
        digest = hashlib.sha256()
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
        return digest.hexdigest()


def _command(arguments):
    try:
        return subprocess.run(
            arguments,
            check=True,
            capture_output=True,
            text=True,
            timeout=60,
            env={**os.environ, "LC_ALL": "C"},
        ).stdout
    except (OSError, subprocess.SubprocessError) as error:
        raise ValueError("isolated RPM release signature verification failed") from error


def _primary_fingerprints(listing):
    fingerprints = []
    primary = False
    for line in listing.splitlines():
        fields = line.split(":")
        kind = fields[0]
        if kind in {"sec", "ssb"}:
            raise ValueError("RPM release-key input must contain only a public key")
        if kind in {"pub", "sub"}:
            primary = kind == "pub"
        if kind == "fpr" and primary and len(fields) > 9:
            fingerprints.append(fields[9])
            primary = False
    return fingerprints


def _verify_rpm_signature(rpm_path, release_key, digest, fingerprint):
    """Verify the exact RPM with only the locked release identity trusted."""
    with tempfile.TemporaryDirectory(prefix="chatmail-rpm-verify-") as temporary:
        work = Path(temporary)
        package = work / "candidate.rpm"
        public_key = work / "release.asc"
        shutil.copyfile(rpm_path, package)
        shutil.copyfile(release_key, public_key)
        if sha(package) != digest:
            raise ValueError("RPM bytes changed during signature verification")
        listing = _command([
            "gpg", "--no-options", "--batch", "--homedir", temporary,
            "--with-colons", "--import-options", "show-only", "--dry-run",
            "--import", str(public_key),
        ])
        if _primary_fingerprints(listing) != [fingerprint]:
            raise ValueError("RPM release key fingerprint differs from the locked identity")
        database = str(work / "rpmdb")
        _command(["rpmkeys", "--dbpath", database, "--import", str(public_key)])
        signatures = _command([
            "rpmkeys", "--dbpath", database, "--checksig", "--verbose", str(package),
        ])
        # Some RPM versions also exit zero for unsigned packages with valid digests.
        if not SIGNATURE_OK.search(signatures):
            raise ValueError("RPM does not have a verified release signature")


def _valid_reconciliation(regression, reconciliation):
    if (
        not isinstance(reconciliation, dict)
        or regression.get("production_ready") is not False
        or any(
            not re.fullmatch(r"[0-9a-f]{64}", str(regression.get(name, "")))
            for name in ("rollback_extension_sha256", "rollback_helper_sha256", "augmented_harness_sha256")
        )
        or any(
            reconciliation.get(field) is not True
            for field in (
                "uidvalidity_uid_flags_date_and_payload_preserved",
                "legacy_restart_readback_passed",
                "candidate_maildir_unchanged",
            )
        )
    ):
        return False
    scope = reconciliation.get("scope")
    minimums = {
        "legacy_baseline_messages": 1,
        "accepted_after_cutover": 2,
        "reconciled_messages": 2,
    }
    if scope == "multiple preexisting mailboxes, preserved UID gaps and expunges":
        failed_replay = reconciliation.get("failed_replay")
        if (
            reconciliation.get("schema_version") != 2
            or reconciliation.get("phase") != "verified"
            or reconciliation.get("failed") != 0
            or reconciliation.get("verified_mailboxes") != reconciliation.get("mailboxes")
            or not isinstance(failed_replay, dict)
            or failed_replay.get("phase") != "replay"
            or failed_replay.get("failed") != 1
            or reconciliation.get("prewrite_snapshot_unchanged") is not True
            or reconciliation.get("failed_separate_copy_rejected") is not True
        ):
            return False
        minimums.update(
            accounts=2, mailboxes=4, removed_baseline_messages=1,
            changed_retained_flags=1, consumed_uid_gaps=1,
        )
    elif scope != "one preexisting INBOX, contiguous append only":
        return False
    return (
        all(
            type(reconciliation.get(field)) is int and reconciliation[field] >= minimum
            for field, minimum in minimums.items()
        )
        and reconciliation["reconciled_messages"] == reconciliation["accepted_after_cutover"]
    )


def verify(profile, manifest_path, rpm_path, regression_path=None, *, release_key=None):
    manifest_bytes = Path(manifest_path).read_bytes()
    manifest = json.loads(manifest_bytes)
    expected = profile["runtime"]
    if (
        manifest.get("profile") != profile["id"]
        or manifest.get("version") != expected["version"]
        or manifest.get("prefix") != expected["prefix"]
        or manifest.get("source_archives") != expected["source_archives"]
        or manifest.get("source_signer") != expected["source_signer"]
        or manifest.get("config_version") != expected["config_version"]
        or manifest.get("storage_version") != expected["storage_version"]
        or not re.fullmatch(r"[0-9a-f]{40}", manifest.get("source_revision", ""))
        or not manifest.get("source_files")
    ):
        raise ValueError(
            "bundled runtime source, profile or storage provenance mismatch"
        )
    rpm_sha256 = sha(rpm_path)
    if rpm_sha256 != manifest.get("rpm", {}).get("sha256") or Path(
        rpm_path
    ).name != manifest.get("rpm", {}).get("name"):
        raise ValueError("bundled runtime RPM bytes differ from build evidence")
    modules = set(manifest.get("modules", {}))
    if set(profile["required_modules"]) - modules:
        raise ValueError("bundled runtime is missing required native modules")
    if any(
        manifest.get("native_tests", {}).get(name) != "passed"
        for name in ("core", "pigeonhole")
    ):
        raise ValueError("bundled runtime native test evidence incomplete")
    result = {
        "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
        "rpm_sha256": rpm_sha256,
        "source_archives": manifest["source_archives"],
        "source_signer": manifest["source_signer"],
        "source_revision": manifest["source_revision"],
        "native_tests": manifest["native_tests"],
        "config_version": manifest["config_version"],
        "storage_version": manifest["storage_version"],
        "runtime_qualified": False,
        "rpm_signed": False,
    }
    if release_key is not None:
        fingerprint = profile.get("promotion", {}).get("rpm_signer_fingerprint")
        rpm = manifest["rpm"]
        if (
            not FINGERPRINT.fullmatch(str(fingerprint))
            or rpm.get("signed") is not True
            or rpm.get("signer_primary_fingerprint") != fingerprint
            or not re.fullmatch(r"[0-9a-f]{64}", str(rpm.get("unsigned_sha256")))
            or not re.fullmatch(r"[0-9a-f]{64}", str(rpm.get("unsigned_manifest_sha256")))
            or rpm.get("unsigned_sha256") == rpm_sha256
        ):
            raise ValueError("RPM signing manifest or reviewed release identity is missing")
        _verify_rpm_signature(rpm_path, release_key, rpm_sha256, fingerprint)
        result.update(
            rpm_signed=True,
            rpm_signer_fingerprint=fingerprint,
            unsigned_rpm_sha256=rpm["unsigned_sha256"],
            unsigned_manifest_sha256=rpm["unsigned_manifest_sha256"],
        )
    if regression_path:
        regression_bytes = Path(regression_path).read_bytes()
        regression = json.loads(regression_bytes)
        sources = profile.get("relay_profile_sources")
        if (
            not re.fullmatch(r"[0-9a-f]{40}", profile.get("relay_oid", ""))
            or regression.get("relay_oid") != profile["relay_oid"]
            or not isinstance(sources, dict)
            or not sources
            or regression.get("relay_profile_sources") != sources
        ):
            raise ValueError("runtime regression relay or integration sources differ from the pinned profile")
        if (
            regression.get("build_manifest_sha256") != result["manifest_sha256"]
            or regression.get("profile") != profile["id"]
            or regression.get("failed")
            or not regression.get("passed")
            or regression.get("synthetic_only") is not True
            or regression.get("external_network") is not False
            or any(
                regression.get("contracts", {}).get(name) is not True
                for name in CONTRACTS
            )
        ):
            raise ValueError(
                "runtime regression evidence is incomplete or belongs to another build"
            )
        result.update(
            runtime_qualified=True,
            relay_oid=profile["relay_oid"],
            regression_sha256=hashlib.sha256(regression_bytes).hexdigest(),
            contracts=regression["contracts"],
        )
        reconciliation = regression.get("storage_transition", {}).get("postwrite_reconciliation")
        if reconciliation is not None:
            if not _valid_reconciliation(regression, reconciliation):
                raise ValueError("synthetic rollback reconciliation evidence is incomplete")
            result["synthetic_postwrite_reconciliation"] = reconciliation
    return result


def _promotion_check(profile, name, path, evidence, now, maximum_days):
    from .runtime_security import fresh

    if path is None:
        return {"state": "missing"}
    promotion = profile.get("promotion", {})
    try:
        data = Path(path).read_bytes()
        receipt = json.loads(data)
        digest = hashlib.sha256(data).hexdigest()
    except (OSError, ValueError):
        return {"state": "invalid", "reason": "cannot read staging evidence"}
    status = {"sha256": digest}
    if not isinstance(receipt, dict) or not isinstance(receipt.get("contracts"), dict):
        return {**status, "state": "invalid", "reason": "unsupported staging evidence"}
    staging_target = promotion.get("staging_target")
    relay_revision = promotion.get("relay_revision")
    if (
        receipt.get("schema_version") != 1
        or receipt.get("check") != name
        or receipt.get("profile") != profile["id"]
        or not staging_target
        or staging_target == promotion.get("production_target")
        or receipt.get("staging_target") != staging_target
        or not re.fullmatch(r"[0-9a-f]{40}", str(relay_revision))
        or receipt.get("relay_revision") != relay_revision
        or not all(
            re.fullmatch(r"[0-9a-f]{64}", str(evidence.get(field)))
            and receipt.get(field) == evidence[field]
            for field in ("rpm_sha256", "manifest_sha256")
        )
        or not fresh({**receipt, "fetch_status": "ok"}, now, maximum_days)
    ):
        return {
            **status, "state": "invalid",
            "reason": "stale or different staging target, revision, or artifact",
        }
    if not all(
        receipt["contracts"].get(contract) is True
        for contract in PROMOTION_CONTRACTS[name]
    ):
        return {**status, "state": "invalid", "reason": "staging contracts incomplete"}
    if name == "push_delivery":
        mobile = receipt["contracts"].get("mobile_device_confirmed")
        status["mobile_device_confirmed"] = mobile is True
        status["mobile_device_waived"] = (
            mobile is False and promotion.get("mobile_device_waived") is True
        )
        if not (status["mobile_device_confirmed"] or status["mobile_device_waived"]):
            return {**status, "state": "invalid", "reason": "mobile delivery is unverified"}
    if digest != promotion.get("receipt_sha256", {}).get(name):
        return {**status, "state": "unreviewed"}
    return {**status, "state": "verified"}


def check(
    profile, facts, now=None, maximum_days=7, *, verified_build=None,
    promotion_receipts=None, production_target=None,
):
    from .runtime_security import fresh

    now = now or datetime.now(timezone.utc)
    findings, unresolved = [], list(profile.get("unresolved", []))
    runtime = profile["runtime"]
    evidence = (
        facts.get("build_evidence", {}) if verified_build is None else verified_build
    )
    source_bound = (
        facts.get("_file_sha256") == profile.get("source_dispositions_sha256")
        and bool(profile.get("source_dispositions_sha256"))
        and facts.get("profile") == profile["id"]
        and facts.get("source_archives") == runtime["source_archives"]
        and facts.get("source_signer") == runtime["source_signer"]
        and facts.get("required_config")
        == {
            "dovecot_config_version": runtime["config_version"],
            "dovecot_storage_version": runtime["storage_version"],
        }
    )
    binary_bound = (
        evidence.get("source_archives") == runtime["source_archives"]
        and evidence.get("source_signer") == runtime["source_signer"]
        and all(
            re.fullmatch(r"[0-9a-f]{64}", str(evidence.get(key, "")))
            for key in ("manifest_sha256", "rpm_sha256")
        )
        and evidence.get("storage_version") == runtime["storage_version"]
        and evidence.get("config_version") == runtime["config_version"]
        and all(
            evidence.get("native_tests", {}).get(name) == "passed"
            for name in ("core", "pigeonhole")
        )
    )
    fresh_source = fresh(facts, now, maximum_days)
    for advisory in facts.get("advisories", []):
        reviewed = advisory.get("source_evidence", [])
        known_sources = {item.get("url") for item in facts.get("sources", [])}
        valid = (
            fresh_source
            and source_bound
            and binary_bound
            and advisory.get("reason")
            and advisory.get("component") in ("core", "pigeonhole")
            and reviewed
            and all(
                item.get("url") in known_sources and item.get("path_or_boundary")
                for item in reviewed
            )
        )
        claim = advisory.get("claim")
        result = (
            claim
            if valid and claim in ("fixed", "not-applicable", "affected")
            else "unknown"
        )
        findings.append(
            {
                "id": advisory.get("id", "unidentified"),
                "state": result,
                "reason": advisory.get("reason")
                if valid
                else "source disposition, freshness or exact artifact linkage incomplete",
            }
        )
    inventory = facts.get("inventory", {})
    expected_ids = set(inventory.get("required_ids", []))
    observed_ids = {row["id"] for row in findings}
    for identifier in sorted(expected_ids - observed_ids):
        findings.append(
            {
                "id": identifier,
                "state": "unknown",
                "reason": "required source disposition absent",
            }
        )
    if not expected_ids or inventory.get("package") != "dovecot":
        findings.append(
            {
                "id": "security-inventory",
                "state": "unknown",
                "reason": "full primary-source inventory absent",
            }
        )
    if len(observed_ids) != len(findings):
        unresolved.append("duplicate or incomplete advisory dispositions")
    if not binary_bound:
        unresolved.append("exact native build/RPM linkage missing")
    if evidence.get("runtime_qualified") is not True:
        unresolved.append(
            "real relay authentication/notification/storage qualification missing"
        )
    promotion = profile.get("promotion", {})
    signature_verified = (
        verified_build is not None
        and evidence.get("rpm_signed") is True
        and FINGERPRINT.fullmatch(str(promotion.get("rpm_signer_fingerprint")))
        and evidence.get("rpm_signer_fingerprint") == promotion["rpm_signer_fingerprint"]
    )
    if not signature_verified:
        unresolved.append("candidate runtime package is unsigned")
    receipts = promotion_receipts or {}
    promotion_checks = {
        name: _promotion_check(
            profile, name, receipts.get(name), verified_build or {}, now, maximum_days,
        )
        for name in PROMOTION_CONTRACTS
    }
    unresolved.extend(
        PROMOTION_HOLDS[name]
        for name, status in promotion_checks.items()
        if status["state"] != "verified"
    )
    if (
        promotion.get("approved") is not True
        or not signature_verified
        or promotion.get("reviewed_manifest_sha256") != evidence.get("manifest_sha256")
        or promotion.get("reviewed_rpm_sha256") != evidence.get("rpm_sha256")
        or promotion.get("reviewed_regression_sha256") != evidence.get("regression_sha256")
        or not production_target
        or production_target != promotion.get("production_target")
    ):
        unresolved.append(
            "production promotion is not bound to this exact native artifact"
        )
    counts = {state: 0 for state in ("fixed", "not-applicable", "affected", "unknown")}
    counts.update(Counter(row["state"] for row in findings))
    source_qualified = not counts["unknown"] and not counts["affected"]
    qualified = source_qualified and evidence.get("runtime_qualified") is True
    return {
        "schema_version": 1,
        "profile": profile["id"],
        "core": runtime["version"],
        "security_counts": counts,
        "findings": sorted(findings, key=lambda row: row["id"]),
        "channels": [],
        "unresolved": sorted(set(unresolved)),
        "build_evidence": evidence,
        "rpm_signature_verified": bool(signature_verified),
        "promotion_checks": promotion_checks,
        "production_target": production_target,
        "source_security_qualified": source_qualified,
        "security_qualified": qualified,
        "runtime_qualified": evidence.get("runtime_qualified") is True,
        "deployable": qualified and not unresolved,
    }
