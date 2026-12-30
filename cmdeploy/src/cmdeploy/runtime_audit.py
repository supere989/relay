"""Read-only CLI for captured runtime evidence; deployment is a separate action."""

import argparse
import hashlib
import json
from pathlib import Path

from .runtime_security import check, load_lock


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lock")
    parser.add_argument("--facts")
    parser.add_argument("--profile", default="alma10-relay113-candidate")
    parser.add_argument("--output")
    parser.add_argument("--summary")
    parser.add_argument("--gate", action="store_true")
    parser.add_argument("--build-manifest")
    parser.add_argument("--runtime-rpm")
    parser.add_argument("--regression")
    parser.add_argument("--release-key", help="public key for the locked RPM signing fingerprint")
    parser.add_argument(
        "--promotion-receipt", action="append", default=[], metavar="CHECK=FILE",
        help="reviewed staging receipt for a native release check",
    )
    parser.add_argument("--production-target", help="hostname for the proposed production deployment")
    args = parser.parse_args()
    lock = load_lock(args.lock)
    facts = None
    if args.facts:
        source = Path(args.facts).read_bytes()
        facts = json.loads(source)
        facts["_file_sha256"] = hashlib.sha256(source).hexdigest()
    verified_build = None
    receipts = {}
    if any((args.build_manifest, args.runtime_rpm, args.regression, args.release_key,
            args.promotion_receipt, args.production_target)):
        if not (args.facts and args.build_manifest and args.runtime_rpm):
            parser.error(
                "native evidence requires --facts, --build-manifest and --runtime-rpm"
            )
        from .runtime_bundle import PROMOTION_CONTRACTS, verify

        for item in args.promotion_receipt:
            name, _, path = item.partition("=")
            if name not in PROMOTION_CONTRACTS or not path or name in receipts:
                parser.error("supply at most one CHECK=FILE receipt for each known native check")
            receipts[name] = path
        profile = lock["profiles"].get(args.profile, {})
        if profile.get("runtime_kind") != "bundled-upstream":
            parser.error("native release evidence requires a bundled-upstream profile")
        try:
            verified_build = verify(
                profile, args.build_manifest, args.runtime_rpm,
                args.regression, release_key=args.release_key,
            )
        except (OSError, ValueError) as error:
            parser.error(str(error))
    report = check(
        lock, args.profile, facts=facts, verified_build=verified_build,
        promotion_receipts=receipts, production_target=args.production_target,
    )
    content = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        Path(args.output).write_text(content)
    else:
        print(content, end="")
    if args.summary:
        counts = report["security_counts"]
        summary = (
            f"### Runtime candidate: {report['profile']}\n\n"
            f"Security: {counts['fixed']} fixed, {counts['not-applicable']} not applicable, "
            f"{counts['affected']} affected, {counts['unknown']} unknown.\n\n"
            f"Deployable: {report['deployable']}. Unresolved contracts: {len(report['unresolved'])}.\n"
        )
        with Path(args.summary).open("a") as output:
            output.write(summary)
    return 1 if args.gate and not report["deployable"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
