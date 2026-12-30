#!/usr/bin/env python3
"""Read a Maildir++ domain's size distribution without opening message files."""

import argparse
import json
import os
import re
import stat
from datetime import datetime, timezone
from pathlib import Path

SIZES = re.compile(r"(?:^|,)([SW])=(\d{1,12})(?=,|:|$)")
MIB = 1024 * 1024
SCHEMA_VERSION = 1


def is_maildir(path):
    return all((path / child).is_dir() and not (path / child).is_symlink() for child in ("cur", "new"))


def profile(root):
    accounts = []
    inodes = set()
    vanished = unreadable = virtual_inferred = entries = 0
    for account in root.iterdir():
        if account.is_symlink() or not account.is_dir() or "@" not in account.name:
            continue
        if not is_maildir(account):
            accounts.append([])
            continue
        folders = []
        directories = [account] + [
            entry for entry in account.iterdir()
            if entry.name.startswith(".") and not entry.is_symlink() and is_maildir(entry)
        ]
        for directory in directories:
            messages = apparent = projected = largest = over_mib = 0
            for part in ("cur", "new"):
                for path in (directory / part).iterdir():
                    try:
                        file = path.stat(follow_symlinks=False)
                    except FileNotFoundError:
                        vanished += 1
                        continue
                    if not stat.S_ISREG(file.st_mode) or not file.st_size:
                        unreadable += 1
                        continue
                    recorded = {key: int(value) for key, value in SIZES.findall(path.name)}
                    if recorded.get("W"):
                        wire_size = recorded["W"]
                    else:
                        # Account for line-ending expansion when exact
                        # virtual size is absent. This is a sizing estimate.
                        wire_size = 2 * max(file.st_size, recorded.get("S", 0))
                        virtual_inferred += 1
                    size = max(file.st_size, wire_size)
                    messages += 1
                    apparent += file.st_size
                    projected += size
                    largest = max(largest, size)
                    over_mib += size > MIB
                    entries += 1
                    inodes.add((file.st_dev, file.st_ino))
            folders.append(
                {
                    "messages": messages,
                    "apparent_bytes": apparent,
                    "projected_wire_bytes": projected,
                    "largest_message_bytes": largest,
                    "messages_over_mib": over_mib,
                }
            )
        accounts.append(sorted(folders, key=lambda folder: tuple(folder.values()), reverse=True))
    accounts.sort(key=lambda folders: (len(folders), tuple(tuple(folder.values()) for folder in folders)), reverse=True)
    all_folders = [folder for account in accounts for folder in account]
    return {
        "schema_version": SCHEMA_VERSION,
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "accounts": accounts,
        "summary": {
            "accounts": len(accounts),
            "accounts_without_maildir": sum(not folders for folders in accounts),
            "folders": len(all_folders),
            "empty_folders": sum(not folder["messages"] for folder in all_folders),
            "message_entries": entries,
            "unique_files": len(inodes),
            "additional_hard_links": entries - len(inodes),
            "apparent_bytes": sum(folder["apparent_bytes"] for folder in all_folders),
            "projected_wire_bytes": sum(folder["projected_wire_bytes"] for folder in all_folders),
            "largest_message_bytes": max((folder["largest_message_bytes"] for folder in all_folders), default=0),
            "largest_folder_messages": max((folder["messages"] for folder in all_folders), default=0),
            "messages_over_mib": sum(folder["messages_over_mib"] for folder in all_folders),
            "inferred_wire_sizes": virtual_inferred,
            "disappeared_entries": vanished,
            "unsupported_entries": unreadable,
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("domain_maildir", type=Path)
    args = parser.parse_args()
    if args.domain_maildir.is_symlink() or not args.domain_maildir.is_dir():
        parser.error("domain Maildir must be an existing directory")
    try:
        result = profile(args.domain_maildir)
    except OSError:
        parser.exit(2, "Maildir inventory failed because a directory became unreadable or disappeared\n")
    print(json.dumps(result, sort_keys=True, indent=2))
    return int(not result["summary"]["accounts"] or bool(result["summary"]["unsupported_entries"]))


if __name__ == "__main__":
    raise SystemExit(main())
