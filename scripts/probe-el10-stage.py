"""Check SMTP submission, LMTP storage and retry in the isolated relay VM."""

import argparse
from datetime import datetime, timezone
from email import message_from_bytes, policy
import gzip
import imaplib
import json
import os
from pathlib import Path
import re
import secrets
import smtplib
import ssl
import subprocess
import sys
import time

DOMAIN = "dc-stage.ansrlabs.org"
STATE = Path("/var/lib/chatmail-stage")
ROOT = Path("/etc/chatmail-stage")
MAIL = Path("/var/spool/chatmail-stage")
RECEIVER = STATE / "receiver"
SERVICES = tuple(
    f"chatmail-stage-{name}.service"
    for name in ("dovecot", "postfix", "filtermail", "metadata", "push")
)


def require(test, message):
    if not test:
        raise RuntimeError(message)


def poll(check, description, timeout=35):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if value := check():
            return value
        time.sleep(0.25)
    raise RuntimeError(f"staging check timed out: {description}")


def receiver_since(start):
    try:
        events = (RECEIVER / "events.jsonl").read_text().splitlines()
    except FileNotFoundError:
        return []
    return [entry["status"] for entry in map(json.loads, events) if entry["timestamp_ns"] >= start]


def maildir_message(recipient, message_id):
    for section in ("new", "cur"):
        for candidate in (MAIL / recipient / section).glob("*"):
            payload = candidate.read_bytes()
            if payload.startswith(b"\x1f\x8b"):
                payload = gzip.decompress(payload)
            msg = message_from_bytes(payload, policy=policy.default)
            if msg["Message-ID"] == message_id:
                return msg
    return None


def command(*argv):
    return subprocess.check_output(argv, text=True, timeout=30).strip()


def service_identities():
    identities = {}
    for name in SERVICES:
        facts = dict(
            row.split("=", 1)
            for row in command(
                "systemctl", "show", name,
                "-p", "ActiveState", "-p", "UnitFileState", "-p", "InvocationID",
            ).splitlines()
        )
        require(
            facts["ActiveState"] == "active" and facts["UnitFileState"] == "enabled"
            and re.fullmatch(r"[a-f0-9]{32}", facts["InvocationID"])
            and facts["InvocationID"] != "0" * 32,
            "staging service must be active and enabled",
        )
        identities[name] = facts["InvocationID"]
    return identities


def probe(startup_probe):
    require(
        Path("/etc/hostname").read_text().strip() == DOMAIN
        and command("getenforce") == "Enforcing",
        "expected isolated host with enforcing SELinux",
    )
    base = json.loads((STATE / "install.json").read_text())
    require(base["staging_target"] == DOMAIN, "staging receipt is for a different server")
    identities = service_identities()
    rpm_audit = {**os.environ, "TMPDIR": "/run/rpm-audit"}
    subprocess.run(["rpm", "-V", "chatmail-dovecot-runtime"], env=rpm_audit, check=True, timeout=30)
    try:
        supplied = json.loads(sys.stdin.read(8_193))
        sender_pass = supplied["mailprobe"]
        recipient_pass = supplied["mailrecipient"]
        require(all(isinstance(v, str) and v.isascii() for v in (sender_pass, recipient_pass)),
                "invalid staging credential input")
    except (ValueError, KeyError, TypeError):
        raise SystemExit("invalid staging probe credential input") from None
    sender = f"mailprobe@{DOMAIN}"
    recipient = f"mailrecipient@{DOMAIN}"
    tls = ssl.create_default_context(cafile=str(ROOT / "ca.pem"))
    tls.minimum_version = ssl.TLSVersion.TLSv1_3
    imaplib.Commands.setdefault("SETMETADATA", ("AUTH", "SELECTED"))
    token = "stage-test-receiver-for-mailrecipient"
    with imaplib.IMAP4_SSL("127.0.0.1", ssl_context=tls, timeout=10) as imap:
        imap.login(recipient, recipient_pass)
        status, caps = imap.capability()
        require(status == "OK" and b"XDELTAPUSH" in caps[0].split(), "IMAPS omitted XDELTAPUSH")
        status, _ = imap._simple_command("SETMETADATA", "INBOX", f'(/private/devicetoken "{token}")')
        require(status == "OK", "IMAP staging token registration failed")
    token_file = MAIL / recipient / "metadata.json"

    def registered():
        return token_file.exists() and set(json.loads(token_file.read_text())["devicetoken"]) == {token}

    poll(registered, "metadata proxy persisted the synthetic token")
    fixtures = Path(__file__).resolve().parents[1] / "chatmaild/src/chatmaild/tests/mail-data"
    fixture = (fixtures / "encrypted.eml").read_bytes()
    rejected = (fixtures / "fake-encrypted.eml").read_bytes()
    rejected = rejected.replace(b"{from_addr}", sender.encode()).replace(b"{to_addr}", recipient.encode())
    message_id = f"<stage-{secrets.token_hex(12)}@{DOMAIN}>"
    fixture = fixture.replace(b"{from_addr}", sender.encode()).replace(b"{to_addr}", recipient.encode())
    fixture = fixture.replace(b"{subject}", b"Staging relay qualification")
    fixture = re.sub(rb"(?mi)^Message-ID:[^\r\n]*", b"Message-ID: " + message_id.encode(), fixture, count=1)
    with smtplib.SMTP_SSL("127.0.0.1", 465, context=tls, timeout=15) as smtp:
        code, _ = smtp.mail(sender)
        if code == 250:
            code, _ = smtp.rcpt(recipient)
        require(code >= 400, "unauthenticated submission was accepted")
        smtp.rset()
        smtp.login(sender, sender_pass)
        limit = 200 * 1024 * 1024
        require(smtp.esmtp_features.get("size") == str(limit), "SMTP limit differs from the VPS")
        require(smtp.mail(sender, [f"SIZE={limit + 1}"])[0] == 552, "oversize mail accepted")
        smtp.rset()
        require(smtp.mail(sender, [f"SIZE={limit}"])[0] == 250, "mail at the limit refused")
        smtp.rset()
        require(smtp.mail(sender)[0] == 250, "staging envelope sender refused")
        require(smtp.rcpt("outside@example.invalid")[0] >= 500, "external recipient was accepted")
        smtp.rset()
        try:
            smtp.sendmail(sender, [recipient], rejected)
        except smtplib.SMTPDataError as exc:
            require(exc.smtp_code == 523, "outgoing Filtermail rejected with an unexpected SMTP status")
        else:
            raise RuntimeError("outgoing Filtermail accepted the nonencrypted fixture")
        flag = RECEIVER / "retry-next"
        flag.touch(exist_ok=False)
        start = time.time_ns()
        require(not smtp.sendmail(sender, [recipient], fixture), "staging SMTP recipient refused")
    message = poll(lambda: maildir_message(recipient, message_id), "filtered message reached LMTP mailbox")
    require(message.get_content_type() == "multipart/encrypted", "Filtermail did not preserve encrypted MIME")
    poll(lambda: receiver_since(start)[-2:] == [503, 200], "synthetic push retry reached local receiver")
    require(not flag.exists(), "staging receiver failed to consume the retry flag")
    with imaplib.IMAP4_SSL("127.0.0.1", ssl_context=tls, timeout=10) as imap:
        imap.login(recipient, recipient_pass)
        require(imap.select("INBOX", readonly=True)[0] == "OK", "IMAPS failed to read delivered mailbox")
        status, ids = imap.search(None, "HEADER", "Message-ID", message_id)
        require(status == "OK" and len(ids[0].split()) == 1, "delivery was absent or duplicated")
    now = datetime.now(timezone.utc).isoformat()
    boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    receipt = {
        key: base[key] for key in (
            "schema_version", "profile", "staging_target", "rpm_sha256", "manifest_sha256",
            "relay_revision", "rpm_signed", "working_tree_approved",
        )
    }
    receipt.update({
        "check": "push_delivery",
        "checked_at": now,
        "boot_id": boot_id,
        "message_id": message_id,
        "contracts": {
            "candidate_smtp_delivery": True,
            "filtermail_delivery": True,
            "lmtp_delivery": True,
            "lua_hook": True,
            "notification_receiver": True,
            "staging_only": True,
        },
        "provider": "loopback synthetic receiver",
        "mobile_device_confirmed": False,
        "observed_startup_phase": startup_probe,
        "service_invocations": identities,
    })
    require(service_identities() == identities, "a staging service restarted during qualification")
    if startup_probe == "reboot":
        require(base["boot_id"] != boot_id, "reboot probe ran on original boot")
    print(json.dumps(receipt))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--phase", choices=("initial", "restart", "reboot"), required=True)
    probe(parser.parse_args().phase)
