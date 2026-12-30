"""Install and qualify the private relay on a clean, designated AlmaLinux VM."""

import argparse
from datetime import datetime, timezone
from hashlib import file_digest
import imaplib
import json
import os
from pathlib import Path
import pwd
import grp
import shutil
import smtplib
import ssl
import subprocess
import sys
import tempfile
import time

SOURCE = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(SOURCE / f"{name}/src") for name in ("chatmaild", "cmdeploy")]
from chatmaild.config import read_config  # noqa: E402
from chatmaild.doveauth import encrypt_password  # noqa: E402
from cmdeploy.el10_stage import (  # noqa: E402
    CONFIG_ROOT,
    DOMAIN,
    MAIL_ROOT,
    OUTGOING,
    POSTFIX_ROOT,
    REINJECT,
    SIZE_LIMIT,
    mirror_dovecot_limit,
    render_postfix,
    validate_localparts,
)
from cmdeploy.pins import FILTERMAIL_ARTIFACTS  # noqa: E402
from cmdeploy.runtime24 import Runtime24Paths, render  # noqa: E402

ROOT = Path(CONFIG_ROOT)
POSTFIX = Path(POSTFIX_ROOT)
MAIL = Path(MAIL_ROOT)
PERSIST = Path("/var/lib/chatmail-stage")
UNITS = Path("/etc/systemd/system")
KEY_RUN = Path("/run/chatmail-stage-keys")
RPM_AUDIT = Path("/run/rpm-audit")
CANDIDATE = "/opt/chatmail-dovecot/2.4.5"
CA = ROOT / "ca.pem"
CERT = ROOT / "tls.pem"
PYTHON = "/usr/bin/python3"
PRIVATE_UNITS = (
    "chatmail-stage-keys.service",
    "chatmail-stage-push.service",
    "chatmail-stage-metadata.service",
    "chatmail-stage-lastlogin.service",
    "chatmail-stage-doveauth.service",
    "chatmail-stage-dovecot.service",
    "chatmail-stage-filtermail.service",
    "chatmail-stage-postfix.service",
)


def run(*argv, **kwargs):
    return subprocess.run(argv, check=True, timeout=120, **kwargs)


def output(*argv):
    return run(*argv, text=True, stdout=subprocess.PIPE).stdout.strip()


def require_ready():
    """Do actual TLS exchanges before a stage can report service readiness."""
    tls = ssl.create_default_context(cafile=str(CA))
    tls.minimum_version = ssl.TLSVersion.TLSv1_3
    end = time.monotonic() + 25
    while time.monotonic() < end:
        try:
            for unit in PRIVATE_UNITS:
                run("systemctl", "is-active", "--quiet", unit)
            with imaplib.IMAP4_SSL("127.0.0.1", ssl_context=tls, timeout=3) as imap:
                status, values = imap.capability()
                if status != "OK" or b"XDELTAPUSH" not in values[0].split():
                    raise RuntimeError("missing XDELTAPUSH")
            with smtplib.SMTP_SSL("127.0.0.1", 465, context=tls, timeout=3) as smtp:
                status, _ = smtp.ehlo()
                if status != 250 or not smtp.has_extn("auth"):
                    raise RuntimeError("missing TLS submission authentication")
            return
        except (OSError, RuntimeError, subprocess.CalledProcessError,
                imaplib.IMAP4.error, smtplib.SMTPException):
            time.sleep(0.5)
    raise RuntimeError("staging services failed verified IMAPS and SMTPS readiness")


def digest(path):
    with path.open("rb") as handle:
        return file_digest(handle, "sha256").hexdigest()


def write(path, contents, mode=0o644):
    path = Path(path)
    with path.open("x", encoding="utf-8") as handle:
        os.fchmod(handle.fileno(), mode)
        handle.write(contents)


def directory(path, mode=0o755, user="root", group="root"):
    path = Path(path)
    path.mkdir(mode=mode)
    os.chown(path, pwd.getpwnam(user).pw_uid, grp.getgrnam(group).gr_gid)
    os.chmod(path, mode)


def guarded_host():
    if os.geteuid() or Path("/etc/hostname").read_text().strip() != DOMAIN:
        raise SystemExit("staging installer requires root on the exact staging hostname")
    release = {
        key: value.strip('"')
        for key, value in (
            line.split("=", 1)
            for line in Path("/etc/os-release").read_text().splitlines()
            if "=" in line
        )
    }
    if release.get("ID") != "almalinux" or release.get("VERSION_ID", "").split(".")[0] != "10":
        raise SystemExit("staging installer requires AlmaLinux 10")
    if output("getenforce") != "Enforcing" or not Path("/run/systemd/system").is_dir():
        raise SystemExit("staging installer requires enforcing SELinux and systemd")


def configure_rpm_audit():
    vendor = output("rpm", "-q", "--qf", "%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}", "dovecot")
    if vendor != "1:2.3.21-22.el10_3.x86_64":
        raise SystemExit("staging requires the reviewed matching AlmaLinux Dovecot package")
    directory(RPM_AUDIT, mode=0o700)
    run("semanage", "fcontext", "-a", "-t", "rpm_var_lib_t", "/run/rpm-audit(/.*)?")
    run("restorecon", "-RF", str(RPM_AUDIT))
    os.environ["TMPDIR"] = str(RPM_AUDIT)


def guard_fresh_host():
    guard_paths = (
        ROOT,
        MAIL,
        POSTFIX,
        PERSIST,
        Path(CANDIDATE),
        Path("/etc/chatmail-nocreate"),
        Path("/etc/dkimkeys"),
        Path("/home/vmail/mail"),
        Path("/usr/local/lib/chatmaild"),
        Path("/etc/systemd/system/dovecot-upgrade.timer"),
    )
    if any(path.exists() or path.is_symlink() for path in guard_paths):
        raise SystemExit("staging installer refuses an existing relay or partial installation")
    for name in ("postfix.service", "dovecot.service", *PRIVATE_UNITS):
        state = output("systemctl", "show", "-p", "ActiveState", "--value", name)
        enabled = output("systemctl", "show", "-p", "UnitFileState", "--value", name)
        if state != "inactive" or enabled in ("enabled", "enabled-runtime"):
            raise SystemExit(f"staging installer refuses a configured mail service: {name}")


def read_mailboxes():
    try:
        credentials = json.loads(sys.stdin.read(16_385))
    except (ValueError, RecursionError):
        raise SystemExit("invalid staging credential input") from None
    if not isinstance(credentials, dict):
        raise SystemExit("invalid staging credential input")
    validate_localparts(list(credentials))
    if any(
        not isinstance(value, str)
        or not 16 <= len(value) <= 100
        or not value.isascii()
        or not value.isprintable()
        for value in credentials.values()
    ):
        raise SystemExit("invalid staging credential input")
    return credentials


def trusted_package(args, manifest, rpm):
    actual_sha = digest(rpm)
    if manifest["rpm"]["sha256"] != actual_sha:
        raise SystemExit("runtime RPM digest differs from manifest")
    evr = output("rpm", "-qp", "--qf", "%{NAME} %{VERSION} %{ARCH}", str(rpm))
    if evr != "chatmail-dovecot-runtime 2.4.5 x86_64":
        raise SystemExit("runtime package identity mismatch")
    if args.unsigned_lab:
        if manifest["rpm"].get("signed") is not False:
            raise SystemExit("select signed verification for a signed runtime")
    else:
        if not (args.verify_script and args.public_key and args.fingerprint):
            raise SystemExit("signed staging requires verifier, public key, and fingerprint")
        run(
            PYTHON, str(args.verify_script), "verify",
            "--artifacts", str(args.artifacts),
            "--public-key", str(args.public_key),
            "--fingerprint", args.fingerprint,
        )
        if manifest["rpm"].get("signed") is not True:
            raise SystemExit("verified runtime manifest is missing signed status")
    return actual_sha


def create_crypto_credentials():
    # Both private keys first exist in an anonymous RAM-backed file. Only the
    # host-encrypted service credentials persist after provisioning.
    with (
        tempfile.TemporaryFile(dir="/dev/shm") as ca_key,
        tempfile.TemporaryFile(dir="/dev/shm") as tls_key,
        tempfile.TemporaryDirectory(dir="/run") as scratch,
    ):
        ca_fd = f"/proc/self/fd/{ca_key.fileno()}"
        tls_fd = f"/proc/self/fd/{tls_key.fileno()}"
        requests = Path(scratch)
        write(
            requests / "extensions",
            "basicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=serverAuth\n"
            f"subjectAltName=DNS:{DOMAIN},IP:127.0.0.1\n",
        )
        quiet = {"stderr": subprocess.DEVNULL}
        run(
            "openssl", "req", "-x509", "-newkey", "rsa:3072", "-noenc",
            "-days", "14", "-subj", "/CN=Chatmail EL10 staging CA",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-keyout", ca_fd, "-out", str(CA), pass_fds=(ca_key.fileno(),), **quiet,
        )
        run(
            "openssl", "req", "-new", "-newkey", "rsa:3072", "-noenc",
            "-subj", f"/CN={DOMAIN}", "-keyout", tls_fd, "-out", str(requests / "tls.csr"),
            pass_fds=(tls_key.fileno(),), **quiet,
        )
        run(
            "openssl", "x509", "-req", "-in", str(requests / "tls.csr"),
            "-CA", str(CA), "-CAkey", ca_fd, "-set_serial", "1", "-days", "14",
            "-extfile", str(requests / "extensions"), "-out", str(CERT),
            pass_fds=(ca_key.fileno(),), **quiet,
        )
        tls_key.seek(0)
        run(
            "systemd-creds", "encrypt", "--with-key=host", "--name=tls.pem",
            "-", str(ROOT / "tls.cred"), stdin=tls_key,
        )
    with tempfile.TemporaryFile(dir="/dev/shm") as dkim:
        run("openssl", "genrsa", "2048", stdout=dkim)
        dkim.seek(0)
        run(
            "systemd-creds", "encrypt", "--with-key=host", "--name=opendkim.private",
            "-", str(ROOT / "dkim.cred"), stdin=dkim,
        )


def units():
    def service(name, argv, *, after="", options="", kind="simple"):
        ordering = f"Requires={after}\nAfter={after}\n" if after else ""
        return (
            f"[Unit]\nDescription={name}\n{ordering}\n"
            f"[Service]\nType={kind}\n{options}ExecStart={argv}\n"
            "[Install]\nWantedBy=multi-user.target\n"
        )

    script = CONFIG_ROOT + "/stage-el10-services.py"
    common = "UMask=0077\nUser=vmail\nGroup=vmail\nRestart=on-failure\n"
    start_key = (
        "RemainAfterExit=yes\n"
        "UMask=0077\nRuntimeDirectory=chatmail-stage-keys\n"
        "RuntimeDirectoryPreserve=yes\n"
        f"LoadCredentialEncrypted=tls.pem:{CONFIG_ROOT}/tls.cred\n"
        f"LoadCredentialEncrypted=opendkim.private:{CONFIG_ROOT}/dkim.cred\n"
        "ExecStartPre=/usr/bin/install -d -m 0700 /run/rpm-audit\n"
        "ExecStartPre=/usr/sbin/restorecon -RF /run/rpm-audit\n"
        f"ExecStopPost={PYTHON} {script} clear-keys\n"
    )
    ini = CONFIG_ROOT + "/chatmail.ini"
    package_env = "Environment=PYTHONPATH=/etc/chatmail-stage/source\n"
    labeling = "ExecStartPre=+/usr/sbin/restorecon -RF /run/"
    return dict(
        zip(PRIVATE_UNITS, (
            service("Staging TLS and DKIM runtime keys", f"{PYTHON} {script} keys",
                    options=start_key, kind="oneshot"),
            service("Staging local push receiver", f"{PYTHON} {script} push",
                    options=common + "StateDirectory=chatmail-stage/receiver\n"),
            service("Staging Chatmail metadata", f"{PYTHON} {script} metadata",
                    after="chatmail-stage-push.service", options=common + package_env
                    + "RuntimeDirectory=chatmail-stage-metadata\n"
                    + labeling + "chatmail-stage-metadata\n"),
            service("Staging Chatmail last login", f"{PYTHON} {script} lastlogin",
                    options=common + package_env + "RuntimeDirectory=chatmail-stage-lastlogin\n"
                    + labeling + "chatmail-stage-lastlogin\n"),
            service("Staging Chatmail account policy", f"{PYTHON} {script} auth",
                    options=common + package_env),
            service("Staging private Dovecot", f"{CANDIDATE}/sbin/dovecot -F -c {CONFIG_ROOT}/dovecot.conf",
                    after="chatmail-stage-keys.service chatmail-stage-metadata.service "
                    "chatmail-stage-lastlogin.service chatmail-stage-doveauth.service",
                    options="Restart=on-failure\nLimitNOFILE=30000\n"
                    "RuntimeDirectory=chatmail-stage-dovecot\n"
                    "RuntimeDirectoryPreserve=yes\n"
                    + labeling + "chatmail-stage-dovecot\n"),
            service("Staging outbound Filtermail", f"{CONFIG_ROOT}/filtermail {ini} outgoing",
                    after="chatmail-stage-keys.service", options=common + "Environment=RUST_LOG=info\n"),
            service("Staging Postfix submission", f"/usr/sbin/postfix -c {POSTFIX_ROOT} start-fg",
                    after="chatmail-stage-dovecot.service chatmail-stage-filtermail.service",
                    options=f"Restart=on-failure\nExecStop=/usr/sbin/postfix -c {POSTFIX_ROOT} stop\n"),
        ), strict=True)
    )


def relabel():
    # Vendor path types selected for state, Unix sockets, configuration and
    # Dovecot's master executable. Keep SELinux enforcing to audit real denials.
    labels = {
        rf"{CONFIG_ROOT}(/.*)?": "dovecot_etc_t",
        rf"{CONFIG_ROOT}/stage-el10-services\.py": "etc_t",
        rf"{CONFIG_ROOT}/filtermail": "bin_t",
        rf"{POSTFIX_ROOT}(/.*)?": "postfix_etc_t",
        rf"{MAIL_ROOT}(/.*)?": "dovecot_spool_t",
        rf"{MAIL_ROOT}/[^/]+@dc-stage\.ansrlabs\.org/password": "dovecot_etc_t",
        "/var/lib/chatmail-stage-dovecot(/.*)?": "dovecot_var_lib_t",
        "/run/chatmail-stage-dovecot(/.*)?": "dovecot_var_run_t",
        "/run/chatmail-stage-metadata(/.*)?": "dovecot_var_run_t",
        "/run/chatmail-stage-lastlogin(/.*)?": "dovecot_var_run_t",
        "/run/chatmail-stage-keys(/.*)?": "cert_t",
        r"/opt/chatmail-dovecot/2\.4\.5/sbin/dovecot": "dovecot_exec_t",
        r"/opt/chatmail-dovecot/2\.4\.5/libexec(/.*)?": "bin_t",
        r"/opt/chatmail-dovecot/2\.4\.5/libexec/dovecot/auth": "dovecot_auth_exec_t",
        r"/opt/chatmail-dovecot/2\.4\.5/libexec/dovecot/dovecot-lda": "dovecot_deliver_exec_t",
        "/etc/dkimkeys(/.*)?": "cert_t",
    }
    for pattern, label in labels.items():
        run("semanage", "fcontext", "-a", "-t", label, pattern)
    run("restorecon", "-RF", CONFIG_ROOT, POSTFIX_ROOT, MAIL_ROOT, CANDIDATE, "/etc/dkimkeys")
    # The two unprivileged loopback SMTP services need SMTP port labeling.
    for port in (REINJECT, OUTGOING):
        run("semanage", "port", "-a", "-t", "smtp_port_t", "-p", "tcp", str(port))


def install(args):
    guarded_host()
    guard_fresh_host()
    credentials = read_mailboxes()
    if digest(args.filtermail) != FILTERMAIL_ARTIFACTS["x86_64"][1]:
        raise SystemExit("Filtermail executable does not match the reviewed x86_64 pin")
    manifest_path = args.artifacts / "manifest.json"
    manifest = json.loads(manifest_path.read_text())
    rpm_name = manifest["rpm"]["name"]
    if Path(rpm_name).name != rpm_name or not rpm_name.endswith(".rpm"):
        raise SystemExit("invalid runtime RPM manifest filename")
    rpm = args.artifacts / "rpms" / rpm_name
    configure_rpm_audit()
    rpm_sha = trusted_package(args, manifest, rpm)
    revision = output("git", "-C", str(SOURCE), "rev-parse", "HEAD")
    if not args.allow_dirty and output("git", "-C", str(SOURCE), "status", "--porcelain"):
        raise SystemExit("a clean staging source is required for an artifact-bound receipt")
    # The exact signed bytes were verified in an isolated trust DB. Use the
    # already-installed distribution dependencies and avoid remote package IO.
    run("rpm", "-U", str(rpm))
    run("rpm", "-V", "chatmail-dovecot-runtime")
    try:
        pwd.getpwnam("vmail")
    except KeyError:
        run("groupadd", "-g", "5000", "vmail")
        run("useradd", "-u", "5000", "-g", "vmail", "-M", "-s", "/sbin/nologin", "vmail")
    if pwd.getpwnam("vmail").pw_uid != 5000 or grp.getgrnam("vmail").gr_gid != 5000:
        raise SystemExit("staging requires its own vmail identity at UID/GID 5000")
    for service_user in ("dovecot", "dovenull"):
        try:
            pwd.getpwnam(service_user)
        except KeyError:
            run("useradd", "--system", "--user-group", "--no-create-home",
                "--shell", "/sbin/nologin", service_user)
    for path in (ROOT, POSTFIX, PERSIST, Path("/etc/dkimkeys")):
        directory(path)
    directory(MAIL, mode=0o750, user="vmail", group="vmail")
    for localpart, password in credentials.items():
        mailbox = MAIL / f"{localpart}@{DOMAIN}"
        directory(mailbox, mode=0o700, user="vmail", group="vmail")
        passfile = mailbox / "password"
        write(passfile, encrypt_password(password) + "\n", mode=0o600)
        os.chown(passfile, 5000, 5000)
    credentials.clear()
    write("/etc/chatmail-nocreate", "Stage enrolls provisioned accounts only.\n")
    write(ROOT / "accounts.json", json.dumps(sorted(p.name.split("@")[0] for p in MAIL.iterdir())))
    create_crypto_credentials()
    postfix_cert = POSTFIX / "tls.pem"
    shutil.copyfile(CERT, postfix_cert)
    (Path("/etc/dkimkeys") / "opendkim.private").symlink_to(KEY_RUN / "opendkim.private")
    shutil.copyfile(args.filtermail, ROOT / "filtermail")
    (ROOT / "filtermail").chmod(0o755)
    shutil.copyfile(SOURCE / "scripts/stage-el10-services.py", ROOT / "stage-el10-services.py")
    shutil.copytree(SOURCE / "chatmaild/src/chatmaild", ROOT / "source/chatmaild")
    shutil.copytree(SOURCE / "cmdeploy/src/cmdeploy", ROOT / "source/cmdeploy")
    postfix_payload = render_postfix(
        json.loads((ROOT / "accounts.json").read_text()),
        str(postfix_cert),
        str(KEY_RUN / "postfix.pem"),
    )
    for name, content in postfix_payload.items():
        write(POSTFIX / name, content)
    shutil.copyfile(
        SOURCE / "cmdeploy/src/cmdeploy/postfix/submission_header_cleanup",
        POSTFIX / "submission_header_cleanup",
    )
    params = ROOT / "chatmail.ini"
    write(
        params,
        f"[params]\nmail_domain = {DOMAIN}\nmailboxes_dir = {MAIL_ROOT}\n"
        f"max_message_size = {SIZE_LIMIT}\npassdb_path = {PERSIST}/no-legacy.sqlite\n"
        "iroh_relay = \ndisable_ipv6 = true\n"
        "username_min_length = 3\nusername_max_length = 32\n",
    )
    standard_users = ROOT / "standard-users"
    write(standard_users, "# Staging accounts are provisioned in individual mailboxes.\n", mode=0o640)
    os.chown(standard_users, 0, 5000)
    render_config = render(
        read_config(params),
        Runtime24Paths(
            config_dir=CONFIG_ROOT,
            run_dir="/run/chatmail-stage-dovecot",
            state_dir="/var/lib/chatmail-stage-dovecot",
            standard_users=str(standard_users),
            metadata_socket="/run/chatmail-stage-metadata/metadata.socket",
            lastlogin_socket="/run/chatmail-stage-lastlogin/lastlogin.socket",
            ssl_cert=str(CERT),
            ssl_key=str(KEY_RUN / "dovecot.pem"),
        ),
    )
    for name, content in render_config.items():
        if name == "dovecot.conf":
            content = mirror_dovecot_limit(content)
        write(ROOT / name, content)
    shutil.copyfile(
        SOURCE / "cmdeploy/src/cmdeploy/dovecot/push_notification.lua",
        ROOT / "push_notification.lua",
    )
    directory(Path("/var/lib/chatmail-stage-dovecot"))
    if not Path("/var/lib/postfix").exists():
        run("install", "-d", "-o", "postfix", "-g", "postfix", "-m", "0700", "/var/lib/postfix")
    relabel()
    module = ROOT / "chatmail_stage_el10.cil"
    shutil.copyfile(SOURCE / "scripts/chatmail-stage-el10.cil", module)
    run("semodule", "-i", str(module))
    run("semanage", "port", "-a", "-t", "chatmail_auth_port_t", "-p", "tcp", "10084")
    run("restorecon", "-RF", "/var/lib/chatmail-stage-dovecot", "/var/lib/postfix", "/var/spool/postfix")
    for name, content in units().items():
        write(UNITS / name, content)
    run("restorecon", "-RF", *(str(UNITS / name) for name in PRIVATE_UNITS))
    run("systemctl", "daemon-reload")
    run("systemctl", "start", "chatmail-stage-keys.service")
    run(f"{CANDIDATE}/bin/doveconf", "-c", str(ROOT / "dovecot.conf"), "-n", stdout=subprocess.DEVNULL)
    run("postfix", "-c", str(POSTFIX), "check")
    run("systemctl", "enable", "--now", *PRIVATE_UNITS)
    require_ready()
    base = {
        "schema_version": 1,
        "profile": "upstream-2.4.5-alma10-x86_64",
        "staging_target": DOMAIN,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "rpm_sha256": rpm_sha,
        "manifest_sha256": digest(manifest_path),
        "relay_revision": revision,
        "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        "rpm_signed": not args.unsigned_lab,
        "working_tree_approved": not args.allow_dirty,
        "contracts": {"package_install": True, "service_start": True, "selinux_enforcing": True},
    }
    write(PERSIST / "install.json", json.dumps(base, indent=2) + "\n")
    print(json.dumps(base))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts", required=True, type=Path)
    parser.add_argument("--filtermail", required=True, type=Path)
    parser.add_argument("--verify-script", type=Path)
    parser.add_argument("--public-key", type=Path)
    parser.add_argument("--fingerprint")
    parser.add_argument("--unsigned-lab", action="store_true")
    parser.add_argument("--allow-dirty", action="store_true")
    install(parser.parse_args())


if __name__ == "__main__":
    main()
