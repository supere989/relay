"""Helpers launched by the isolated EL10 staging systemd units."""

import ctypes
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import logging
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

CONFIG = "/etc/chatmail-stage/chatmail.ini"
RECEIVER = Path("/var/lib/chatmail-stage/receiver")
PORT = 10088
KEY_FILES = (
    ("dovecot.pem", "tls.pem", "root"),
    ("postfix.pem", "tls.pem", "postfix"),
    ("opendkim.private", "opendkim.private", "vmail"),
)


def keys():
    credentials = Path(os.environ["CREDENTIALS_DIRECTORY"])
    runtime = Path(os.environ["RUNTIME_DIRECTORY"])
    runtime.chmod(0o751)
    for name, source, group in KEY_FILES:
        destination = runtime / name
        temporary = destination.with_suffix(".tmp")
        with temporary.open("xb") as handle:
            os.fchmod(handle.fileno(), 0o640)
            with (credentials / source).open("rb") as key:
                shutil.copyfileobj(key, handle)
        shutil.chown(temporary, user="root", group=group)
        temporary.replace(destination)
    subprocess.run(["restorecon", "-RF", str(runtime)], check=True, timeout=20)


def clear_keys():
    runtime = Path(os.environ["RUNTIME_DIRECTORY"])
    if runtime != Path("/run/chatmail-stage-keys") or runtime.is_symlink():
        raise RuntimeError("invalid staging key runtime directory")
    for name, _, _ in KEY_FILES:
        path = runtime / name
        path.unlink(missing_ok=True)
        path.with_suffix(".tmp").unlink(missing_ok=True)


class PushHandler(BaseHTTPRequestHandler):
    # Store an attempt and reply status only. The synthetic body deliberately
    # never enters the journal, receiver ledger, or network outside the VM.
    def do_POST(self):
        length = self.headers.get("Content-Length", "")
        if self.path != "/notify" or not length.isdigit() or not 0 < int(length) <= 4096:
            self.send_error(400)
            return
        if len(self.rfile.read(int(length))) != int(length):
            self.send_error(400)
            return
        flag = RECEIVER / "retry-next"
        status = 503 if flag.exists() else 200
        if status == 503:
            flag.unlink()
        row = {"status": status, "timestamp_ns": time.time_ns()}
        with (RECEIVER / "events.jsonl").open("a") as ledger:
            ledger.write(json.dumps(row) + "\n")
        print("staging notification receiver status", status, flush=True)
        self.send_response(status)
        self.end_headers()

    def log_message(self, *args):
        pass

    def setup(self):
        self.request.settimeout(5)
        super().setup()


def metadata():
    from chatmaild import metadata

    # This executable is installed and used only on the designated VM.
    # The production notifier's own URL remains unchanged.
    metadata.Notifier.URL = f"http://127.0.0.1:{PORT}/notify"
    sys.argv[1:] = ["/run/chatmail-stage-metadata/metadata.socket", CONFIG]
    metadata.main()


def label_dict_listener():
    from chatmaild import dictproxy

    libselinux = ctypes.CDLL("libselinux.so.1", use_errno=True)
    set_context = libselinux.setsockcreatecon
    set_context.argtypes = [ctypes.c_char_p]
    set_context.restype = ctypes.c_int

    def checked_context(value):
        if set_context(value) != 0:
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error))

    class LabeledListener(dictproxy.CustomThreadingUnixStreamServer):
        def __init__(self, *args, **kwargs):
            # Scope the label to creation of the AF_UNIX listener. Notifier
            # worker threads must retain their ordinary network socket labels.
            checked_context(b"system_u:object_r:chatmail_stage_dict_socket_t:s0")
            try:
                super().__init__(*args, **kwargs)
            finally:
                checked_context(None)

    dictproxy.CustomThreadingUnixStreamServer = LabeledListener


def main():
    if Path("/etc/hostname").read_text().strip() != "dc-stage.ansrlabs.org":
        raise SystemExit("staging service hostname mismatch")
    mode, = sys.argv[1:]
    if mode == "keys":
        keys()
    elif mode == "clear-keys":
        clear_keys()
    elif mode == "push":
        with HTTPServer(("127.0.0.1", PORT), PushHandler) as server:
            server.serve_forever()
    elif mode == "metadata":
        label_dict_listener()
        metadata()
    elif mode == "lastlogin":
        from chatmaild import lastlogin

        label_dict_listener()
        sys.argv[1:] = ["/run/chatmail-stage-lastlogin/lastlogin.socket", CONFIG]
        lastlogin.main()
    elif mode == "auth":
        from chatmaild import doveauth

        sys.argv[1:] = [CONFIG]
        doveauth.main()
    else:
        raise SystemExit("unknown staging service")


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    main()
