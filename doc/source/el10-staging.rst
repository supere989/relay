AlmaLinux staging relay
=======================

The dedicated AlmaLinux 10 staging VM uses real systemd and enforcing SELinux.
It runs the private Dovecot, authenticated TLS SMTP submission, Filtermail,
LMTP, Chatmail metadata and a loopback push receiver. The signed runtime
manifest and verified RPM follow the review flow in :doc:`runtime-maintenance`.

Provision the fresh guest as ``dc-stage.ansrlabs.org`` with Postfix,
``policycoreutils-python-utils``, audit, OpenSSL, Python 3, Jinja2, Requests,
Iniconfig, Filelock, Psutil and the reviewed RPM's dependencies. Use private VM
networking or loopback-only port forwards. SMTPS listens on 465 and IMAPS on
993. The private TLS CA and leaf are generated on the VM. Keep this CA scoped
to the staging client. The service TLS and DKIM keys persist as encrypted
systemd credentials and load into RAM at startup. The key service removes
the plaintext runtime files when it stops. The labeled directory and
Dovecot's own runtime directory persist on tmpfs until reboot to avoid
requiring cleanup permissions for systemd's generic domain.

Retain the signed AlmaLinux Dovecot ``1:2.3.21-22.el10_3.x86_64`` package as
the dependency provider for ``libssl_iostream_openssl.so`` and leave its stock
unit disabled. The candidate uses its own binaries and libraries when it
starts. RPM verification uses a root-only RAM directory labeled
``rpm_var_lib_t`` that the staging key unit recreates after reboot.

Give ``scripts/stage-el10.py`` the verified Dovecot bundle directory,
the pinned Filtermail executable, the signing verifier, the release public
key and its full fingerprint. Pass a JSON object from the secret broker on
stdin with the permitted staging localparts and their test passwords. Use
``mailprobe`` and ``mailrecipient`` for the staging probe. The installer writes
only password hashes to each provisioned mailbox. Open account creation,
unauthenticated submission and external recipient delivery are disabled. No
production mailbox, provider device registration, or secrets belong on this VM.

Run ``scripts/probe-el10-stage.py --phase initial`` with the two probe
credentials from the same broker. Repeat with ``--phase restart`` after
restarting the staging units and with ``--phase reboot`` after rebooting the VM.
The probe checks TLS authentication, refuses an external recipient, verifies
Filtermail's rejection of an unencrypted message and Dovecot delivery of the
encrypted counterpart, registers a
synthetic device through IMAP METADATA and observes a local HTTP 503 followed by
200. The receiver journal and ledger record timestamps and statuses without
device credentials. Service invocation IDs and boot IDs bind the checks to
their observed lifecycle. Inspect AVCs from each boot before recording the
EL10 service and SELinux gate. The loopback receiver provides no evidence of a
physical device receiving a notification. Remote transport and DKIM signing
are outside the direct LMTP route used here.

Failures live in systemd's journal, and a readiness failure stops the installer
with a nonzero exit. Read the relevant ``chatmail-stage-*`` units and SELinux
audit records. Take a clean VM snapshot before installation. A failed partial
install is investigated on that isolated VM, then rerun from a fresh snapshot
for artifact-bound qualification.
