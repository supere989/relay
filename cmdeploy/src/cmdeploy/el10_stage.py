"""Configuration for the isolated AlmaLinux systemd acceptance host."""

import re


DOMAIN = "dc-stage.ansrlabs.org"
CONFIG_ROOT = "/etc/chatmail-stage"
POSTFIX_ROOT = "/etc/postfix-chatmail-stage"
MAIL_ROOT = "/var/spool/chatmail-stage"
SIZE_LIMIT = 200 * 1024 * 1024
OUTGOING = 10080
REINJECT = 10025


def mirror_dovecot_limit(config):
    """Override the isolated native fixture's 30 MiB policy only for the VPS mirror."""
    pattern = r"(?m)^quota_mail_size\s*=\s*\d+[ \t]*$"
    result, count = re.subn(pattern, f"quota_mail_size = {SIZE_LIMIT}", config)
    if count != 1:
        raise ValueError("expected exactly one numeric quota_mail_size in the native profile")
    return result


def validate_localparts(localparts):
    if (
        not 2 <= len(localparts) <= 8
        or any(
            not isinstance(name, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{2,31}", name)
            for name in localparts
        )
        or len(set(localparts)) != len(localparts)
    ):
        raise ValueError("provide two to eight unique, lowercase staging mailbox names")


def render_postfix(localparts, cert, key):
    """Only authenticated staging users can exchange mail, locally."""
    validate_localparts(localparts)
    rcpt_map = f"regexp:{POSTFIX_ROOT}/recipients"
    login_map = f"regexp:{POSTFIX_ROOT}/login_map"
    main = f"""compatibility_level = 3.6
myhostname = {DOMAIN}
myorigin = $myhostname
mydestination = $myhostname
alias_maps =
alias_database =
inet_interfaces = all
inet_protocols = ipv4
mynetworks = 127.0.0.1/32
local_recipient_maps = {login_map}
local_transport = lmtp:unix:private/dovecot-lmtp
default_transport = error:5.7.1 Staging prohibits external delivery
relay_transport = error:5.7.1 Staging prohibits external delivery
smtpd_relay_restrictions = reject_unauth_destination
smtpd_recipient_restrictions = check_recipient_access {rcpt_map}
smtpd_sender_login_maps = {login_map}
smtpd_helo_required = yes
smtpd_tls_cert_file = {cert}
smtpd_tls_key_file = {key}
smtpd_tls_mandatory_protocols = >=TLSv1.3
smtpd_tls_auth_only = yes
smtpd_sasl_security_options = noanonymous
smtpd_peername_lookup = no
mailbox_size_limit = 0
message_size_limit = {SIZE_LIMIT}
smtpd_client_connection_count_limit = 20
smtpd_recipient_limit = 16
disable_mime_input_processing = yes
"""
    # All SMTP ingress arrives on TLS submission. The local reinject listener
    # has no filter, so the before-queue proxy cannot recurse.
    master = f"""465 inet n - n - 20 smtpd
  -o syslog_name=postfix/stage-smtps
  -o smtpd_tls_wrappermode=yes
  -o smtpd_tls_security_level=encrypt
  -o smtpd_sasl_auth_enable=yes
  -o smtpd_sasl_type=dovecot
  -o smtpd_sasl_path=private/auth
  -o smtpd_sender_restrictions=reject_sender_login_mismatch
  -o smtpd_relay_restrictions=permit_sasl_authenticated,reject
  -o smtpd_proxy_filter=127.0.0.1:{OUTGOING}
127.0.0.1:{REINJECT} inet n - n - 20 smtpd
  -o syslog_name=postfix/stage-reinject
  -o smtpd_client_restrictions=permit_mynetworks,reject
  -o cleanup_service_name=authclean
cleanup unix n - n - 0 cleanup
authclean unix n - n - 0 cleanup
  -o header_checks=regexp:{POSTFIX_ROOT}/submission_header_cleanup
qmgr unix n - n 300 1 qmgr
tlsmgr unix - - n 1000? 1 tlsmgr
rewrite unix - - n - - trivial-rewrite
bounce unix - - n - 0 bounce
defer unix - - n - 0 bounce
trace unix - - n - 0 bounce
verify unix - - n - 1 verify
flush unix n - n 1000? 0 flush
proxymap unix - - n - - proxymap
proxywrite unix - - n - 1 proxymap
showq unix n - n - - showq
error unix - - n - - error
retry unix - - n - - error
discard unix - - n - - discard
lmtp unix - - n - 20 lmtp
anvil unix - - n - 1 anvil
scache unix - - n - 1 scache
postlog unix-dgram n - n - 1 postlogd
"""
    allowed_patterns = [
        "^" + re.escape(name + "@" + DOMAIN) + "$" for name in sorted(localparts)
    ]
    return {
        "main.cf": main,
        "master.cf": master,
        "recipients": "".join(f"/{entry}/ DUNNO\n" for entry in allowed_patterns)
        + "/.*/ REJECT staging only accepts provisioned mailboxes\n",
        "login_map": "".join(
            f"/{entry}/ {name}@{DOMAIN}\n"
            for entry, name in zip(allowed_patterns, sorted(localparts))
        ),
    }
