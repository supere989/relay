import re

import pytest

from cmdeploy.el10_stage import DOMAIN, OUTGOING, REINJECT, SIZE_LIMIT, render_postfix
from cmdeploy.el10_stage import mirror_dovecot_limit


def test_mirror_dovecot_limit():
    config = "quota_mail_size = 31457280\n"
    assert mirror_dovecot_limit(config) == "quota_mail_size = 209715200\n"
    for invalid in ("", config * 2):
        with pytest.raises(ValueError):
            mirror_dovecot_limit(invalid)


def test_stage_uses_authenticated_submission_and_no_external_delivery():
    assert SIZE_LIMIT == 209715200
    rendered = render_postfix(["stagebot", "stagepeer"], "/test/cert", "/test/key")
    assert "smtpd_sasl_auth_enable=yes" in rendered["master.cf"]
    assert "smtpd_tls_wrappermode=yes" in rendered["master.cf"]
    assert f"smtpd_proxy_filter=127.0.0.1:{OUTGOING}" in rendered["master.cf"]
    assert f"127.0.0.1:{REINJECT} inet" in rendered["master.cf"]
    assert not re.search(r"^(?:smtp|25|587)\s+inet", rendered["master.cf"], re.M)
    assert "local_transport = lmtp:unix:private/dovecot-lmtp" in rendered["main.cf"]
    assert "default_transport = error:" in rendered["main.cf"]
    assert "relay_transport = error:" in rendered["main.cf"]
    assert f"message_size_limit = {SIZE_LIMIT}" in rendered["main.cf"]
    assert f"/^stagebot@{re.escape(DOMAIN)}$/ DUNNO" in rendered["recipients"]
    assert rendered["recipients"].endswith("REJECT staging only accepts provisioned mailboxes\n")
    assert f"/^stagepeer@{re.escape(DOMAIN)}$/ stagepeer@{DOMAIN}" in rendered["login_map"]


@pytest.mark.parametrize("names", [
    ["stagebot"],
    ["stagebot", "stagebot"],
    ["stagebot", "bad\nname"],
    ["stagebot", "foreign@example.invalid"],
    ["stagebot", "slash/name"],
])
def test_stage_refuses_out_of_scope_mailboxes(names):
    with pytest.raises(ValueError, match="staging mailbox names"):
        render_postfix(names, "/test/cert", "/test/key")
