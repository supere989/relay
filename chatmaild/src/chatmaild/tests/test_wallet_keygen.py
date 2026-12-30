"""Selected age-keygen path: synthetic-only, no Wallet or executable access."""

from pathlib import Path

import pytest

from chatmaild.backup import credentials
from chatmaild.backup.model import ArchiveError

IDENTITY = "AGE-SECRET-KEY-" + "X" * 60
RECIPIENT = "age1" + "q" * 58
SELECTED = "/opt/verified-age/bin/age-keygen"


class MemoryWallet(credentials.Wallet):
    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.stored = []

    def call(self, operation, **payload):
        if operation == "put":
            self.stored.append(payload)
            return payload["ref"]
        if operation == "get":
            return {"identity": IDENTITY}
        return super().call(operation, **payload)


@pytest.mark.parametrize("selected", [SELECTED, Path(SELECTED), "/usr/bin/age-keygen"])
def test_key_generation_uses_only_configured_absolute_executable(monkeypatch, selected):
    calls = []

    def run(argv, _data=None):
        calls.append(argv)
        return ("# public key: " + RECIPIENT + "\n" + IDENTITY + "\n").encode()

    monkeypatch.setattr(credentials.Wallet, "_run", staticmethod(run))
    wallet = MemoryWallet(age_keygen=selected)
    result = wallet.call("key")
    assert calls == [[str(selected)]]
    assert result["recipient"] == RECIPIENT
    assert len(wallet.stored) == 1


@pytest.mark.parametrize("operation", ["recovery-key", "manifest-key"])
def test_selected_executable_also_verifies_recovery_and_manifest_identity(
    monkeypatch, operation
):
    calls = []

    def recipient(identity, *, keygen):
        calls.append((identity, keygen))
        return RECIPIENT

    monkeypatch.setattr(credentials.tool, "public_recipient", recipient)
    wallet = MemoryWallet(age_keygen=SELECTED)
    result = wallet.call(
        operation,
        ref="archive-key-synthetic",
        recipient=RECIPIENT,
        **({"binding": "a" * 32} if operation == "manifest-key" else {}),
    )
    assert calls == [(IDENTITY, SELECTED)]
    assert set(result) == ({"identity"} if operation == "recovery-key" else {"key"})
    assert wallet.stored == []


def test_default_verifier_path_is_unchanged(monkeypatch):
    calls = []

    def recipient(_identity, *, keygen):
        calls.append(keygen)
        return RECIPIENT

    monkeypatch.setattr(credentials.tool, "public_recipient", recipient)
    credentials.verified_identity({"identity": IDENTITY}, RECIPIENT)
    assert credentials.Wallet().age_keygen == "/usr/bin/age-keygen"
    assert calls == ["/usr/bin/age-keygen"]


@pytest.mark.parametrize(
    "selected", ["age-keygen", "", None, b"/bin/age-keygen", "/bad\0path"]
)
def test_relative_or_malformed_selected_path_fails_closed(selected):
    with pytest.raises(ArchiveError, match="age_keygen_path_invalid"):
        credentials.Wallet(age_keygen=selected)


def test_unavailable_selected_generator_does_not_store_or_fall_back(monkeypatch):
    calls = []

    def run(argv, _data=None):
        calls.append(argv)
        raise ArchiveError("broker_unavailable")

    monkeypatch.setattr(credentials.Wallet, "_run", staticmethod(run))
    wallet = MemoryWallet(age_keygen=SELECTED)
    with pytest.raises(ArchiveError, match="broker_unavailable"):
        wallet.call("key")
    assert calls == [[SELECTED]] and wallet.stored == []


def test_unavailable_selected_verifier_fails_without_fallback(monkeypatch):
    calls = []

    def recipient(_identity, *, keygen):
        calls.append(keygen)
        raise credentials.tool.RecoveryError("age_keygen_unavailable")

    monkeypatch.setattr(credentials.tool, "public_recipient", recipient)
    with pytest.raises(ArchiveError, match="recovery_key_invalid"):
        MemoryWallet(age_keygen=SELECTED).call(
            "recovery-key", ref="archive-key-synthetic", recipient=RECIPIENT
        )
    assert calls == [SELECTED]
