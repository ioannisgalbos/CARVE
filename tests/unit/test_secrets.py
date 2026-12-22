import pytest

from carve.core.errors import SecretError
from carve.core.secrets import (
    EnvSecretBackend,
    GpgSecretBackend,
    SecretResolver,
    SopsSecretBackend,
    VaultSecretBackend,
    redact,
    resolver_from_settings,
)

D = "$"


def resolver():
    r = SecretResolver(default_backend="env")
    r.register(
        EnvSecretBackend(
            environ={"CARVE_SECRET_SNMP_AUTH": "authpw", "CARVE_SECRET_ENABLE": "en4ble"}
        )
    )
    return r


def test_env_resolution_recursive_and_no_mutation():
    raw = {
        "snmp": {"users": [{"auth": D + "{secret:env:snmp_auth}"}]},
        "device": {"enable": "{{ secret:enable }}"},
        "plain": "x",
        "tuple": (D + "{secret:env:ENABLE}",),
    }
    out = resolver().resolve(raw, {})
    assert out["snmp"]["users"][0]["auth"] == "authpw"
    assert out["device"]["enable"] == "en4ble"
    assert out["tuple"] == ("en4ble",)
    assert raw["device"]["enable"] == "{{ secret:enable }}"


def test_missing_secret_and_unknown_backend():
    with pytest.raises(SecretError, match="CARVE_SECRET_NOPE"):
        resolver().resolve(D + "{secret:env:nope}")
    with pytest.raises(SecretError, match="Unknown secret backend"):
        resolver().resolve(D + "{secret:vault:x}")


def test_redaction():
    r = resolver()
    r.resolve(D + "{secret:env:snmp_auth} " + D + "{secret:env:enable}")
    text = "snmp-server user u auth sha authpw priv aes en4ble"
    assert r.redact(text) == "snmp-server user u auth sha ******** priv aes ********"
    assert redact("abc", ["abc"]) == "********"
    assert redact("password 0 hunter2", mask_keywords=True).endswith("********")


def test_gpg_fallback_order_without_binary():
    backend = GpgSecretBackend("/nonexistent/secrets.gpg.yaml")
    backend._data = {
        "pw": "top",
        "default": {"pw": "def"},
        "lab": {"pw": "labpw"},
        "hosts": {"192.0.2.10": {"pw": "hostpw"}},
    }
    assert backend.resolve("pw", {"ip": "192.0.2.10", "env": "lab"}) == "hostpw"
    assert backend.resolve("pw", {"ip": "192.0.2.99", "env": "lab"}) == "labpw"
    assert backend.resolve("pw", {"env": "prod"}) == "def"
    backend._data = {"pw": "top"}
    assert backend.resolve("pw", {}) == "top"
    with pytest.raises(SecretError):
        backend.resolve("missing", {})


def test_missing_files_raise_clear_errors():
    with pytest.raises(SecretError):
        GpgSecretBackend("/nonexistent/secrets.gpg.yaml").resolve("x", {})
    with pytest.raises(SecretError):
        SopsSecretBackend("/nonexistent/secrets.sops.yaml").resolve("x", {})
    with pytest.raises(SecretError, match="VAULT_ADDR"):
        VaultSecretBackend(addr="").resolve("a#b", {})


def test_resolver_from_settings(tmp_path):
    r = resolver_from_settings({"secrets": {"backend": "env"}}, tmp_path)
    assert set(r.backends) == {"env", "gpg", "sops", "vault"}
