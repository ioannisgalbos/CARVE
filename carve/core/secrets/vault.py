"""HashiCorp Vault secret backend adapter (KV v2 over HTTP, stdlib only).

Configuration comes from settings or environment variables:
``VAULT_ADDR``, ``VAULT_TOKEN``, or AppRole ``VAULT_ROLE_ID``/``VAULT_SECRET_ID``.
A reference has the form ``<path>#<field>``, e.g. ``asa/lab#enable_password``.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import Any

from carve.core.errors import SecretError


class VaultSecretBackend:
    name = "vault"

    def __init__(
        self,
        addr: str | None = None,
        token: str | None = None,
        mount: str = "secret",
        timeout: float = 10.0,
    ) -> None:
        self.addr = (addr or os.environ.get("VAULT_ADDR") or "").rstrip("/")
        self.token = token or os.environ.get("VAULT_TOKEN")
        self.mount = mount.strip("/")
        self.timeout = timeout
        self._cache: dict[str, dict[str, Any]] = {}

    def _request(
        self, method: str, path: str, body: dict | None = None, token: str | None = None
    ) -> dict:
        headers = {"Content-Type": "application/json"}
        if token:
            headers["X-Vault-Token"] = token
        req = urllib.request.Request(
            f"{self.addr}/v1/{path}",
            data=json.dumps(body).encode() if body is not None else None,
            headers=headers,
            method=method,
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310
                return json.loads(resp.read().decode() or "{}")
        except urllib.error.HTTPError as exc:
            raise SecretError(f"Vault request to {path} failed: HTTP {exc.code}") from exc
        except urllib.error.URLError as exc:
            raise SecretError(f"Vault unreachable at {self.addr}: {exc.reason}") from exc

    def _token(self) -> str:
        if self.token:
            return self.token
        role_id, secret_id = os.environ.get("VAULT_ROLE_ID"), os.environ.get("VAULT_SECRET_ID")
        if role_id and secret_id:
            resp = self._request(
                "POST", "auth/approle/login", {"role_id": role_id, "secret_id": secret_id}
            )
            token = (resp.get("auth") or {}).get("client_token")
            if token:
                self.token = token
                return token
        raise SecretError(
            "Vault authentication missing: set VAULT_TOKEN or VAULT_ROLE_ID/VAULT_SECRET_ID"
        )

    def resolve(self, ref: str, context: dict) -> str:
        if not self.addr:
            raise SecretError("Vault address missing: set VAULT_ADDR or secrets.vault.addr")
        path, _, fieldname = ref.partition("#")
        fieldname = fieldname or path.rsplit("/", 1)[-1]
        if path not in self._cache:
            resp = self._request("GET", f"{self.mount}/data/{path.strip('/')}", token=self._token())
            self._cache[path] = ((resp.get("data") or {}).get("data")) or {}
        data = self._cache[path]
        if fieldname not in data:
            raise SecretError(f"Secret field {fieldname!r} not found at Vault path {path!r}")
        return str(data[fieldname])
