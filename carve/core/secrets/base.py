"""Secret backend interface, reference interpolation and log redaction.

Supported reference syntaxes:

* ``${secret:<backend>:<key>}`` - explicit backend (Milestone 1 contract)
* ``{{ secret:<key> }}`` - default backend chosen in ``carve.yaml`` (README syntax)
"""

from __future__ import annotations

import copy
import re
from collections.abc import Iterable, Mapping
from typing import Any, Protocol, runtime_checkable

from carve.core.errors import SecretError
from carve.core.models import REDACTED

_DOLLAR_RE = re.compile(r"\$\{secret:([A-Za-z0-9_-]+):([^}]+)\}")
_BRACE_RE = re.compile(r"\{\{\s*secret:([^}\s]+)\s*\}\}")
_MASK_PATTERNS = [
    re.compile(
        r"(?i)(\b(?:password|passwd|secret|key|community|pre-shared-key)\s+(?:\d\s+)?)(\S+)"
    ),
]


@runtime_checkable
class SecretBackend(Protocol):
    """Resolves a secret key to its plaintext value."""

    name: str

    def resolve(self, ref: str, context: dict) -> str: ...


class SecretResolver:
    """Resolves secret references recursively across merged config structures."""

    def __init__(
        self,
        backends: Mapping[str, SecretBackend] | None = None,
        default_backend: str = "env",
    ) -> None:
        self.backends: dict[str, SecretBackend] = dict(backends or {})
        self.default_backend = default_backend
        self._resolved_values: set[str] = set()

    def register(self, backend: SecretBackend) -> None:
        self.backends[backend.name] = backend

    @property
    def resolved_values(self) -> set[str]:
        return set(self._resolved_values)

    def lookup(self, backend: str, key: str, context: dict | None = None) -> str:
        if backend not in self.backends:
            raise SecretError(
                f"Unknown secret backend {backend!r} "
                f"(available: {', '.join(sorted(self.backends)) or 'none'})"
            )
        value = self.backends[backend].resolve(key.strip(), dict(context or {}))
        if value is None:
            raise SecretError(f"Secret {key!r} not found in backend {backend!r}")
        value = str(value)
        if value:
            self._resolved_values.add(value)
        return value

    def resolve_string(self, text: str, context: dict | None = None) -> str:
        def dollar(match: re.Match[str]) -> str:
            return self.lookup(match.group(1), match.group(2), context)

        def brace(match: re.Match[str]) -> str:
            return self.lookup(self.default_backend, match.group(1), context)

        text = _DOLLAR_RE.sub(dollar, text)
        return _BRACE_RE.sub(brace, text)

    def resolve(self, data: Any, context: dict | None = None) -> Any:
        """Return a deep copy of ``data`` with all secret references resolved."""
        if isinstance(data, str):
            return self.resolve_string(data, context)
        if isinstance(data, Mapping):
            return {k: self.resolve(v, context) for k, v in data.items()}
        if isinstance(data, list):
            return [self.resolve(v, context) for v in data]
        if isinstance(data, tuple):
            return tuple(self.resolve(v, context) for v in data)
        return copy.deepcopy(data)

    def redact(self, text: str, extra: Iterable[str] = ()) -> str:
        return redact(text, {*self._resolved_values, *extra})


def contains_secret_ref(data: Any) -> bool:
    if isinstance(data, str):
        return bool(_DOLLAR_RE.search(data) or _BRACE_RE.search(data))
    if isinstance(data, Mapping):
        return any(contains_secret_ref(v) for v in data.values())
    if isinstance(data, (list, tuple)):
        return any(contains_secret_ref(v) for v in data)
    return False


def redact(text: str, values: Iterable[str] = (), mask_keywords: bool = False) -> str:
    """Mask known secret values (and optionally keyword-following tokens) in text."""
    if not isinstance(text, str):
        return text
    for value in sorted({v for v in values if v}, key=len, reverse=True):
        text = text.replace(value, REDACTED)
    if mask_keywords:
        for pattern in _MASK_PATTERNS:
            text = pattern.sub(lambda m: m.group(1) + REDACTED, text)
    return text


def redact_structure(data: Any, values: Iterable[str] = ()) -> Any:
    values = list(values)
    if isinstance(data, str):
        return redact(data, values)
    if isinstance(data, Mapping):
        return {k: redact_structure(v, values) for k, v in data.items()}
    if isinstance(data, list):
        return [redact_structure(v, values) for v in data]
    return data
