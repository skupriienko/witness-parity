"""Deterministic IEEE-754 canonicalizer, FIPS 180-4 SHA-256, and 8-class ErrClass taxonomy."""

from __future__ import annotations

import hashlib
import json
import math
from enum import Enum
from typing import Any

MAX_PAYLOAD_BYTES = 4_194_304


class ErrClass(str, Enum):
    """Bijective 8-class error taxonomy across Python and Pure Safe Rust."""

    OK = "OK"
    PARSE_ERR = "PARSE_ERR"
    RANGE_ERR = "RANGE_ERR"
    TYPE_ERR = "TYPE_ERR"
    UTF8_ERR = "UTF8_ERR"
    SECURITY_ERR = "SECURITY_ERR"
    TIMEOUT_ERR = "TIMEOUT_ERR"
    INTERNAL_ERR = "INTERNAL_ERR"


_STR_TO_ERR_CLASS: dict[str, ErrClass] = {
    "OK": ErrClass.OK,
    "NONE": ErrClass.OK,
    "PARSE_ERR": ErrClass.PARSE_ERR,
    "JSONDECODEERROR": ErrClass.PARSE_ERR,
    "SYNTAXERROR": ErrClass.PARSE_ERR,
    "INVALIDINPUT": ErrClass.PARSE_ERR,
    "RANGE_ERR": ErrClass.RANGE_ERR,
    "VALUEERROR": ErrClass.RANGE_ERR,
    "OVERFLOWERROR": ErrClass.RANGE_ERR,
    "INDEXERROR": ErrClass.RANGE_ERR,
    "TYPE_ERR": ErrClass.TYPE_ERR,
    "TYPEERROR": ErrClass.TYPE_ERR,
    "KEYERROR": ErrClass.TYPE_ERR,
    "UTF8_ERR": ErrClass.UTF8_ERR,
    "UNICODEDECODEERROR": ErrClass.UTF8_ERR,
    "UNICODEENCODEERROR": ErrClass.UTF8_ERR,
    "SECURITY_ERR": ErrClass.SECURITY_ERR,
    "PERMISSIONERROR": ErrClass.SECURITY_ERR,
    "TIMEOUT_ERR": ErrClass.TIMEOUT_ERR,
    "TIMEOUTEXPIRED": ErrClass.TIMEOUT_ERR,
    "TIMEOUTERROR": ErrClass.TIMEOUT_ERR,
    "INTERNAL_ERR": ErrClass.INTERNAL_ERR,
}


def map_error_class(exc_or_label: BaseException | str | None) -> ErrClass:
    """Map a Python exception or Rust error label bijectively onto ErrClass."""
    if exc_or_label is None:
        return ErrClass.OK
    if isinstance(exc_or_label, str):
        key = exc_or_label.strip().upper()
        return _STR_TO_ERR_CLASS.get(key, ErrClass.INTERNAL_ERR)
    if isinstance(exc_or_label, (UnicodeDecodeError, UnicodeEncodeError)):
        return ErrClass.UTF8_ERR
    if isinstance(exc_or_label, TimeoutError):
        return ErrClass.TIMEOUT_ERR
    if isinstance(exc_or_label, PermissionError):
        return ErrClass.SECURITY_ERR
    if isinstance(exc_or_label, (json.JSONDecodeError, SyntaxError)):
        return ErrClass.PARSE_ERR
    if isinstance(exc_or_label, (ValueError, OverflowError, IndexError)):
        return ErrClass.RANGE_ERR
    if isinstance(exc_or_label, (TypeError, KeyError)):
        return ErrClass.TYPE_ERR
    return ErrClass.INTERNAL_ERR


def _canonicalize_float(val: float) -> Any:
    if math.isnan(val):
        return {"__float__": "NaN"}
    if math.isinf(val):
        return {"__float__": "+Inf" if val > 0 else "-Inf"}
    if val == 0.0 and math.copysign(1.0, val) < 0.0:
        return {"__float__": "-0.0"}
    return val


def canonicalize_value(val: Any) -> Any:
    """Recursively canonicalize values including tagged IEEE-754 special floats."""
    if val is None or isinstance(val, (bool, int, str)):
        return val
    if isinstance(val, float):
        return _canonicalize_float(val)
    if isinstance(val, (list, tuple)):
        return [canonicalize_value(item) for item in val]
    if isinstance(val, dict):
        return {str(k): canonicalize_value(v) for k, v in sorted(val.items(), key=lambda kv: str(kv[0]))}
    return str(val)


def canonical_json(val: Any) -> str:
    """Serialize any value to deterministic canonical JSON."""
    canon = canonicalize_value(val)
    return json.dumps(canon, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def canonical_sha256(val: Any) -> str:
    """Compute FIPS 180-4 SHA-256 hex digest of canonical JSON representation."""
    encoded = canonical_json(val).encode("utf-8")
    if len(encoded) > MAX_PAYLOAD_BYTES:
        raise ValueError(f"Payload exceeds {MAX_PAYLOAD_BYTES} byte limit")
    return hashlib.sha256(encoded).hexdigest()
