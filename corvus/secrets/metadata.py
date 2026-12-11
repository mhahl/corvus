"""Kubernetes-label-formatted KV metadata validation, diffing, and selector/search parsing."""
from __future__ import annotations

import json
import re
from typing import Any

MAX_METADATA_ENTRIES = 64
MAX_LABEL_PREFIX_LEN = 253
MAX_LABEL_NAME_LEN = 63
MAX_LABEL_VALUE_LEN = 63

# Kubernetes DNS subdomain prefix: dot-separated RFC 1123 lowercase labels (max 253 chars)
_DNS_LABEL_RE = re.compile(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$")

# Kubernetes label name / non-empty value: 1..63 chars, alnum start/end, '-', '_', '.' inside
_LABEL_SEGMENT_RE = re.compile(r"^[A-Za-z0-9]([-A-Za-z0-9_.]*[A-Za-z0-9])?$")


def validate_label_key(key: str) -> str:
    """Validate a strict Kubernetes label key (optional DNS subdomain prefix/ + 1-63 char name)."""
    if not isinstance(key, str):
        raise ValueError("Metadata label key must be a string")
    cleaned = key.strip()
    if not cleaned:
        raise ValueError("Metadata label key cannot be empty")
    if cleaned != key:
        raise ValueError(f"Metadata label key '{key}' cannot have leading or trailing whitespace")

    parts = cleaned.split("/")
    if len(parts) > 2:
        raise ValueError(f"Invalid metadata label key '{key}': must contain at most one '/' prefix separator")

    if len(parts) == 2:
        prefix, name = parts
        if not prefix:
            raise ValueError(f"Invalid metadata label key '{key}': DNS prefix before '/' cannot be empty")
        if len(prefix) > MAX_LABEL_PREFIX_LEN:
            raise ValueError(
                f"Invalid metadata label key '{key}': DNS prefix exceeds {MAX_LABEL_PREFIX_LEN} characters"
            )
        for dns_part in prefix.split("."):
            if not dns_part or len(dns_part) > MAX_LABEL_NAME_LEN or not _DNS_LABEL_RE.match(dns_part):
                raise ValueError(
                    f"Invalid metadata label key '{key}': prefix must be a valid lowercase DNS subdomain (e.g. 'corvus.io')"
                )
    else:
        name = parts[0]

    if not name or len(name) > MAX_LABEL_NAME_LEN or not _LABEL_SEGMENT_RE.match(name):
        raise ValueError(
            f"Invalid metadata label key '{key}': name segment must be 1-{MAX_LABEL_NAME_LEN} chars, "
            "start and end with an alphanumeric character, and contain only letters, digits, '-', '_', or '.'"
        )
    return cleaned


def validate_label_value(value: Any, *, key_for_error: str = "") -> str:
    """Validate a strict Kubernetes label value (empty string allowed for marker labels, or 1-63 chars)."""
    ctx = f" for key '{key_for_error}'" if key_for_error else ""
    if value is None:
        return ""
    if isinstance(value, bool):
        raise ValueError(
            f"Invalid metadata label value{ctx}: booleans are not allowed; use a quoted string (e.g. \"true\")"
        )
    if not isinstance(value, str):
        raise ValueError(
            f"Invalid metadata label value{ctx}: must be a string (quote numbers in YAML, e.g. \"123\")"
        )
    if value == "":
        return ""
    if len(value) > MAX_LABEL_VALUE_LEN or not _LABEL_SEGMENT_RE.match(value):
        raise ValueError(
            f"Invalid metadata label value '{value}'{ctx}: must be empty or 1-{MAX_LABEL_VALUE_LEN} chars, "
            "start and end with an alphanumeric character, and contain only letters, digits, '-', '_', or '.'"
        )
    return value


def validate_custom_metadata(raw: Any) -> dict[str, str]:
    """Validate and normalize a mapping of Kubernetes-label KV pairs, sorted deterministically by key."""
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ValueError("Metadata labels must be a key-value mapping")
    if len(raw) > MAX_METADATA_ENTRIES:
        raise ValueError(f"At most {MAX_METADATA_ENTRIES} metadata labels are allowed per secret")

    cleaned: dict[str, str] = {}
    for raw_k, raw_v in raw.items():
        if not isinstance(raw_k, str):
            raise ValueError("All metadata label keys must be strings")
        k = validate_label_key(raw_k)
        v = validate_label_value(raw_v, key_for_error=k)
        cleaned[k] = v

    return {k: cleaned[k] for k in sorted(cleaned.keys())}


def parse_metadata_form_json(raw_json: str | None) -> dict[str, str]:
    """Parse JSON submitted by the web metadata editor (list of {key, value} rows or a dict)."""
    if raw_json is None or not raw_json.strip():
        return {}
    try:
        parsed = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid metadata JSON payload: {exc}") from exc

    if isinstance(parsed, dict):
        return validate_custom_metadata(parsed)

    if not isinstance(parsed, list):
        raise ValueError("Metadata payload must be a JSON list of key/value entries or a mapping")

    entries: dict[str, str] = {}
    for idx, item in enumerate(parsed, start=1):
        if not isinstance(item, dict):
            raise ValueError(f"Metadata row #{idx} must be an object with 'key' and 'value'")
        raw_k = item.get("key", "")
        raw_v = item.get("value", "")
        if raw_k is None:
            raw_k = ""
        if raw_v is None:
            raw_v = ""
        if not isinstance(raw_k, str) or not isinstance(raw_v, str):
            raise ValueError(f"Metadata row #{idx} key and value must be strings")
        k_trimmed = raw_k.strip()
        v_trimmed = raw_v.strip()
        # Skip completely empty placeholder rows
        if not k_trimmed and not v_trimmed:
            continue
        if not k_trimmed and v_trimmed:
            raise ValueError(f"Metadata row #{idx} has value '{v_trimmed}' but is missing a key")
        k = validate_label_key(k_trimmed)
        if k in entries:
            raise ValueError(f"Duplicate metadata label key '{k}'")
        v = validate_label_value(v_trimmed, key_for_error=k)
        entries[k] = v

    if len(entries) > MAX_METADATA_ENTRIES:
        raise ValueError(f"At most {MAX_METADATA_ENTRIES} metadata labels are allowed per secret")

    return {k: entries[k] for k in sorted(entries.keys())}


def diff_custom_metadata(old: dict[str, str] | None, new: dict[str, str] | None) -> dict[str, Any]:
    """Compute structured non-sensitive KV diff between old and new metadata dictionaries."""
    prev = old or {}
    curr = new or {}
    added = {k: curr[k] for k in sorted(curr.keys()) if k not in prev}
    updated = {
        k: {"old": prev[k], "new": curr[k]}
        for k in sorted(curr.keys())
        if k in prev and prev[k] != curr[k]
    }
    removed = {k: prev[k] for k in sorted(prev.keys()) if k not in curr}
    return {
        "added": added,
        "updated": updated,
        "removed": removed,
    }


def has_metadata_diff(diff: dict[str, Any]) -> bool:
    return bool(diff.get("added") or diff.get("updated") or diff.get("removed"))


def parse_selector_expression(expr: str) -> list[tuple[str, str | None]]:
    """Parse ESO comma-separated label selector expression: 'k1=v1,k2=v2,marker=,exists_key'.

    Returns list of (key, value_or_none):
      - ('k1', 'v1') -> exact KV match (JSONB @>)
      - ('marker', '') -> exact empty-string marker match (JSONB @>)
      - ('exists_key', None) -> key existence match (JSONB ?)
    """
    cleaned = expr.strip()
    if not cleaned:
        return []

    clauses: list[tuple[str, str | None]] = []
    seen_keys: set[str] = set()
    for raw_clause in cleaned.split(","):
        clause = raw_clause.strip()
        if not clause:
            raise ValueError("Invalid label selector: empty clause between commas")
        if "=" in clause:
            raw_k, raw_v = clause.split("=", 1)
            k = validate_label_key(raw_k.strip())
            v = validate_label_value(raw_v.strip(), key_for_error=k)
            clauses.append((k, v))
        else:
            k = validate_label_key(clause)
            clauses.append((k, None))
        if k in seen_keys:
            raise ValueError(f"Duplicate key '{k}' in label selector")
        seen_keys.add(k)

    if len(clauses) > MAX_METADATA_ENTRIES:
        raise ValueError(f"Label selector cannot exceed {MAX_METADATA_ENTRIES} clauses")
    return clauses


def parse_search_tokens(query: str) -> tuple[list[tuple[str, str]], list[str]]:
    """Split a Cmd+K search query into (label_tokens, text_tokens) with AND semantics.

    Example: 'env=prod corvus.io/tier=gold db' -> ([('env', 'prod'), ('corvus.io/tier', 'gold')], ['db'])
    """
    label_tokens: list[tuple[str, str]] = []
    text_tokens: list[str] = []
    for tok in query.strip().split():
        if "=" in tok:
            left, right = tok.split("=", 1)
            try:
                valid_key = validate_label_key(left)
            except ValueError:
                text_tokens.append(tok)
                continue
            label_tokens.append((valid_key, right))
        else:
            text_tokens.append(tok)
    return label_tokens, text_tokens


def format_label_chip(key: str, value: str) -> str:
    """Format a label pair for compact display or search queries."""
    return f"{key}={value}" if value != "" else key
