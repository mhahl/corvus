from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator

FIELD_ID_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_]{0,63}$")
KV_KEY_RE = re.compile(r"^[A-Za-z0-9._-]{1,253}$")
MAX_KV_KEYS = 256


class SecretFieldSpec(BaseModel):
    """Ansible Automation Platform (AAP)-style custom credential field definition."""

    id: str = Field(..., min_length=1, max_length=64)
    label: str = Field(..., min_length=1, max_length=128)
    type: Literal["string", "integer", "boolean"] = "string"
    secret: bool = False
    multiline: bool = False
    choices: list[str] | None = None
    default: str | int | bool | None = None
    help_text: str = ""

    @field_validator("id")
    @classmethod
    def validate_id(cls, value: str) -> str:
        if not FIELD_ID_RE.match(value):
            raise ValueError(
                f"Field id '{value}' must start with a letter and contain only letters, digits, and underscores"
            )
        return value

    @model_validator(mode="after")
    def validate_choices(self) -> "SecretFieldSpec":
        if self.choices is not None:
            if len(self.choices) == 0:
                raise ValueError("choices, when provided, must not be empty")
            if self.type != "string":
                raise ValueError("choices are only supported for string fields")
        return self


class SecretInputsSpec(BaseModel):
    fields: list[SecretFieldSpec] = Field(default_factory=list)
    required: list[str] = Field(default_factory=list)
    allow_extra_fields: bool = False

    @model_validator(mode="after")
    def validate_unique_and_required(self) -> "SecretInputsSpec":
        if not self.allow_extra_fields and len(self.fields) == 0:
            raise ValueError("inputs.fields must define at least one field unless allow_extra_fields is true")
        ids = [f.id for f in self.fields]
        if len(ids) != len(set(ids)):
            raise ValueError("Duplicate field ids in SecretType inputs.fields")
        id_set = set(ids)
        missing = [req for req in self.required if req not in id_set]
        if missing:
            raise ValueError(f"Required fields not defined in inputs.fields: {missing}")
        return self


class SecretTypeSchemaSpec(BaseModel):
    inputs: SecretInputsSpec

    def secret_field_ids(self) -> set[str]:
        return {f.id for f in self.inputs.fields if f.secret}

    def non_secret_field_ids(self) -> set[str]:
        return {f.id for f in self.inputs.fields if not f.secret}

    def allows_extra_fields(self) -> bool:
        return bool(self.inputs.allow_extra_fields)


def is_flexible_kv_schema(schema_spec: dict[str, Any] | SecretTypeSchemaSpec) -> bool:
    if isinstance(schema_spec, SecretTypeSchemaSpec):
        return bool(schema_spec.inputs.allow_extra_fields)
    if not isinstance(schema_spec, dict):
        return False
    inputs = schema_spec.get("inputs")
    return bool(isinstance(inputs, dict) and inputs.get("allow_extra_fields"))


def validate_kv_key(key: Any) -> str:
    if not isinstance(key, str) or not KV_KEY_RE.match(key) or key in {".", ".."}:
        raise ValueError(
            f"Invalid key '{key}': must be 1–253 characters matching [A-Za-z0-9._-] and cannot be '.' or '..'"
        )
    return key


def validate_secret_payload(schema_spec: dict[str, Any], raw_payload: dict[str, Any]) -> dict[str, Any]:
    """Validate and coerce a secret payload against an AAP-style or flexible KV SecretType schema."""
    if not isinstance(raw_payload, dict):
        raise ValueError("Secret payload must be a JSON object")
    parsed_schema = SecretTypeSchemaSpec.model_validate(schema_spec)
    required_ids = set(parsed_schema.inputs.required)
    static_ids = {f.id for f in parsed_schema.inputs.fields}
    cleaned: dict[str, Any] = {}
    errors: list[str] = []

    for field in parsed_schema.inputs.fields:
        raw_val = raw_payload.get(field.id)

        if raw_val is None or (isinstance(raw_val, str) and raw_val == ""):
            if field.type == "boolean":
                if raw_val is None:
                    cleaned[field.id] = bool(field.default) if field.default is not None else False
                else:
                    cleaned[field.id] = False
                continue

            if field.id in required_ids:
                errors.append(f"Field '{field.label}' ({field.id}) is required")
                continue
            if field.default is not None:
                cleaned[field.id] = field.default
            else:
                cleaned[field.id] = ""
            continue

        if isinstance(raw_val, (dict, list)):
            errors.append(f"Field '{field.label}' ({field.id}) must be a scalar value")
            continue

        if field.type == "string":
            val_str = ("true" if raw_val else "false") if isinstance(raw_val, bool) else str(raw_val)
            if field.choices and val_str not in field.choices:
                errors.append(
                    f"Field '{field.label}' must be one of: {', '.join(field.choices)}"
                )
                continue
            cleaned[field.id] = val_str
        elif field.type == "integer":
            try:
                cleaned[field.id] = int(raw_val)
            except (TypeError, ValueError):
                errors.append(f"Field '{field.label}' must be a valid integer")
        elif field.type == "boolean":
            if isinstance(raw_val, bool):
                cleaned[field.id] = raw_val
            else:
                cleaned[field.id] = str(raw_val).strip().lower() in {"1", "true", "yes", "on"}

    if parsed_schema.inputs.allow_extra_fields:
        extra_keys = [k for k in raw_payload.keys() if k not in static_ids]
        if len(extra_keys) > MAX_KV_KEYS:
            errors.append(f"Too many key-value entries ({len(extra_keys)}); maximum is {MAX_KV_KEYS}")
        else:
            for raw_k in extra_keys:
                try:
                    clean_k = validate_kv_key(raw_k)
                except ValueError as exc:
                    errors.append(str(exc))
                    continue
                raw_v = raw_payload[raw_k]
                if isinstance(raw_v, (dict, list)):
                    errors.append(f"Key '{clean_k}' value must be a scalar string, number, or boolean")
                    continue
                if raw_v is None:
                    cleaned[clean_k] = ""
                elif isinstance(raw_v, bool):
                    cleaned[clean_k] = "true" if raw_v else "false"
                else:
                    cleaned[clean_k] = str(raw_v)

        if not parsed_schema.inputs.fields and not cleaned and not errors:
            errors.append("At least one key-value pair is required")

    if errors:
        raise ValueError("; ".join(errors))
    return cleaned
