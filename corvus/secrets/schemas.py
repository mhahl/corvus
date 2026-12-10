from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator

FIELD_ID_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_]{0,63}$")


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
    fields: list[SecretFieldSpec] = Field(..., min_length=1)
    required: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def validate_unique_and_required(self) -> "SecretInputsSpec":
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


def validate_secret_payload(schema_spec: dict[str, Any], raw_payload: dict[str, Any]) -> dict[str, Any]:
    """Validate and coerce a secret payload against an AAP-style SecretType schema."""
    parsed_schema = SecretTypeSchemaSpec.model_validate(schema_spec)
    required_ids = set(parsed_schema.inputs.required)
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

        if field.type == "string":
            val_str = str(raw_val)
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

    if errors:
        raise ValueError("; ".join(errors))
    return cleaned
