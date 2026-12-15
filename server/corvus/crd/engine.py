"""CRD YAML engine facade re-exporting exporters, applier, and Secret YAML handlers."""

from __future__ import annotations

from corvus.crd.applier import ApplyResult, apply_yaml_documents
from corvus.crd.exporters import (
    SECRET_REDACTED_SENTINEL,
    _dump_secret_yaml,
    _dump_yaml,
    export_all_config_yaml,
    export_directory_yaml,
    export_machine_account_yaml,
    export_role_binding_yaml,
    export_role_yaml,
    export_secret_redacted_yaml,
    export_secret_type_yaml,
    export_secret_unredacted_yaml,
)
from corvus.crd.secret_yaml import (
    SecretYamlApplySummary,
    SecretYamlCreateSummary,
    apply_secret_yaml,
    create_secret_from_yaml,
)

__all__ = [
    "ApplyResult",
    "SECRET_REDACTED_SENTINEL",
    "SecretYamlApplySummary",
    "SecretYamlCreateSummary",
    "_dump_secret_yaml",
    "_dump_yaml",
    "apply_secret_yaml",
    "apply_yaml_documents",
    "create_secret_from_yaml",
    "export_all_config_yaml",
    "export_directory_yaml",
    "export_machine_account_yaml",
    "export_role_binding_yaml",
    "export_role_yaml",
    "export_secret_redacted_yaml",
    "export_secret_type_yaml",
    "export_secret_unredacted_yaml",
]
