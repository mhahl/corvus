"""Vault secrets service facade re-exporting domain modules."""

from __future__ import annotations

from corvus.secrets.crud import (
    create_secret,
    decrypt_secret_version,
    diff_secret_versions,
    get_masked_secret_fields,
    restore_secret_version,
    update_secret_expiry,
    update_secret_metadata,
    update_secret_value,
    update_secret_value_if_changed,
)
from corvus.secrets.directories import (
    create_directory,
    ensure_directory_hierarchy,
    rename_or_move_node,
)
from corvus.secrets.errors import (
    NODE_NAME_RE,
    CorvusError,
    NotFoundError,
    PermissionDeniedError,
    escape_sql_like,
    has_permission,
    normalize_path,
    record_node_access,
    validate_node_name,
)
from corvus.secrets.trash import (
    purge_all_trash,
    purge_node,
    restore_node,
    soft_delete_node,
)
from corvus.secrets.tree import (
    TreeNodeView,
    build_accessible_tree,
    count_expiring_alerts,
    list_expiring_secrets,
    search_vault,
)

__all__ = [
    "NODE_NAME_RE",
    "CorvusError",
    "NotFoundError",
    "PermissionDeniedError",
    "TreeNodeView",
    "build_accessible_tree",
    "count_expiring_alerts",
    "create_directory",
    "create_secret",
    "decrypt_secret_version",
    "diff_secret_versions",
    "ensure_directory_hierarchy",
    "escape_sql_like",
    "get_masked_secret_fields",
    "has_permission",
    "list_expiring_secrets",
    "normalize_path",
    "purge_all_trash",
    "purge_node",
    "record_node_access",
    "rename_or_move_node",
    "restore_node",
    "restore_secret_version",
    "search_vault",
    "soft_delete_node",
    "update_secret_expiry",
    "update_secret_metadata",
    "update_secret_value",
    "update_secret_value_if_changed",
    "validate_node_name",
]
