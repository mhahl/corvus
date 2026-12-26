from __future__ import annotations

import os
from pathlib import Path

from sqlalchemy.orm import Session

from corvus.audit.logger import get_logger
from corvus.crd.engine import ApplyResult, apply_yaml_documents
from corvus.rbac.service import create_or_update_role_binding

_log = get_logger("corvus.seeder")


def resolve_seeds_dir() -> Path:
    candidates: list[Path] = []
    env_dir = os.environ.get("CORVUS_SEEDS_DIR", "").strip()
    if env_dir:
        candidates.append(Path(env_dir))
    candidates.append(Path.cwd() / "seeds")
    candidates.append(Path(__file__).resolve().parent.parent.parent / "seeds")
    candidates.append(Path("/app/seeds"))
    for candidate in candidates:
        if candidate.is_dir() and any(candidate.glob("*.yaml")):
            return candidate
    raise FileNotFoundError(
        f"Could not locate Corvus seed YAML directory; searched: {[str(c) for c in candidates]}"
    )


def seed_builtin_yaml(
    session: Session,
    *,
    seeds_dir: Path | None = None,
    bootstrap_admin_group: str = "",
    bootstrap_admin_user: str = "",
) -> list[ApplyResult]:
    """Idempotently seed built-in Roles, SecretTypes, and bootstrap ClusterRoleBinding (runs as corvus_migrator)."""
    resolved_dir = seeds_dir or resolve_seeds_dir()
    yaml_files = sorted(resolved_dir.glob("*.yaml"))
    if not yaml_files:
        raise FileNotFoundError(f"No seed YAML files found in {resolved_dir}")

    results: list[ApplyResult] = []
    for yaml_path in yaml_files:
        content = yaml_path.read_text(encoding="utf-8")
        results.extend(
            apply_yaml_documents(
                session,
                content,
                actor_id="system:seed",
                dry_run=False,
                is_seeder=True,
            )
        )

    bootstrap_subjects: list[dict[str, str]] = []
    if bootstrap_admin_group:
        for grp in [g.strip() for g in bootstrap_admin_group.split(",") if g.strip()]:
            bootstrap_subjects.append({"kind": "Group", "name": grp})
    if bootstrap_admin_user:
        for usr in [u.strip() for u in bootstrap_admin_user.split(",") if u.strip()]:
            bootstrap_subjects.append({"kind": "User", "name": usr})

    if bootstrap_subjects:
        binding, created = create_or_update_role_binding(
            session,
            name="bootstrap-cluster-admins",
            role_name="cluster-admin",
            scope_node_id=None,
            subjects=bootstrap_subjects,
            actor_id="system:seed",
            is_builtin=True,
            enforce_rbac=False,
        )
        results.append(
            ApplyResult(
                kind="ClusterRoleBinding",
                name=binding.name,
                action="created" if created else "updated",
            )
        )

    created_count = sum(1 for r in results if r.action == "created")
    updated_count = sum(1 for r in results if r.action == "updated")
    _log.info(
        "seed_builtin_yaml_complete",
        seeds_dir=str(resolved_dir),
        files_count=len(yaml_files),
        resources_total=len(results),
        created=created_count,
        updated=updated_count,
        bootstrap_subjects_count=len(bootstrap_subjects),
    )
    return results
