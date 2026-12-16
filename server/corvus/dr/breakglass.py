"""Short-lived audited break-glass Personal Access Token minting under corvus_migrator."""
from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import text

from corvus.audit.logger import write_audit_event
from corvus.auth.personal_token import generate_personal_token
from corvus.db.engine import create_migrator_engine

BREAKGLASS_MIN_TTL_HOURS = 1
BREAKGLASS_MAX_TTL_HOURS = 24
BREAKGLASS_DEFAULT_TTL_HOURS = 4


class BreakGlassError(ValueError):
    """Raised when minting a break-glass PAT fails validation."""


@dataclass(frozen=True)
class BreakGlassPatResult:
    pat_id: str
    subject: str
    name: str
    token_prefix: str
    token: str
    expires_at: str
    ttl_hours: int
    cached_groups: list[str]
    has_cluster_admin_binding: bool
    warnings: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "pat_id": self.pat_id,
            "subject": self.subject,
            "name": self.name,
            "token_prefix": self.token_prefix,
            "token": self.token,
            "expires_at": self.expires_at,
            "ttl_hours": self.ttl_hours,
            "cached_groups": self.cached_groups,
            "has_cluster_admin_binding": self.has_cluster_admin_binding,
            "warnings": self.warnings,
        }


def mint_breakglass_pat(
    migrator_database_url: str,
    *,
    subject: str,
    ttl_hours: int = BREAKGLASS_DEFAULT_TTL_HOURS,
    name: str | None = None,
    reason: str = "disaster-recovery-breakglass",
) -> BreakGlassPatResult:
    """Mint a strictly short-lived (1-24h) emergency PAT under corvus_migrator when OIDC IdP is down."""
    clean_subject = (subject or "").strip()
    if not clean_subject:
        raise BreakGlassError("--subject must be a non-empty user subject ID (e.g. admin@example.com)")
    if ttl_hours < BREAKGLASS_MIN_TTL_HOURS or ttl_hours > BREAKGLASS_MAX_TTL_HOURS:
        raise BreakGlassError(
            f"--ttl-hours must be between {BREAKGLASS_MIN_TTL_HOURS} and {BREAKGLASS_MAX_TTL_HOURS} hours"
        )

    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(hours=ttl_hours)
    pat_name = (name or f"breakglass-dr-{now.strftime('%Y%m%dT%H%M%SZ')}").strip()
    clean_reason = (reason or "disaster-recovery-breakglass").strip()[:300]
    pat_id = uuid.uuid4()
    full_token, prefix, token_hash = generate_personal_token()

    engine = create_migrator_engine(migrator_database_url)
    warnings: list[str] = []
    cached_groups: list[str] = []
    has_cluster_admin = False

    try:
        with engine.begin() as conn:
            cached_groups = list(
                conn.execute(
                    text(
                        """
                        SELECT group_name
                        FROM oidc_group_memberships
                        WHERE user_subject_id = :subject
                        ORDER BY group_name ASC
                        """
                    ),
                    {"subject": clean_subject},
                ).scalars().all()
            )

            # Check if subject or any of its cached groups match a cluster-admin ClusterRoleBinding.
            admin_bindings = conn.execute(
                text(
                    """
                    SELECT rb.subjects
                    FROM role_bindings rb
                    JOIN roles r ON r.id = rb.role_id
                    WHERE r.name = 'cluster-admin' AND rb.scope_node_id IS NULL
                    """
                )
            ).scalars().all()
            group_set = set(cached_groups)
            for subjects_json in admin_bindings:
                for entry in subjects_json or []:
                    if not isinstance(entry, dict):
                        continue
                    kind = entry.get("kind")
                    sname = str(entry.get("name") or "")
                    if kind == "User" and sname == clean_subject:
                        has_cluster_admin = True
                    elif kind == "Group" and sname in group_set:
                        has_cluster_admin = True

            if not has_cluster_admin:
                warnings.append(
                    f"Subject '{clean_subject}' (cached groups: {cached_groups}) does not match any "
                    "cluster-admin ClusterRoleBinding. Run 'flask --app corvus:create_app seed' with "
                    "CORVUS_BOOTSTRAP_ADMIN_USER if cluster-admin access is needed."
                )

            conn.execute(
                text(
                    """
                    INSERT INTO personal_access_tokens (
                        id, user_subject_id, name, description, token_prefix, token_hash, expires_at
                    )
                    VALUES (
                        CAST(:id AS uuid), :subject, :name, :description, :prefix, :token_hash, :expires_at
                    )
                    """
                ),
                {
                    "id": str(pat_id),
                    "subject": clean_subject,
                    "name": pat_name,
                    "description": f"Break-glass DR PAT: {clean_reason}",
                    "prefix": prefix,
                    "token_hash": token_hash,
                    "expires_at": expires_at,
                },
            )

        write_audit_event(
            engine,
            actor_type="system",
            actor_id="corvus_migrator",
            action="mint_breakglass_pat",
            resource_type="personalAccessTokens",
            resource_id=str(pat_id),
            resource_path=pat_name,
            status="allow",
            details={
                "subject": clean_subject,
                "token_prefix": prefix,
                "ttl_hours": ttl_hours,
                "expires_at": expires_at.isoformat(),
                "reason": clean_reason,
                "cached_groups": cached_groups,
                "has_cluster_admin_binding": has_cluster_admin,
            },
        )

        return BreakGlassPatResult(
            pat_id=str(pat_id),
            subject=clean_subject,
            name=pat_name,
            token_prefix=prefix,
            token=full_token,
            expires_at=expires_at.isoformat(),
            ttl_hours=ttl_hours,
            cached_groups=cached_groups,
            has_cluster_admin_binding=has_cluster_admin,
            warnings=warnings,
        )
    finally:
        engine.dispose()
