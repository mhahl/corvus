from __future__ import annotations

import json
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Iterator

from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker

from corvus.audit.logger import get_logger

_log = get_logger("corvus.rls")


@dataclass(frozen=True)
class RLSContext:
    subject_type: str  # "user" | "machine_account"
    subject_id: str
    groups: tuple[str, ...] = ()
    display_name: str = ""
    source_ip: str = ""

    @property
    def groups_json(self) -> str:
        return json.dumps(list(self.groups))


def set_rls_context(session: Session, ctx: RLSContext) -> None:
    """Bind transaction-local PostgreSQL RLS session variables via parameterized set_config(..., true)."""
    if ctx.subject_type not in {"user", "machine_account"}:
        raise ValueError(f"Unsupported RLS subject_type: {ctx.subject_type}")
    if not ctx.subject_id or not ctx.subject_id.strip():
        raise ValueError("RLS subject_id must be non-empty")

    session.execute(
        text(
            """
            SELECT
                set_config('app.subject_type', :subject_type, true),
                set_config('app.subject_id', :subject_id, true),
                set_config('app.groups', :groups_json, true)
            """
        ),
        {
            "subject_type": ctx.subject_type,
            "subject_id": ctx.subject_id,
            "groups_json": ctx.groups_json,
        },
    )


def clear_rls_context(session: Session) -> None:
    """Explicitly clear transaction-local RLS session variables (fail-closed)."""
    session.execute(
        text(
            """
            SELECT
                set_config('app.subject_type', '', true),
                set_config('app.subject_id', '', true),
                set_config('app.groups', '[]', true)
            """
        )
    )


@contextmanager
def rls_session(
    session_factory: sessionmaker[Session],
    ctx: RLSContext,
) -> Iterator[Session]:
    """Open an explicit DB transaction with transaction-local PostgreSQL RLS context bound."""
    session = session_factory()
    try:
        with session.begin():
            set_rls_context(session, ctx)
            _log.debug(
                "rls_context_bound",
                subject_type=ctx.subject_type,
                subject_id=ctx.subject_id,
                group_count=len(ctx.groups),
            )
            yield session
    except Exception as exc:
        _log.debug(
            "rls_session_rollback",
            subject_type=ctx.subject_type,
            subject_id=ctx.subject_id,
            error_type=type(exc).__name__,
        )
        raise
    finally:
        session.close()
