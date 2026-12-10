from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Literal

ExpiryStatus = Literal["none", "active", "expiring", "expired"]


@dataclass(frozen=True)
class ExpiryInfo:
    expires_at: datetime | None
    status: ExpiryStatus
    days_remaining: int | None
    is_expired: bool
    is_expiring_soon: bool
    badge_label: str

    @property
    def has_expiry(self) -> bool:
        return self.expires_at is not None

    @property
    def isoformat(self) -> str | None:
        return self.expires_at.isoformat() if self.expires_at else None

    @property
    def datetime_local_value(self) -> str:
        if self.expires_at is None:
            return ""
        return self.expires_at.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M")


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def evaluate_expiry(
    expires_at: datetime | None,
    *,
    warning_days: int = 30,
    now: datetime | None = None,
) -> ExpiryInfo:
    """Evaluate live UTC expiry status for any secret."""
    if expires_at is None:
        return ExpiryInfo(
            expires_at=None,
            status="none",
            days_remaining=None,
            is_expired=False,
            is_expiring_soon=False,
            badge_label="",
        )

    exp_utc = _ensure_utc(expires_at)
    ref_now = _ensure_utc(now) if now is not None else datetime.now(timezone.utc)
    delta = exp_utc - ref_now
    days_remaining = delta.days

    if exp_utc <= ref_now:
        days_ago = abs(days_remaining)
        if days_ago == 0:
            label = "Expired today"
        else:
            label = f"Expired {days_ago}d ago"
        return ExpiryInfo(
            expires_at=exp_utc,
            status="expired",
            days_remaining=days_remaining,
            is_expired=True,
            is_expiring_soon=False,
            badge_label=label,
        )

    if days_remaining <= warning_days:
        if days_remaining == 0:
            label = "Expires <24h"
        else:
            label = f"Expires in {days_remaining}d"
        return ExpiryInfo(
            expires_at=exp_utc,
            status="expiring",
            days_remaining=days_remaining,
            is_expired=False,
            is_expiring_soon=True,
            badge_label=label,
        )

    return ExpiryInfo(
        expires_at=exp_utc,
        status="active",
        days_remaining=days_remaining,
        is_expired=False,
        is_expiring_soon=False,
        badge_label=f"Expires {exp_utc.strftime('%Y-%m-%d')}",
    )


def parse_expiry_input(raw: str | None) -> datetime | None:
    """Parse an HTML datetime-local, date-only, or ISO-8601 string into UTC datetime."""
    if raw is None:
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None

    # Date-only input YYYY-MM-DD -> end of day UTC
    if len(cleaned) == 10 and cleaned[4] == "-" and cleaned[7] == "-":
        try:
            dt = datetime.strptime(cleaned, "%Y-%m-%d").replace(
                hour=23, minute=59, second=59, tzinfo=timezone.utc
            )
            return dt
        except ValueError as exc:
            raise ValueError(f"Invalid expiry date '{cleaned}'; expected YYYY-MM-DD or YYYY-MM-DDTHH:MM") from exc

    iso_candidate = cleaned[:-1] + "+00:00" if cleaned.endswith("Z") else cleaned
    try:
        dt = datetime.fromisoformat(iso_candidate)
    except ValueError as exc:
        raise ValueError(
            f"Invalid expiry timestamp '{cleaned}'; expected ISO-8601 or YYYY-MM-DDTHH:MM (UTC)"
        ) from exc
    return _ensure_utc(dt)


def extract_cert_not_after(non_sensitive_meta: dict[str, Any] | None) -> datetime | None:
    """Extract parsed X.509 not_after timestamp from certificate metadata if present."""
    if not non_sensitive_meta:
        return None
    raw = non_sensitive_meta.get("not_after")
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        return parse_expiry_input(raw)
    except ValueError:
        return None
