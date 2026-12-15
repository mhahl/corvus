from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from corvus.secrets.expiry import evaluate_expiry, extract_cert_not_after, parse_expiry_input


def test_evaluate_expiry_states_and_labels():
    now = datetime(2026, 6, 15, 12, 0, tzinfo=timezone.utc)

    none_info = evaluate_expiry(None, warning_days=30, now=now)
    assert none_info.status == "none"
    assert not none_info.has_expiry
    assert not none_info.is_expired
    assert not none_info.is_expiring_soon
    assert none_info.days_remaining is None

    active_info = evaluate_expiry(now + timedelta(days=90), warning_days=30, now=now)
    assert active_info.status == "active"
    assert active_info.has_expiry
    assert not active_info.is_expired
    assert not active_info.is_expiring_soon
    assert active_info.days_remaining == 90
    assert "2026-09-13" in active_info.badge_label

    soon_info = evaluate_expiry(now + timedelta(days=12), warning_days=30, now=now)
    assert soon_info.status == "expiring"
    assert soon_info.is_expiring_soon
    assert not soon_info.is_expired
    assert soon_info.days_remaining == 12
    assert soon_info.badge_label == "Expires in 12d"

    hours_info = evaluate_expiry(now + timedelta(hours=6), warning_days=30, now=now)
    assert hours_info.status == "expiring"
    assert hours_info.is_expiring_soon
    assert hours_info.badge_label == "Expires <24h"

    expired_info = evaluate_expiry(now - timedelta(days=4, hours=2), warning_days=30, now=now)
    assert expired_info.status == "expired"
    assert expired_info.is_expired
    assert not expired_info.is_expiring_soon
    assert expired_info.days_remaining == -5
    assert expired_info.badge_label == "Expired 5d ago"


def test_parse_expiry_input_formats_and_validation():
    assert parse_expiry_input(None) is None
    assert parse_expiry_input("   ") is None

    dt_local = parse_expiry_input("2027-01-15T08:30")
    assert dt_local == datetime(2027, 1, 15, 8, 30, tzinfo=timezone.utc)

    dt_date = parse_expiry_input("2027-01-15")
    assert dt_date == datetime(2027, 1, 15, 23, 59, 59, tzinfo=timezone.utc)

    dt_z = parse_expiry_input("2027-01-15T08:30:00Z")
    assert dt_z == datetime(2027, 1, 15, 8, 30, tzinfo=timezone.utc)

    with pytest.raises(ValueError):
        parse_expiry_input("not-a-date")


def test_extract_cert_not_after():
    assert extract_cert_not_after(None) is None
    assert extract_cert_not_after({}) is None
    assert extract_cert_not_after({"not_after": "invalid"}) is None

    parsed = extract_cert_not_after({"not_after": "2028-05-01T00:00:00+00:00"})
    assert parsed == datetime(2028, 5, 1, 0, 0, tzinfo=timezone.utc)
