"""Integration tests for Settings -> Platform & security forms, CSRF, and RLS."""
from __future__ import annotations

import re


def _proxy_headers(email: str, groups: str = "") -> dict[str, str]:
    return {
        "X-Corvus-Proxy-Secret": "test-proxy-secret",
        "X-Forwarded-Email": email,
        "X-Forwarded-User": email,
        "X-Forwarded-Groups": groups,
    }


def _extract_csrf(html: str) -> str:
    m = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
    assert m, "CSRF meta tag not found"
    return m.group(1)


def test_platform_settings_forms_csrf_update_and_reset(pg_app):
    client = pg_app.test_client()
    admin_headers = _proxy_headers("admin@corvus.local", "admins")

    resp = client.get("/settings", headers=admin_headers)
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert 'name="csrf_token"' not in html
    assert html.count('name="_csrf_token"') >= 3
    csrf = _extract_csrf(html)

    # 1. Update application name
    r_name = client.post(
        "/settings/app-name",
        headers=admin_headers,
        data={"_csrf_token": csrf, "app_name": "Secret Server"},
        follow_redirects=True,
    )
    assert r_name.status_code == 200
    body_name = r_name.get_data(as_text=True)
    assert "<title>Settings | Secret Server</title>" in body_name

    # 2. Update runtime settings & classification banner
    r_plat = client.post(
        "/settings/platform",
        headers=admin_headers,
        data={
            "_csrf_token": csrf,
            "reveal_timeout_seconds": "90",
            "expiry_warning_days": "14",
            "eso_audit_dedupe_seconds": "600",
            "pat_max_ttl_days": "30",
            "audit_retention_days": "180",
            "sign_out_url": "/oauth2/sign_out",
            "env_banner_text": "CUSTOM BANNER TEXT",
            "env_banner_bg": "#b91c1c",
            "env_banner_fg": "#ffffff",
        },
        follow_redirects=True,
    )
    assert r_plat.status_code == 200
    body_plat = r_plat.get_data(as_text=True)
    assert 'aria-label="Environment classification banner"' in body_plat
    assert "CUSTOM BANNER TEXT" in body_plat
    assert "background-color: #b91c1c; color: #ffffff;" in body_plat

    # 3. Reset runtime overrides (verifies DELETE grant + RLS policy)
    r_reset = client.post(
        "/settings/platform/reset",
        headers=admin_headers,
        data={"_csrf_token": csrf},
        follow_redirects=True,
    )
    assert r_reset.status_code == 200
    body_reset = r_reset.get_data(as_text=True)
    assert 'aria-label="Environment classification banner"' not in body_reset
    assert "CUSTOM BANNER TEXT" not in body_reset
    assert "<title>Settings | Secret Server</title>" in body_reset
