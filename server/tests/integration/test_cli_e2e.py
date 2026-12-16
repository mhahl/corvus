"""End-to-end integration tests for CLI device-flow login, secret duplicate, platform settings API, and corvus-cli."""

from __future__ import annotations

import json
from pathlib import Path
import re
import sys
import threading

from click.testing import CliRunner
from werkzeug.serving import make_server


REPO_ROOT = Path(__file__).resolve().parents[3]
CLI_SRC = str(REPO_ROOT / "cli" / "src")
if CLI_SRC not in sys.path:
    sys.path.insert(0, CLI_SRC)

from corvus_cli.config import ConfigStore  # noqa: E402
from corvus_cli.main import cli  # noqa: E402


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


def test_device_flow_approve_replay_and_deny(pg_app):
    client = pg_app.test_client()
    admin_headers = _proxy_headers("admin@corvus.local", "admins")

    # 1. Start device auth without any auth headers
    r_start = client.post("/api/v1/auth/device", json={"client_name": "dev-laptop"})
    assert r_start.status_code == 200
    started = r_start.get_json()
    device_code = started["device_code"]
    user_code = started["user_code"]
    assert len(device_code) >= 32
    assert "-" in user_code

    # 2. Poll before approval -> authorization_pending
    r_pend = client.post("/api/v1/auth/device/token", json={"device_code": device_code})
    assert r_pend.status_code == 400
    assert r_pend.get_json()["error"] == "authorization_pending"

    # 3. Browser OIDC user opens /device?code=... and approves
    r_page = client.get(f"/device?code={user_code}", headers=admin_headers)
    assert r_page.status_code == 200
    html = r_page.get_data(as_text=True)
    assert user_code in html
    csrf = _extract_csrf(html)

    r_approve = client.post(
        "/device",
        headers=admin_headers,
        data={
            "_csrf_token": csrf,
            "user_code": user_code,
            "expires_days": "14",
            "decision": "approve",
        },
    )
    assert r_approve.status_code == 200
    assert "CLI login approved" in r_approve.get_data(as_text=True)

    # 4. Poll returns real PAT once
    r_tok = client.post("/api/v1/auth/device/token", json={"device_code": device_code})
    assert r_tok.status_code == 200
    tok_data = r_tok.get_json()
    assert tok_data["access_token"].startswith("corvus_pat_")
    assert tok_data["subject_id"] == "admin@corvus.local"
    assert tok_data["pat_id"]

    # 5. Second poll (replay) is rejected
    r_replay = client.post("/api/v1/auth/device/token", json={"device_code": device_code})
    assert r_replay.status_code == 400
    assert r_replay.get_json()["error"] == "expired_token"

    # 6. Verify issued PAT works against /api/v1/whoami
    r_who = client.get("/api/v1/whoami", headers={"Authorization": f"Bearer {tok_data['access_token']}"})
    assert r_who.status_code == 200
    assert r_who.get_json()["subject_id"] == "admin@corvus.local"

    # 7. Second flow denied by user
    r_start2 = client.post("/api/v1/auth/device", json={"client_name": "untrusted-box"})
    started2 = r_start2.get_json()
    r_deny = client.post(
        "/device",
        headers=admin_headers,
        data={
            "_csrf_token": csrf,
            "user_code": started2["user_code"],
            "decision": "deny",
        },
    )
    assert r_deny.status_code == 200
    r_poll_deny = client.post("/api/v1/auth/device/token", json={"device_code": started2["device_code"]})
    assert r_poll_deny.status_code == 400
    assert r_poll_deny.get_json()["error"] == "access_denied"


def test_corvus_cli_end_to_end_against_live_server(pg_app, tmp_path):
    # Mint a device-flow PAT via test_client first, then drive real `corvus` CLI over HTTP
    tc = pg_app.test_client()
    admin_headers = _proxy_headers("admin@corvus.local", "admins")

    started = tc.post("/api/v1/auth/device", json={"client_name": "e2e-cli"}).get_json()
    csrf = _extract_csrf(tc.get(f"/device?code={started['user_code']}", headers=admin_headers).get_data(as_text=True))
    assert (
        tc.post(
            "/device",
            headers=admin_headers,
            data={"_csrf_token": csrf, "user_code": started["user_code"], "expires_days": "30", "decision": "approve"},
        ).status_code
        == 200
    )
    tok_data = tc.post("/api/v1/auth/device/token", json={"device_code": started["device_code"]}).get_json()

    srv = make_server("127.0.0.1", 0, pg_app, threaded=True)
    port = srv.server_port
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        base_url = f"http://127.0.0.1:{port}"
        cfg_dir = tmp_path / "corvus-config"
        store = ConfigStore(cfg_dir)
        from corvus_cli.config import ProfileConfig

        store.save_profile(
            ProfileConfig(
                name="default",
                url=base_url,
                token=tok_data["access_token"],
                allow_insecure_http=True,
                pat_id=tok_data["pat_id"],
                pat_name=tok_data["pat_name"],
                subject_id=tok_data["subject_id"],
                expires_at=tok_data["expires_at"],
            ),
            set_active=True,
        )

        env = {"CORVUS_CONFIG_DIR": str(cfg_dir)}
        runner = CliRunner()

        # whoami
        r_who = runner.invoke(cli, ["-o", "json", "whoami"], env=env)
        assert r_who.exit_code == 0, r_who.output
        assert json.loads(r_who.output)["subject_id"] == "admin@corvus.local"

        # mkdir + cd + pwd + ls + relative create/get/cp + cd .. / cd -
        assert runner.invoke(cli, ["mkdir", "cli-e2e"], env=env).exit_code == 0
        r_cd = runner.invoke(cli, ["cd", "cli-e2e"], env=env)
        assert r_cd.exit_code == 0, r_cd.output
        assert runner.invoke(cli, ["pwd"], env=env).output.strip() == "/cli-e2e"

        r_create = runner.invoke(
            cli,
            ["create", "app", "--type", "kv", "-f", "api_key=super-secret-42", "--label", "env=staging"],
            env=env,
        )
        assert r_create.exit_code == 0, r_create.output

        r_ls = runner.invoke(cli, ["ls"], env=env)
        assert r_ls.exit_code == 0, r_ls.output
        assert "app" in r_ls.output

        r_masked = runner.invoke(cli, ["get", "app"], env=env)
        assert r_masked.exit_code == 0, r_masked.output
        assert "super-secret-42" not in r_masked.output

        r_field = runner.invoke(cli, ["get", "app", "--field", "api_key", "--raw"], env=env)
        assert r_field.exit_code == 0, r_field.output
        assert r_field.output == "super-secret-42"

        r_dup = runner.invoke(cli, ["cp", "app", "app-copy"], env=env)
        assert r_dup.exit_code == 0, r_dup.output
        r_dup_val = runner.invoke(cli, ["get", "app-copy", "--field", "api_key", "--raw"], env=env)
        assert r_dup_val.exit_code == 0, r_dup_val.output
        assert r_dup_val.output == "super-secret-42"

        assert runner.invoke(cli, ["cd", ".."], env=env).output.strip() == "/"
        assert runner.invoke(cli, ["cd", "-"], env=env).output.strip() == "/cli-e2e"

        # platform settings API parity under 'corvus adm'
        r_set = runner.invoke(
            cli,
            ["adm", "settings", "set", "--app-name", "CLI Vault", "--env-banner-text", "STAGING"],
            env=env,
        )
        assert r_set.exit_code == 0, r_set.output

        r_get_s = runner.invoke(cli, ["-o", "json", "adm", "settings", "get"], env=env)
        assert r_get_s.exit_code == 0, r_get_s.output
        settings_payload = json.loads(r_get_s.output)["settings"]
        assert settings_payload["app_name"] == "CLI Vault"
        assert settings_payload["env_banner_text"] == "STAGING"

        assert runner.invoke(cli, ["adm", "settings", "reset", "-y"], env=env).exit_code == 0

        # logout revokes the PAT on the server and clears local credentials
        r_out = runner.invoke(cli, ["logout"], env=env)
        assert r_out.exit_code == 0, r_out.output
        assert "Revoked server token" in r_out.output

        # Verify revoked PAT can no longer authenticate
        r_revoked = tc.get("/api/v1/whoami", headers={"Authorization": f"Bearer {tok_data['access_token']}"})
        assert r_revoked.status_code == 401
    finally:
        srv.shutdown()


def test_copy_cli_login_command_page_and_logout_revocation(pg_app, tmp_path):
    tc = pg_app.test_client()
    admin_headers = _proxy_headers("admin@corvus.local", "admins")

    # 1. GET /cli-login shows the Display Token gate and respects X-Forwarded-Proto/Host without minting a PAT
    r_get = tc.get(
        "/cli-login",
        headers={
            **admin_headers,
            "X-Forwarded-Proto": "https",
            "X-Forwarded-Host": "secrets.example.com",
        },
    )
    assert r_get.status_code == 200
    html_get = r_get.get_data(as_text=True)
    assert "Display token" in html_get
    assert "corvus login --url https://secrets.example.com" in html_get
    assert "corvus_pat_" not in html_get

    # 2. POST /cli-login without CSRF token is rejected
    r_no_csrf = tc.post("/cli-login", headers=admin_headers, data={"expires_days": "1"})
    assert r_no_csrf.status_code in {400, 403}

    # 3. POST /cli-login with valid CSRF mints PAT, returns Cache-Control: no-store and login commands
    csrf = _extract_csrf(html_get)
    r_post = tc.post(
        "/cli-login",
        headers=admin_headers,
        data={"_csrf_token": csrf, "expires_days": "1", "token_label": "bastion"},
    )
    assert r_post.status_code == 200
    assert "no-store" in (r_post.headers.get("Cache-Control") or "")
    html_post = r_post.get_data(as_text=True)
    assert "cli-bastion-" in html_post
    m_tok = re.search(r"corvus_pat_[A-Za-z0-9_-]+", html_post)
    assert m_tok, "Minted PAT not found in /cli-login response"
    minted_token = m_tok.group(0)
    assert f"--token {minted_token}" in html_post
    assert "--token-stdin" in html_post

    # 4. Run the pasted `corvus login --url ... --token ...` against a live server and verify logout revokes it
    srv = make_server("127.0.0.1", 0, pg_app, threaded=True)
    port = srv.server_port
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        cfg_dir = tmp_path / "copy-login-cfg"
        env = {"CORVUS_CONFIG_DIR": str(cfg_dir)}
        runner = CliRunner()

        r_login = runner.invoke(
            cli,
            [
                "--allow-insecure-http",
                "login",
                "--url",
                f"http://127.0.0.1:{port}",
                "--token",
                minted_token,
            ],
            env=env,
        )
        assert r_login.exit_code == 0, r_login.output

        store = ConfigStore(cfg_dir)
        prof = store.load_profile("default")
        assert prof.pat_id, "pat_id should be captured from /api/v1/whoami"
        assert prof.pat_name and prof.pat_name.startswith("cli-bastion-")

        r_out = runner.invoke(cli, ["logout"], env=env)
        assert r_out.exit_code == 0, r_out.output
        assert "Revoked server token" in r_out.output

        # Verify revoked PAT can no longer authenticate
        r_revoked = tc.get("/api/v1/whoami", headers={"Authorization": f"Bearer {minted_token}"})
        assert r_revoked.status_code == 401
    finally:
        srv.shutdown()
