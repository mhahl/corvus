"""End-to-end integration test driving real push-only corvus-agent against the Corvus server + PostgreSQL RLS."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import sys
import tempfile
import threading

from sqlalchemy import select
from werkzeug.serving import make_server

from corvus.auth.machine_token import generate_machine_token
from corvus.db.models import AuditLog, MachineAccount, Node
from corvus.db.rls import RLSContext, rls_session
from corvus.rbac.service import create_or_update_role_binding
from corvus.secrets.service import create_directory, update_secret_expiry

AGENT_SRC = Path(__file__).resolve().parents[3] / "agent" / "src"
if str(AGENT_SRC) not in sys.path:
    sys.path.insert(0, str(AGENT_SRC))

from corvus_agent.client import CorvusClient, verify_rbac_bindings, verify_rbac_warnings  # noqa: E402
from corvus_agent.config import AccountConfig, load_config  # noqa: E402
from corvus_agent.os_backend.base import OSBackend, UserInfo  # noqa: E402
from corvus_agent.rotator import run_rotation  # noqa: E402
from corvus_agent.state import StateStore  # noqa: E402

ADMIN_CTX = RLSContext(subject_type="user", subject_id="root@corvus.local", groups=("admins",))


class _FakeHostBackend(OSBackend):
    platform_name = "linux"

    def __init__(self) -> None:
        self.passwords: dict[str, str] = {}
        self.ssh_keys: dict[str, dict[str, str]] = {}

    def user_exists(self, username: str) -> bool:
        return True

    def get_user_info(self, username: str) -> UserInfo:
        return UserInfo(username=username, uid=0, gid=0, home_dir="/root", shell="/bin/bash")

    def ensure_user(self, account: AccountConfig) -> UserInfo:
        return self.get_user_info(account.username)

    def set_password(self, username: str, password: str) -> None:
        self.passwords[username] = password

    def apply_ssh_keys(
        self,
        account: AccountConfig,
        *,
        public_key: str,
        private_key: str | None = None,
        key_type: str = "ecdsa",
    ) -> None:
        self.ssh_keys[account.username] = {"public_key": public_key, "key_type": key_type}

    def check_prerequisites(self) -> list[str]:
        return []


def test_corvus_agent_push_only_escrow_rbac_and_audit_dedupe_e2e(pg_app):
    sf = pg_app.extensions["corvus_session_factory"]

    push_token, push_prefix, push_hash = generate_machine_token()

    with rls_session(sf, ADMIN_CTX) as session:
        servers_dir = create_directory(session, name="servers", parent_id=None, created_by=ADMIN_CTX.subject_id)
        host_dir = create_directory(
            session, name="app01.example.com", parent_id=servers_dir.id, created_by=ADMIN_CTX.subject_id
        )

        # Create write-only secret-escrow MachineAccount scoped strictly to /servers/app01.example.com
        ma_push = MachineAccount(
            name="ma-agent-app01",
            description="Push-only rotation agent",
            token_prefix=push_prefix,
            token_hash=push_hash,
            enabled=True,
            created_by=ADMIN_CTX.subject_id,
        )
        session.add(ma_push)
        session.flush()

        create_or_update_role_binding(
            session,
            name="bind-agent-push-app01",
            role_name="secret-escrow",
            scope_node_id=host_dir.id,
            subjects=[{"kind": "MachineAccount", "name": "ma-agent-app01"}],
            actor_id=ADMIN_CTX.subject_id,
        )

    server = make_server("127.0.0.1", 0, pg_app)
    base_url = f"http://127.0.0.1:{server.server_port}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        with tempfile.TemporaryDirectory() as tmp:
            def _write_private(path: Path, content: str) -> None:
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    handle.write(content)

            push_cfg_path = Path(tmp) / "push.toml"
            push_state = Path(tmp) / "push_state"
            _write_private(
                push_cfg_path,
                f"""
[corvus]
url = "{base_url}"
allow_insecure_http = true
verify_tls = false
token = "{push_token}"
fqdn = "app01.example.com"

[rotation]
state_dir = "{push_state}"

[[accounts]]
username = "root"
mode = "push"
rotate_password = true
rotate_ssh_key = false
""",
            )
            push_cfg = load_config(push_cfg_path)
            push_client = CorvusClient(push_cfg.corvus, max_retries=0)

            who_push = push_client.whoami()
            assert verify_rbac_bindings(push_cfg, who_push) == []
            assert verify_rbac_warnings(push_cfg, who_push) == []

            backend = _FakeHostBackend()
            store = StateStore(push_state)
            res1 = run_rotation(push_cfg, push_client, backend, store)
            assert [r.action for r in res1] == ["rotated"]
            assert "root" in backend.passwords
            # Default KVM-friendly 5x4 grouped password format
            assert len(backend.passwords["root"].split("-")) == 5

            # Verify two-phase metadata confirmation wrote agent-status=applied & agent-applied-version=v1
            pw_path = "/servers/app01.example.com/root/password"
            meta = push_client.get_secret_metadata(pw_path)
            assert meta is not None
            assert meta.current_version == 1
            assert meta.labels["agent-status"] == "applied"
            assert meta.labels["agent-applied-version"] == "v1"

            # Subsequent metadata polls skip rotation and deduplicate MA metadata read audit logs
            res2 = run_rotation(push_cfg, push_client, backend, store)
            res3 = run_rotation(push_cfg, push_client, backend, store)
            assert [r.action for r in res2] == ["skipped"]
            assert [r.action for r in res3] == ["skipped"]

            with rls_session(sf, ADMIN_CTX) as session:
                read_audits = session.scalars(
                    select(AuditLog).where(
                        AuditLog.actor_id == "ma-agent-app01",
                        AuditLog.action == "read",
                        AuditLog.resource_type == "secrets",
                    )
                ).all()
                assert len(read_audits) == 1

                # Generic expiry trigger: expire the secret via standard Corvus expiry update
                pw_node = session.scalar(select(Node).where(Node.full_path == pw_path, Node.deleted_at.is_(None)))
                assert pw_node is not None
                update_secret_expiry(
                    session,
                    node_id=pw_node.id,
                    expires_at=datetime.now(timezone.utc) - timedelta(seconds=5),
                )

            # Next agent poll immediately rotates to v2 and confirms agent-applied-version=v2
            first_pw = backend.passwords["root"]
            res4 = run_rotation(push_cfg, push_client, backend, store)
            assert [r.action for r in res4] == ["rotated"]
            assert res4[0].reason == "secret_expired"
            assert res4[0].version == 2
            assert backend.passwords["root"] != first_pw

            meta2 = push_client.get_secret_metadata(pw_path)
            assert meta2 is not None
            assert meta2.current_version == 2
            assert meta2.labels["agent-status"] == "applied"
            assert meta2.labels["agent-applied-version"] == "v2"
    finally:
        server.shutdown()
        server.server_close()
