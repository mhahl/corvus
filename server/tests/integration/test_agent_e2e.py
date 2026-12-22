"""End-to-end integration test driving real corvus-agent against the Corvus server + PostgreSQL RLS."""
from __future__ import annotations

import os
from pathlib import Path
import sys
import tempfile
import threading

from sqlalchemy import select
from werkzeug.serving import make_server

from corvus.auth.machine_token import generate_machine_token
from corvus.db.models import AuditLog, MachineAccount
from corvus.db.rls import RLSContext, rls_session
from corvus.rbac.service import create_or_update_role_binding
from corvus.secrets.service import create_directory, create_secret

AGENT_SRC = Path(__file__).resolve().parents[3] / "agent" / "src"
if str(AGENT_SRC) not in sys.path:
    sys.path.insert(0, str(AGENT_SRC))

from corvus_agent.client import CorvusClient, verify_rbac_bindings  # noqa: E402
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
        key_type: str = "ed25519",
    ) -> None:
        self.ssh_keys[account.username] = {"public_key": public_key, "key_type": key_type}

    def check_prerequisites(self) -> list[str]:
        return []


def test_corvus_agent_push_pull_rbac_and_audit_dedupe_e2e(pg_app):
    sf = pg_app.extensions["corvus_session_factory"]
    crypto = pg_app.extensions["corvus_crypto"]

    push_token, push_prefix, push_hash = generate_machine_token()
    pull_token, pull_prefix, pull_hash = generate_machine_token()

    with rls_session(sf, ADMIN_CTX) as session:
        servers_dir = create_directory(session, name="servers", parent_id=None, created_by=ADMIN_CTX.subject_id)
        host_dir = create_directory(
            session, name="app01.example.com", parent_id=servers_dir.id, created_by=ADMIN_CTX.subject_id
        )
        deploy_dir = create_directory(session, name="deploy", parent_id=host_dir.id, created_by=ADMIN_CTX.subject_id)

        # Create write-only corvus-agent MachineAccount scoped to /servers/app01.example.com
        ma_push = MachineAccount(
            name="ma-agent-app01",
            description="Push rotation agent",
            token_prefix=push_prefix,
            token_hash=push_hash,
            enabled=True,
            created_by=ADMIN_CTX.subject_id,
        )
        ma_pull = MachineAccount(
            name="ma-pull-app01",
            description="Pull sync agent",
            token_prefix=pull_prefix,
            token_hash=pull_hash,
            enabled=True,
            created_by=ADMIN_CTX.subject_id,
        )
        session.add_all([ma_push, ma_pull])
        session.flush()

        create_or_update_role_binding(
            session,
            name="bind-agent-push-app01",
            role_name="corvus-agent",
            scope_node_id=host_dir.id,
            subjects=[{"kind": "MachineAccount", "name": "ma-agent-app01"}],
            actor_id=ADMIN_CTX.subject_id,
        )
        create_or_update_role_binding(
            session,
            name="bind-agent-pull-app01",
            role_name="eso-reader",
            scope_node_id=host_dir.id,
            subjects=[{"kind": "MachineAccount", "name": "ma-pull-app01"}],
            actor_id=ADMIN_CTX.subject_id,
        )

        # Pre-seed a secret for pull mode
        from corvus.db.models import SecretType

        account_st = session.scalar(select(SecretType).where(SecretType.name == "account"))
        assert account_st is not None
        create_secret(
            session,
            crypto,
            name="password",
            parent_id=deploy_dir.id,
            secret_type_id=account_st.id,
            raw_payload={"username": "deploy", "password": "CentralPassword!987"},
            created_by=ADMIN_CTX.subject_id,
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

            # 1. Push mode with write-only corvus-agent MachineAccount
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

            backend = _FakeHostBackend()
            store = StateStore(push_state)
            res1 = run_rotation(push_cfg, push_client, backend, store)
            assert [r.action for r in res1] == ["rotated"]
            assert "root" in backend.passwords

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

            # 2. Pull mode with eso-reader MachineAccount
            pull_cfg_path = Path(tmp) / "pull.toml"
            pull_state = Path(tmp) / "pull_state"
            _write_private(
                pull_cfg_path,
                f"""
[corvus]
url = "{base_url}"
allow_insecure_http = true
verify_tls = false
token = "{pull_token}"
fqdn = "app01.example.com"

[rotation]
state_dir = "{pull_state}"

[[accounts]]
username = "deploy"
mode = "pull"
rotate_password = true
rotate_ssh_key = false
""",
            )
            pull_cfg = load_config(pull_cfg_path)
            pull_client = CorvusClient(pull_cfg.corvus, max_retries=0)
            assert verify_rbac_bindings(pull_cfg, pull_client.whoami()) == []

            pull_res = run_rotation(pull_cfg, pull_client, backend, StateStore(pull_state))
            assert [r.action for r in pull_res] == ["synced"]
            assert backend.passwords["deploy"] == "CentralPassword!987"
    finally:
        server.shutdown()
        server.server_close()
