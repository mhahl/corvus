"""File-locked non-sensitive local state tracking for corvus-agent."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import asdict, dataclass
import fcntl
import json
import os
from pathlib import Path
import tempfile
from typing import Iterator


@dataclass
class AccountState:
    password_escrowed_version: int | None = None
    password_applied_version: int | None = None
    password_rotated_at: str | None = None
    password_expires_at: str | None = None
    password_consecutive_failures: int = 0
    password_last_failed_at: str | None = None
    ssh_escrowed_version: int | None = None
    ssh_applied_version: int | None = None
    ssh_fingerprint: str | None = None
    ssh_rotated_at: str | None = None
    ssh_expires_at: str | None = None
    ssh_consecutive_failures: int = 0
    ssh_last_failed_at: str | None = None
    last_error: str | None = None


class StateStore:
    """Manages /var/lib/corvus-agent/state.json with 0600 permissions and flock locking."""

    def __init__(self, state_dir: str | Path) -> None:
        self.state_dir = Path(state_dir)
        self.state_file = self.state_dir / "state.json"
        self.lock_file = self.state_dir / "corvus-agent.lock"

    def ensure_dir(self) -> None:
        if not self.state_dir.exists():
            self.state_dir.mkdir(parents=True, mode=0o700)
        os.chmod(self.state_dir, 0o700)

    @contextmanager
    def locked(self) -> Iterator[None]:
        self.ensure_dir()
        with open(self.lock_file, "a+", encoding="utf-8") as lock_fh:
            os.chmod(self.lock_file, 0o600)
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)

    def load(self) -> dict[str, AccountState]:
        if not self.state_file.exists():
            return {}
        raw = json.loads(self.state_file.read_text(encoding="utf-8"))
        accounts_raw = raw.get("accounts") if isinstance(raw, dict) else {}
        result: dict[str, AccountState] = {}
        if isinstance(accounts_raw, dict):
            for username, values in accounts_raw.items():
                if isinstance(values, dict):
                    result[str(username)] = AccountState(
                        password_escrowed_version=values.get("password_escrowed_version"),
                        password_applied_version=values.get("password_applied_version"),
                        password_rotated_at=values.get("password_rotated_at"),
                        password_expires_at=values.get("password_expires_at"),
                        password_consecutive_failures=int(values.get("password_consecutive_failures") or 0),
                        password_last_failed_at=values.get("password_last_failed_at"),
                        ssh_escrowed_version=values.get("ssh_escrowed_version"),
                        ssh_applied_version=values.get("ssh_applied_version"),
                        ssh_fingerprint=values.get("ssh_fingerprint"),
                        ssh_rotated_at=values.get("ssh_rotated_at"),
                        ssh_expires_at=values.get("ssh_expires_at"),
                        ssh_consecutive_failures=int(values.get("ssh_consecutive_failures") or 0),
                        ssh_last_failed_at=values.get("ssh_last_failed_at"),
                        last_error=values.get("last_error"),
                    )
        return result

    def save(self, accounts: dict[str, AccountState]) -> None:
        self.ensure_dir()
        payload = {
            "schema_version": 1,
            "accounts": {k: asdict(v) for k, v in sorted(accounts.items())},
        }
        fd, tmp_name = tempfile.mkstemp(prefix=".state.json.tmp.", dir=str(self.state_dir))
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, indent=2, sort_keys=True)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, self.state_file)
        except Exception:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise
