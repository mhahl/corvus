"""OS backend interface and platform selector for Linux and FreeBSD."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
import pwd
import sys

from corvus_agent.config import AccountConfig


class OSBackendError(RuntimeError):
    """Raised when an OS-level user, password, or SSH key operation fails."""


@dataclass(frozen=True)
class UserInfo:
    username: str
    uid: int
    gid: int
    home_dir: str
    shell: str


class OSBackend(ABC):
    """Abstract interface for platform-specific account and credential management."""

    platform_name: str

    @abstractmethod
    def user_exists(self, username: str) -> bool:
        """Return True if the local OS user exists."""

    @abstractmethod
    def get_user_info(self, username: str) -> UserInfo:
        """Return uid/gid/home_dir/shell for an existing user."""

    @abstractmethod
    def ensure_user(self, account: AccountConfig) -> UserInfo:
        """Ensure user exists (if ensure_present) and has configured group memberships."""

    @abstractmethod
    def set_password(self, username: str, password: str) -> None:
        """Set the local OS user password securely via stdin."""

    def validate_ssh_paths(self, account: AccountConfig) -> None:
        """Optional pre-escrow check that home/.ssh paths are valid and not symlinks."""
        return None

    @abstractmethod
    def apply_ssh_keys(
        self,
        account: AccountConfig,
        *,
        public_key: str,
        private_key: str | None = None,
        key_type: str = "ed25519",
    ) -> None:
        """Update authorized_keys and optionally install client keypair."""

    @abstractmethod
    def check_prerequisites(self) -> list[str]:
        """Return a list of missing required OS binaries or prerequisites (empty if OK)."""


def lookup_pwd_user(username: str) -> UserInfo:
    try:
        pw_entry = pwd.getpwnam(username)
    except KeyError as exc:
        raise OSBackendError(f"Local OS user '{username}' does not exist") from exc
    return UserInfo(
        username=pw_entry.pw_name,
        uid=pw_entry.pw_uid,
        gid=pw_entry.pw_gid,
        home_dir=pw_entry.pw_dir,
        shell=pw_entry.pw_shell,
    )


def get_os_backend(platform: str | None = None) -> OSBackend:
    target = (platform or sys.platform).lower()
    if target.startswith("linux"):
        from corvus_agent.os_backend.linux import LinuxBackend

        return LinuxBackend()
    if target.startswith("freebsd"):
        from corvus_agent.os_backend.freebsd import FreeBSDBackend

        return FreeBSDBackend()
    raise OSBackendError(f"Unsupported operating system platform: {target}")
