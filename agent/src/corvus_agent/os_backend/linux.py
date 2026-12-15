"""Linux OS backend (RHEL, Fedora, and systemd-based distributions)."""

from __future__ import annotations

from pathlib import Path
import shutil
import subprocess

from corvus_agent.config import AccountConfig
from corvus_agent.os_backend.base import OSBackend, OSBackendError, UserInfo, lookup_pwd_user
from corvus_agent.os_backend.ssh_files import apply_user_ssh_files, validate_user_ssh_paths


def _find_sbin(name: str) -> str | None:
    return shutil.which(name) or (f"/usr/sbin/{name}" if Path(f"/usr/sbin/{name}").is_file() else None)


class LinuxBackend(OSBackend):
    platform_name = "linux"

    def user_exists(self, username: str) -> bool:
        try:
            lookup_pwd_user(username)
            return True
        except OSBackendError:
            return False

    def get_user_info(self, username: str) -> UserInfo:
        return lookup_pwd_user(username)

    def ensure_user(self, account: AccountConfig) -> UserInfo:
        if not self.user_exists(account.username):
            if not account.ensure_present:
                raise OSBackendError(
                    f"User '{account.username}' does not exist locally and ensure_present is false"
                )
            useradd = _find_sbin("useradd")
            if not useradd:
                raise OSBackendError("useradd binary not found")
            cmd = [useradd, "-s", account.shell]
            cmd.append("-m" if account.create_home else "-M")
            if account.groups:
                cmd.extend(["-G", ",".join(account.groups)])
            cmd.append(account.username)
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
            if proc.returncode != 0:
                raise OSBackendError(f"useradd failed for '{account.username}': {proc.stderr.strip()}")
        elif account.groups:
            usermod = _find_sbin("usermod")
            if not usermod:
                raise OSBackendError("usermod binary not found")
            flag = "-G" if account.exclusive_groups else "-aG"
            cmd = [usermod, flag, ",".join(account.groups), account.username]
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
            if proc.returncode != 0:
                raise OSBackendError(f"usermod failed for '{account.username}': {proc.stderr.strip()}")

        return self.get_user_info(account.username)

    def set_password(self, username: str, password: str) -> None:
        if "\n" in password or "\r" in password:
            raise OSBackendError("Password contains invalid newline characters")
        chpasswd = _find_sbin("chpasswd")
        if not chpasswd:
            raise OSBackendError("chpasswd binary not found")
        proc = subprocess.run(
            [chpasswd],
            input=f"{username}:{password}\n",
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise OSBackendError(f"chpasswd failed for '{username}': {proc.stderr.strip()}")

    def validate_ssh_paths(self, account: AccountConfig) -> None:
        validate_user_ssh_paths(self.get_user_info(account.username))

    def apply_ssh_keys(
        self,
        account: AccountConfig,
        *,
        public_key: str,
        private_key: str | None = None,
        key_type: str = "ed25519",
    ) -> None:
        user = self.get_user_info(account.username)
        apply_user_ssh_files(
            user,
            public_key=public_key,
            authorized_keys_mode=account.authorized_keys_mode,
            install_client_key=account.install_client_key,
            private_key=private_key,
            key_type=key_type,
        )

    def check_prerequisites(self) -> list[str]:
        missing: list[str] = []
        for tool in ("chpasswd", "useradd", "usermod"):
            if not _find_sbin(tool):
                missing.append(tool)
        if not (shutil.which("ssh-keygen") or Path("/usr/bin/ssh-keygen").is_file()):
            missing.append("ssh-keygen")
        return missing
