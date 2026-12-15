"""FreeBSD OS backend using native pw(8)."""

from __future__ import annotations

from pathlib import Path
import shutil
import subprocess

from corvus_agent.config import AccountConfig
from corvus_agent.os_backend.base import OSBackend, OSBackendError, UserInfo, lookup_pwd_user
from corvus_agent.os_backend.ssh_files import apply_user_ssh_files, validate_user_ssh_paths


def _find_pw() -> str | None:
    return shutil.which("pw") or ("/usr/sbin/pw" if Path("/usr/sbin/pw").is_file() else None)


class FreeBSDBackend(OSBackend):
    platform_name = "freebsd"

    def user_exists(self, username: str) -> bool:
        try:
            lookup_pwd_user(username)
            return True
        except OSBackendError:
            return False

    def get_user_info(self, username: str) -> UserInfo:
        return lookup_pwd_user(username)

    def ensure_user(self, account: AccountConfig) -> UserInfo:
        pw_bin = _find_pw()
        if not self.user_exists(account.username):
            if not account.ensure_present:
                raise OSBackendError(
                    f"User '{account.username}' does not exist locally and ensure_present is false"
                )
            if not pw_bin:
                raise OSBackendError("pw binary not found")
            cmd = [pw_bin, "useradd", account.username, "-s", account.shell]
            if account.create_home:
                cmd.append("-m")
            if account.groups:
                cmd.extend(["-G", ",".join(account.groups)])
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
            if proc.returncode != 0:
                raise OSBackendError(f"pw useradd failed for '{account.username}': {proc.stderr.strip()}")
        elif account.groups:
            if not pw_bin:
                raise OSBackendError("pw binary not found")
            # On FreeBSD pw usermod -G sets supplementary groups; without exclusive_groups, preserve existing groups
            groups = list(account.groups)
            if not account.exclusive_groups:
                info_proc = subprocess.run(
                    ["/usr/bin/id", "-Gn", account.username],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if info_proc.returncode == 0:
                    existing = [g for g in info_proc.stdout.strip().split() if g]
                    for g in existing:
                        if g not in groups:
                            groups.append(g)
            cmd = [pw_bin, "usermod", account.username, "-G", ",".join(groups)]
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
            if proc.returncode != 0:
                raise OSBackendError(f"pw usermod failed for '{account.username}': {proc.stderr.strip()}")

        return self.get_user_info(account.username)

    def set_password(self, username: str, password: str) -> None:
        if "\n" in password or "\r" in password:
            raise OSBackendError("Password contains invalid newline characters")
        pw_bin = _find_pw()
        if not pw_bin:
            raise OSBackendError("pw binary not found")
        proc = subprocess.run(
            [pw_bin, "usermod", username, "-h", "0"],
            input=f"{password}\n",
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise OSBackendError(f"pw usermod -h 0 failed for '{username}': {proc.stderr.strip()}")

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
        if not _find_pw():
            missing.append("pw")
        if not (shutil.which("ssh-keygen") or Path("/usr/bin/ssh-keygen").is_file()):
            missing.append("ssh-keygen")
        return missing
