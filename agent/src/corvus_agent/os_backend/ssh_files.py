"""Symlink-safe atomic SSH authorized_keys and client keypair file management."""

from __future__ import annotations

import errno
import os
from pathlib import Path
import secrets
import shutil
import stat
import subprocess

from corvus_agent.os_backend.base import OSBackendError, UserInfo

MANAGED_BEGIN = "# BEGIN CORVUS-AGENT MANAGED KEY (do not edit inside block)"
MANAGED_END = "# END CORVUS-AGENT MANAGED KEY"

_O_DIR_NOFOLLOW = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
_O_FILE_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


def _restore_selinux_context(path: Path) -> None:
    restorecon = shutil.which("restorecon") or ("/sbin/restorecon" if Path("/sbin/restorecon").is_file() else None)
    if not restorecon:
        return
    # Best-effort: only fails silently if SELinux is disabled; if SELinux is enforcing and restorecon exists it restores ssh_home_t
    subprocess.run([restorecon, "-R", str(path)], capture_output=True, text=True, check=False)


def _open_dir_nofollow(path: Path | str, *, dir_fd: int | None = None, label: str) -> int:
    try:
        fd = os.open(str(path), _O_DIR_NOFOLLOW, dir_fd=dir_fd)
    except OSError as exc:
        if exc.errno in {errno.ELOOP, errno.EMLINK}:
            raise OSBackendError(f"Refusing to follow symlink for {label}: {path}") from exc
        if exc.errno == errno.ENOTDIR:
            raise OSBackendError(f"{label} is not a directory: {path}") from exc
        raise OSBackendError(f"Cannot open {label} '{path}': {exc}") from exc
    st = os.fstat(fd)
    if not stat.S_ISDIR(st.st_mode):
        os.close(fd)
        raise OSBackendError(f"{label} is not a directory: {path}")
    return fd


def _ensure_ssh_dir_fd(home_fd: int, user: UserInfo) -> int:
    """Open or create .ssh inside home_fd without following symlinks, enforcing 0700 and ownership."""
    try:
        os.mkdir(".ssh", 0o700, dir_fd=home_fd)
    except FileExistsError:
        pass
    except OSError as exc:
        raise OSBackendError(f"Cannot create .ssh directory for '{user.username}': {exc}") from exc

    ssh_fd = _open_dir_nofollow(".ssh", dir_fd=home_fd, label=".ssh directory")
    try:
        os.fchmod(ssh_fd, 0o700)
        if os.geteuid() == 0:
            os.fchown(ssh_fd, user.uid, user.gid)
        else:
            try:
                os.fchown(ssh_fd, user.uid, user.gid)
            except PermissionError:
                pass
    except Exception:
        os.close(ssh_fd)
        raise
    return ssh_fd


def _read_regular_nofollow(filename: str, *, dir_fd: int, label: str) -> str | None:
    try:
        fd = os.open(filename, os.O_RDONLY | _O_FILE_NOFOLLOW, dir_fd=dir_fd)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno in {errno.ELOOP, errno.EMLINK}:
            raise OSBackendError(f"Refusing to follow symlink for {label}: {filename}") from exc
        raise OSBackendError(f"Cannot read {label} '{filename}': {exc}") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSBackendError(f"{label} '{filename}' must be a regular file")
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            fd = -1
            return handle.read()
    finally:
        if fd >= 0:
            os.close(fd)


def _atomic_write_owned_dirfd(
    dir_fd: int,
    filename: str,
    content: str,
    *,
    mode: int,
    uid: int,
    gid: int,
) -> None:
    # Reject existing symlink target before replacing
    try:
        st = os.lstat(filename, dir_fd=dir_fd)
        if stat.S_ISLNK(st.st_mode):
            raise OSBackendError(f"Refusing to follow symlink for {filename}: {filename}")
        if not stat.S_ISREG(st.st_mode):
            raise OSBackendError(f"Target '{filename}' is not a regular file")
    except FileNotFoundError:
        pass

    tmp_name = f".{filename}.tmp.{secrets.token_hex(8)}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_FILE_NOFOLLOW
    fd = os.open(tmp_name, flags, 0o600, dir_fd=dir_fd)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            fd = -1
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
            os.fchmod(handle.fileno(), mode)
            if os.geteuid() == 0:
                os.fchown(handle.fileno(), uid, gid)
            else:
                try:
                    os.fchown(handle.fileno(), uid, gid)
                except PermissionError:
                    pass
        os.replace(tmp_name, filename, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    except Exception:
        if fd >= 0:
            os.close(fd)
        try:
            os.unlink(tmp_name, dir_fd=dir_fd)
        except OSError:
            pass
        raise


def validate_user_ssh_paths(user: UserInfo) -> None:
    """Pre-flight check (before escrowing) that home_dir and existing .ssh/authorized_keys are not symlinks."""
    home_path = Path(user.home_dir)
    if not home_path.exists():
        raise OSBackendError(f"Home directory '{home_path}' does not exist for user '{user.username}'")
    home_fd = _open_dir_nofollow(home_path, label="home directory")
    try:
        home_st = os.fstat(home_fd)
        if os.geteuid() == 0 and home_st.st_uid not in {0, user.uid}:
            raise OSBackendError(
                f"Home directory '{home_path}' is owned by uid {home_st.st_uid}, expected {user.uid} or 0"
            )
        try:
            ssh_st = os.lstat(".ssh", dir_fd=home_fd)
        except FileNotFoundError:
            return
        if stat.S_ISLNK(ssh_st.st_mode):
            raise OSBackendError(f"Refusing to follow symlink for .ssh directory: {home_path / '.ssh'}")
        if not stat.S_ISDIR(ssh_st.st_mode):
            raise OSBackendError(f".ssh is not a directory: {home_path / '.ssh'}")
        ssh_fd = _open_dir_nofollow(".ssh", dir_fd=home_fd, label=".ssh directory")
        try:
            try:
                ak_st = os.lstat("authorized_keys", dir_fd=ssh_fd)
                if stat.S_ISLNK(ak_st.st_mode):
                    raise OSBackendError(f"Refusing to follow symlink for authorized_keys: {home_path / '.ssh' / 'authorized_keys'}")
                if not stat.S_ISREG(ak_st.st_mode):
                    raise OSBackendError(f"authorized_keys is not a regular file: {home_path / '.ssh' / 'authorized_keys'}")
            except FileNotFoundError:
                pass
        finally:
            os.close(ssh_fd)
    finally:
        os.close(home_fd)


def render_authorized_keys(existing_content: str | None, public_key: str, *, mode: str) -> str:
    clean_pub = public_key.strip()
    if not clean_pub:
        raise OSBackendError("Cannot write empty SSH public key")

    if mode == "exclusive":
        return f"# Managed exclusively by corvus-agent\n{clean_pub}\n"

    managed_block = f"{MANAGED_BEGIN}\n{clean_pub}\n{MANAGED_END}"
    if not existing_content:
        return f"{managed_block}\n"

    lines = existing_content.splitlines()
    preserved: list[str] = []
    inside_block = False
    for line in lines:
        stripped = line.strip()
        if stripped == MANAGED_BEGIN:
            inside_block = True
            continue
        if stripped == MANAGED_END:
            inside_block = False
            continue
        if not inside_block:
            preserved.append(line)

    while preserved and preserved[-1] == "":
        preserved.pop()

    if preserved:
        return "\n".join(preserved) + "\n" + managed_block + "\n"
    return managed_block + "\n"


def apply_user_ssh_files(
    user: UserInfo,
    *,
    public_key: str,
    authorized_keys_mode: str,
    install_client_key: bool = False,
    private_key: str | None = None,
    key_type: str = "ed25519",
) -> None:
    home_path = Path(user.home_dir)
    if not home_path.exists():
        raise OSBackendError(f"Home directory '{home_path}' does not exist for user '{user.username}'")

    home_fd = _open_dir_nofollow(home_path, label="home directory")
    try:
        home_st = os.fstat(home_fd)
        if os.geteuid() == 0 and home_st.st_uid not in {0, user.uid}:
            raise OSBackendError(
                f"Home directory '{home_path}' is owned by uid {home_st.st_uid}, expected {user.uid} or 0"
            )

        ssh_fd = _ensure_ssh_dir_fd(home_fd, user)
        try:
            existing_text = _read_regular_nofollow("authorized_keys", dir_fd=ssh_fd, label="authorized_keys")
            rendered = render_authorized_keys(existing_text, public_key, mode=authorized_keys_mode)
            _atomic_write_owned_dirfd(
                ssh_fd,
                "authorized_keys",
                rendered,
                mode=0o600,
                uid=user.uid,
                gid=user.gid,
            )

            if install_client_key:
                if not private_key:
                    raise OSBackendError("install_client_key=true requires a private key")
                norm_priv = private_key if private_key.endswith("\n") else f"{private_key}\n"
                _atomic_write_owned_dirfd(
                    ssh_fd,
                    f"id_{key_type}",
                    norm_priv,
                    mode=0o600,
                    uid=user.uid,
                    gid=user.gid,
                )
                _atomic_write_owned_dirfd(
                    ssh_fd,
                    f"id_{key_type}.pub",
                    f"{public_key.strip()}\n",
                    mode=0o644,
                    uid=user.uid,
                    gid=user.gid,
                )
        finally:
            os.close(ssh_fd)
    finally:
        os.close(home_fd)

    _restore_selinux_context(home_path / ".ssh")
