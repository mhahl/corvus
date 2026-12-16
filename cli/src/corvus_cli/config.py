"""Multi-profile configuration and secure 0600 / keyring credential storage for corvus-cli."""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import posixpath
import shutil
import stat
import subprocess
import tempfile
import tomllib
from typing import Any


class ConfigError(RuntimeError):
    """Raised when CLI configuration or credential storage fails validation."""


@dataclass
class ProfileConfig:
    name: str
    url: str = ""
    token: str = ""
    ca_file: str | None = None
    verify_tls: bool = True
    allow_insecure_http: bool = False
    use_keyring: bool = False
    pat_id: str | None = None
    pat_name: str | None = None
    subject_id: str | None = None
    expires_at: str | None = None
    cwd: str = "/"
    prev_cwd: str = "/"


def normalize_vault_path(raw: str | None, *, cwd: str = "/") -> str:
    """Resolve and normalize a vault path relative to cwd (clamped at '/')."""
    base = (cwd or "/").strip()
    if not base.startswith("/"):
        base = "/" + base
    base = posixpath.normpath(base)
    if base.startswith("//"):
        base = "/" + base.lstrip("/")

    cleaned = (raw or "").strip()
    if not cleaned or cleaned == ".":
        return base
    if cleaned.startswith("/"):
        joined = cleaned
    else:
        joined = posixpath.join(base, cleaned)
    norm = posixpath.normpath(joined)
    if norm.startswith("//"):
        norm = "/" + norm.lstrip("/")
    return norm if norm.startswith("/") else "/" + norm


def get_config_dir() -> Path:
    override = os.environ.get("CORVUS_CONFIG_DIR", "").strip()
    if override:
        return Path(override).expanduser()
    xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
    if xdg:
        return Path(xdg).expanduser() / "corvus"
    return Path.home() / ".config" / "corvus"


def _ensure_secure_dir(path: Path) -> None:
    if path.exists():
        st = path.lstat()
        if stat.S_ISLNK(st.st_mode):
            raise ConfigError(f"Refusing to follow symlink for config directory '{path}'")
        if not stat.S_ISDIR(st.st_mode):
            raise ConfigError(f"Config path '{path}' is not a directory")
    else:
        path.mkdir(parents=True, mode=0o700)
    os.chmod(path, 0o700)


def _check_credentials_file(path: Path) -> None:
    st = path.lstat()
    if stat.S_ISLNK(st.st_mode):
        raise ConfigError(f"Refusing to follow symlink for credentials file '{path}'")
    if not stat.S_ISREG(st.st_mode):
        raise ConfigError(f"Credentials file '{path}' must be a regular file")
    mode = stat.S_IMODE(st.st_mode)
    if mode & 0o077:
        raise ConfigError(
            f"Insecure permissions {oct(mode)} on '{path}'; expected 0600 (run: chmod 0600 {path})"
        )


def _atomic_write_text(path: Path, content: str, *, mode: int) -> None:
    _ensure_secure_dir(path.parent)
    if path.exists() and stat.S_ISLNK(path.lstat().st_mode):
        raise ConfigError(f"Refusing to overwrite symlink '{path}'")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.tmp.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _toml_val(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    return json.dumps(str(value))


def _dump_toml(top_level: dict[str, Any], sections: dict[str, dict[str, Any]]) -> str:
    lines: list[str] = []
    for k, v in top_level.items():
        if v is not None:
            lines.append(f"{k} = {_toml_val(v)}")
    if lines and sections:
        lines.append("")
    for section_name in sorted(sections.keys()):
        body = sections[section_name]
        lines.append(f"[profiles.{json.dumps(section_name)}]")
        for k, v in body.items():
            if v is not None and v != "":
                lines.append(f"{k} = {_toml_val(v)}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def _secret_tool_available() -> bool:
    return shutil.which("secret-tool") is not None


def _keyring_store(profile: str, token: str) -> None:
    if not _secret_tool_available():
        raise ConfigError("'secret-tool' (libsecret) is not installed; omit --keyring to use 0600 credentials.toml")
    proc = subprocess.run(
        [
            "secret-tool",
            "store",
            f"--label=Corvus CLI ({profile})",
            "service",
            "corvus-cli",
            "profile",
            profile,
        ],
        input=token,
        text=True,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise ConfigError(f"Failed to store token in keyring: {proc.stderr.strip() or 'secret-tool error'}")


def _keyring_lookup(profile: str) -> str:
    if not _secret_tool_available():
        return ""
    proc = subprocess.run(
        ["secret-tool", "lookup", "service", "corvus-cli", "profile", profile],
        text=True,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        return ""
    return proc.stdout.strip()


def _keyring_clear(profile: str) -> None:
    if not _secret_tool_available():
        return
    subprocess.run(
        ["secret-tool", "clear", "service", "corvus-cli", "profile", profile],
        text=True,
        capture_output=True,
        check=False,
    )


def validate_server_url(url: str, *, allow_insecure_http: bool = False) -> str:
    cleaned = (url or "").strip().rstrip("/")
    if not cleaned:
        raise ConfigError("Corvus server URL is required (run 'corvus login --url https://...' or set CORVUS_URL)")
    if cleaned.startswith("http://"):
        if not allow_insecure_http:
            raise ConfigError(
                "Server URL must use https:// (pass --allow-insecure-http or set CORVUS_ALLOW_INSECURE_HTTP=1 for local dev)"
            )
        return cleaned
    if not cleaned.startswith("https://"):
        raise ConfigError("Server URL must start with https://")
    return cleaned


class ConfigStore:
    """Loads and saves multi-profile config.toml and 0600 credentials.toml."""

    def __init__(self, config_dir: Path | None = None) -> None:
        self.config_dir = config_dir or get_config_dir()
        self.config_file = self.config_dir / "config.toml"
        self.credentials_file = self.config_dir / "credentials.toml"

    def _read_config_raw(self) -> dict[str, Any]:
        if not self.config_file.exists():
            return {"active_profile": "default", "profiles": {}}
        if stat.S_ISLNK(self.config_file.lstat().st_mode):
            raise ConfigError(f"Refusing to follow symlink for '{self.config_file}'")
        data = tomllib.loads(self.config_file.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return {"active_profile": "default", "profiles": {}}
        return data

    def _read_credentials_raw(self) -> dict[str, Any]:
        if not self.credentials_file.exists():
            return {"profiles": {}}
        _check_credentials_file(self.credentials_file)
        data = tomllib.loads(self.credentials_file.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return {"profiles": {}}
        return data

    def active_profile_name(self) -> str:
        env_prof = os.environ.get("CORVUS_PROFILE", "").strip()
        if env_prof:
            return env_prof
        raw = self._read_config_raw()
        return str(raw.get("active_profile") or "default").strip() or "default"

    def list_profiles(self) -> tuple[str, dict[str, ProfileConfig]]:
        raw_cfg = self._read_config_raw()
        raw_creds = self._read_credentials_raw()
        active = str(raw_cfg.get("active_profile") or "default")
        cfg_profiles = raw_cfg.get("profiles") or {}
        cred_profiles = raw_creds.get("profiles") or {}

        names = sorted(set(cfg_profiles.keys()) | set(cred_profiles.keys()))
        result: dict[str, ProfileConfig] = {}
        for name in names:
            c = cfg_profiles.get(name) or {}
            cr = cred_profiles.get(name) or {}
            use_kr = bool(c.get("use_keyring", False))
            tok = _keyring_lookup(name) if use_kr else str(cr.get("token") or "")
            result[name] = ProfileConfig(
                name=name,
                url=str(c.get("url") or ""),
                token=tok,
                ca_file=str(c.get("ca_file") or "") or None,
                verify_tls=bool(c.get("verify_tls", True)),
                allow_insecure_http=bool(c.get("allow_insecure_http", False)),
                use_keyring=use_kr,
                pat_id=str(c.get("pat_id") or "") or None,
                pat_name=str(c.get("pat_name") or "") or None,
                subject_id=str(c.get("subject_id") or "") or None,
                expires_at=str(c.get("expires_at") or "") or None,
                cwd=normalize_vault_path(str(c.get("cwd") or "/")),
                prev_cwd=normalize_vault_path(str(c.get("prev_cwd") or "/")),
            )
        return active, result

    def load_profile(
        self,
        profile_name: str | None = None,
        *,
        url_override: str | None = None,
        token_override: str | None = None,
        ca_file_override: str | None = None,
        verify_tls_override: bool | None = None,
        allow_insecure_http_override: bool | None = None,
    ) -> ProfileConfig:
        chosen = (profile_name or "").strip() or self.active_profile_name()
        _active, profiles = self.list_profiles()
        prof = profiles.get(chosen) or ProfileConfig(name=chosen)

        url = (url_override or os.environ.get("CORVUS_URL", "").strip() or prof.url).strip().rstrip("/")
        token = (token_override or os.environ.get("CORVUS_TOKEN", "").strip() or prof.token).strip()
        ca_file = ca_file_override or os.environ.get("CORVUS_CA_FILE", "").strip() or prof.ca_file

        if allow_insecure_http_override is not None:
            allow_http = allow_insecure_http_override
        elif os.environ.get("CORVUS_ALLOW_INSECURE_HTTP", "").strip():
            allow_http = os.environ["CORVUS_ALLOW_INSECURE_HTTP"].strip().lower() in {"1", "true", "yes"}
        else:
            allow_http = prof.allow_insecure_http

        if verify_tls_override is not None:
            verify_tls = verify_tls_override
        elif os.environ.get("CORVUS_VERIFY_TLS", "").strip():
            verify_tls = os.environ["CORVUS_VERIFY_TLS"].strip().lower() not in {"0", "false", "no"}
        else:
            verify_tls = prof.verify_tls

        env_cwd = os.environ.get("CORVUS_PWD", "").strip()
        cwd = normalize_vault_path(env_cwd) if env_cwd else prof.cwd

        return ProfileConfig(
            name=chosen,
            url=url,
            token=token,
            ca_file=ca_file,
            verify_tls=verify_tls,
            allow_insecure_http=allow_http,
            use_keyring=prof.use_keyring,
            pat_id=prof.pat_id,
            pat_name=prof.pat_name,
            subject_id=prof.subject_id,
            expires_at=prof.expires_at,
            cwd=cwd,
            prev_cwd=prof.prev_cwd,
        )

    def save_profile(self, prof: ProfileConfig, *, set_active: bool = True) -> None:
        raw_cfg = self._read_config_raw()
        raw_creds = self._read_credentials_raw()
        cfg_profiles: dict[str, dict[str, Any]] = dict(raw_cfg.get("profiles") or {})
        cred_profiles: dict[str, dict[str, Any]] = dict(raw_creds.get("profiles") or {})

        cfg_profiles[prof.name] = {
            "url": prof.url,
            "ca_file": prof.ca_file or "",
            "verify_tls": prof.verify_tls,
            "allow_insecure_http": prof.allow_insecure_http,
            "use_keyring": prof.use_keyring,
            "pat_id": prof.pat_id or "",
            "pat_name": prof.pat_name or "",
            "subject_id": prof.subject_id or "",
            "expires_at": prof.expires_at or "",
            "cwd": normalize_vault_path(prof.cwd),
            "prev_cwd": normalize_vault_path(prof.prev_cwd),
        }
        active = prof.name if set_active else str(raw_cfg.get("active_profile") or prof.name)
        _atomic_write_text(self.config_file, _dump_toml({"active_profile": active}, cfg_profiles), mode=0o644)

        if prof.use_keyring:
            if prof.token:
                _keyring_store(prof.name, prof.token)
            cred_profiles.pop(prof.name, None)
        else:
            if prof.token:
                cred_profiles[prof.name] = {"token": prof.token}
            else:
                cred_profiles.pop(prof.name, None)

        _atomic_write_text(self.credentials_file, _dump_toml({}, cred_profiles), mode=0o600)

    def set_active_profile(self, profile_name: str) -> None:
        raw_cfg = self._read_config_raw()
        cfg_profiles: dict[str, dict[str, Any]] = dict(raw_cfg.get("profiles") or {})
        if profile_name not in cfg_profiles:
            raise ConfigError(f"Profile '{profile_name}' does not exist")
        _atomic_write_text(self.config_file, _dump_toml({"active_profile": profile_name}, cfg_profiles), mode=0o644)

    def update_cwd(self, profile_name: str, new_cwd: str) -> tuple[str, str]:
        """Persist a new working directory for profile_name, updating prev_cwd."""
        raw_cfg = self._read_config_raw()
        cfg_profiles: dict[str, dict[str, Any]] = dict(raw_cfg.get("profiles") or {})
        prof_cfg = dict(cfg_profiles.get(profile_name) or {})
        old_cwd = normalize_vault_path(str(prof_cfg.get("cwd") or "/"))
        clean_new = normalize_vault_path(new_cwd)
        if clean_new != old_cwd:
            prof_cfg["prev_cwd"] = old_cwd
        prof_cfg["cwd"] = clean_new
        cfg_profiles[profile_name] = prof_cfg
        active = str(raw_cfg.get("active_profile") or profile_name or "default")
        _atomic_write_text(self.config_file, _dump_toml({"active_profile": active}, cfg_profiles), mode=0o644)
        return old_cwd, clean_new

    def clear_profile_credentials(self, profile_name: str) -> None:
        raw_cfg = self._read_config_raw()
        raw_creds = self._read_credentials_raw()
        cfg_profiles: dict[str, dict[str, Any]] = dict(raw_cfg.get("profiles") or {})
        cred_profiles: dict[str, dict[str, Any]] = dict(raw_creds.get("profiles") or {})

        prof_cfg = cfg_profiles.get(profile_name)
        if prof_cfg:
            if prof_cfg.get("use_keyring"):
                _keyring_clear(profile_name)
            prof_cfg["pat_id"] = ""
            prof_cfg["pat_name"] = ""
            prof_cfg["subject_id"] = ""
            prof_cfg["expires_at"] = ""
            prof_cfg["cwd"] = "/"
            prof_cfg["prev_cwd"] = "/"
            active = str(raw_cfg.get("active_profile") or "default")
            _atomic_write_text(self.config_file, _dump_toml({"active_profile": active}, cfg_profiles), mode=0o644)

        if profile_name in cred_profiles:
            cred_profiles.pop(profile_name, None)
            _atomic_write_text(self.credentials_file, _dump_toml({}, cred_profiles), mode=0o600)
