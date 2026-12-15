"""TOML configuration loader, permission validator, and schema definitions for corvus-agent."""

from __future__ import annotations

from dataclasses import dataclass, field
import os
from pathlib import Path
import re
import socket
import stat
import sys
from typing import Any

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover
    import tomli as tomllib

DEFAULT_CONFIG_PATH = "/etc/corvus/config.toml"
FREEBSD_CONFIG_PATH = "/usr/local/etc/corvus/config.toml"
_USERNAME_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}\$?$")
_CORVUS_NODE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_VALID_KEY_TYPES = frozenset({"ed25519", "rsa", "ecdsa"})
_VALID_MODES = frozenset({"push", "pull"})
_VALID_AUTH_KEYS_MODES = frozenset({"managed", "exclusive"})
_TOKEN_PREFIXES = ("corvus_ma_", "corvus_pat_")


class ConfigError(ValueError):
    """Raised when configuration loading or validation fails."""


@dataclass(frozen=True)
class CorvusConnectionConfig:
    url: str
    token: str
    ca_file: str | None = None
    verify_tls: bool = True
    allow_insecure_http: bool = False
    timeout_seconds: int = 15
    base_path: str = "/servers/{fqdn}"
    password_secret_template: str = "{base_path}/{username}/password"
    ssh_secret_template: str = "{base_path}/{username}/ssh"
    fqdn: str = ""


@dataclass(frozen=True)
class RotationConfig:
    interval_hours: int = 168
    rotate_before_expiry_hours: int = 24
    state_dir: str = "/var/lib/corvus-agent"
    strict_permissions: bool = True


@dataclass(frozen=True)
class PasswordPolicyConfig:
    length: int = 28
    include_symbols: bool = True
    symbols: str = "!@#%^&*()-_=+[]{}:,.?"
    exclude_ambiguous: bool = True


@dataclass(frozen=True)
class SSHPolicyConfig:
    key_type: str = "ed25519"
    rsa_bits: int = 4096
    ecdsa_bits: int = 384
    comment_template: str = "corvus-agent:{short_hostname}:{username}:{timestamp}"


@dataclass(frozen=True)
class AccountConfig:
    username: str
    mode: str = "push"
    ensure_present: bool = False
    groups: tuple[str, ...] = ()
    exclusive_groups: bool = False
    shell: str = "/bin/bash"
    create_home: bool = True
    rotate_password: bool = True
    rotate_ssh_key: bool = True
    password_secret_path: str = ""
    ssh_secret_path: str = ""
    authorized_keys_mode: str = "managed"
    install_client_key: bool = False


@dataclass(frozen=True)
class AgentConfig:
    config_path: Path
    corvus: CorvusConnectionConfig
    rotation: RotationConfig
    password_policy: PasswordPolicyConfig
    ssh_policy: SSHPolicyConfig
    accounts: tuple[AccountConfig, ...]
    host_vars: dict[str, str] = field(default_factory=dict)

    def resolve_base_path(self) -> str:
        return _normalize_vault_path(interpolate_template(self.corvus.base_path, self.host_vars)).rstrip("/")

    def resolve_password_path(self, account: AccountConfig) -> str:
        template = account.password_secret_path or self.corvus.password_secret_template
        return _normalize_vault_path(
            interpolate_template(
                template,
                self.host_vars,
                username=account.username,
                base_path=self.resolve_base_path(),
            )
        )

    def resolve_ssh_path(self, account: AccountConfig) -> str:
        template = account.ssh_secret_path or self.corvus.ssh_secret_template
        return _normalize_vault_path(
            interpolate_template(
                template,
                self.host_vars,
                username=account.username,
                base_path=self.resolve_base_path(),
            )
        )


def resolve_default_config_path(explicit_path: str | Path | None = None) -> Path:
    if explicit_path is not None:
        return Path(explicit_path)
    if sys.platform.startswith("freebsd"):
        freebsd_primary = Path(FREEBSD_CONFIG_PATH)
        if freebsd_primary.exists():
            return freebsd_primary
        legacy = Path(DEFAULT_CONFIG_PATH)
        if legacy.exists():
            return legacy
        return freebsd_primary
    return Path(DEFAULT_CONFIG_PATH)


def get_host_template_vars(*, fqdn_override: str = "") -> dict[str, str]:
    raw_hostname = (socket.gethostname() or "localhost").strip().rstrip(".").lower() or "localhost"
    if fqdn_override.strip():
        fqdn = fqdn_override.strip().rstrip(".").lower()
        hostname = fqdn
        short_hostname = fqdn.split(".", 1)[0]
    else:
        raw_fqdn = (socket.getfqdn() or raw_hostname).strip().rstrip(".").lower() or raw_hostname
        fqdn = raw_fqdn
        hostname = raw_hostname
        short_hostname = raw_hostname.split(".", 1)[0]
    os_name = "freebsd" if sys.platform.startswith("freebsd") else "linux"
    return {
        "hostname": hostname,
        "short_hostname": short_hostname,
        "fqdn": fqdn,
        "os": os_name,
    }


def interpolate_template(
    template: str,
    host_vars: dict[str, str],
    *,
    username: str = "",
    timestamp: str = "",
    base_path: str = "",
) -> str:
    values = dict(host_vars)
    if username:
        values["username"] = username
    if timestamp:
        values["timestamp"] = timestamp
    if base_path:
        values["base_path"] = base_path.rstrip("/")
    try:
        return template.format(**values)
    except KeyError as exc:
        raise ConfigError(f"Unknown template variable {exc} in '{template}'") from exc


def _normalize_vault_path(raw: str) -> str:
    segments = [seg for seg in raw.strip().split("/") if seg]
    if not segments:
        raise ConfigError("Vault secret path cannot be '/'")
    for seg in segments:
        if not _CORVUS_NODE_NAME_RE.match(seg):
            raise ConfigError(
                f"Invalid Corvus path segment '{seg}' in '{raw}'; must match ^[A-Za-z0-9][A-Za-z0-9._-]{{0,127}}$"
            )
    return "/" + "/".join(segments)


def _check_secure_file_permissions(path: Path, *, label: str) -> None:
    try:
        st = path.lstat()
    except OSError as exc:
        raise ConfigError(f"Cannot stat {label} '{path}': {exc}") from exc

    if stat.S_ISLNK(st.st_mode):
        raise ConfigError(f"Refusing to follow symlink for {label} '{path}'")

    if not stat.S_ISREG(st.st_mode):
        raise ConfigError(f"{label} '{path}' must be a regular file")

    if os.geteuid() == 0 and st.st_uid != 0:
        raise ConfigError(f"Insecure ownership (uid={st.st_uid}) on {label} '{path}'; expected root (uid=0)")

    mode = stat.S_IMODE(st.st_mode)
    # Reject any group or world permissions (must be 0600 or stricter)
    if mode & 0o077:
        raise ConfigError(
            f"Insecure permissions {oct(mode)} on {label} '{path}'; expected 0600 (run: chmod 0600 {path})"
        )


def _as_bool(raw: Any, *, field_name: str, default: bool) -> bool:
    if raw is None:
        return default
    if isinstance(raw, bool):
        return raw
    raise ConfigError(f"'{field_name}' must be a boolean")


def _as_int(raw: Any, *, field_name: str, default: int, minimum: int, maximum: int) -> int:
    if raw is None:
        return default
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise ConfigError(f"'{field_name}' must be an integer")
    if raw < minimum or raw > maximum:
        raise ConfigError(f"'{field_name}' must be between {minimum} and {maximum}")
    return raw


def _as_str(raw: Any, *, field_name: str, default: str = "") -> str:
    if raw is None:
        return default
    if not isinstance(raw, str):
        raise ConfigError(f"'{field_name}' must be a string")
    return raw.strip()


def load_config(path: str | Path | None = None) -> AgentConfig:
    cfg_path = resolve_default_config_path(path)
    if not cfg_path.exists():
        raise ConfigError(f"Configuration file not found: {cfg_path}")

    try:
        raw_bytes = cfg_path.read_bytes()
    except OSError as exc:
        raise ConfigError(f"Failed to read configuration file '{cfg_path}': {exc}") from exc

    try:
        data = tomllib.loads(raw_bytes.decode("utf-8"))
    except Exception as exc:
        raise ConfigError(f"Invalid TOML syntax in '{cfg_path}': {exc}") from exc

    if not isinstance(data, dict):
        raise ConfigError("Top-level TOML structure must be a table")

    rot_raw = data.get("rotation") or {}
    if not isinstance(rot_raw, dict):
        raise ConfigError("[rotation] must be a TOML table")
    strict_permissions = _as_bool(rot_raw.get("strict_permissions"), field_name="rotation.strict_permissions", default=True)

    if strict_permissions:
        _check_secure_file_permissions(cfg_path, label="config file")

    corvus_raw = data.get("corvus")
    if not isinstance(corvus_raw, dict):
        raise ConfigError("[corvus] section is required")

    url = _as_str(corvus_raw.get("url"), field_name="corvus.url").rstrip("/")
    allow_insecure_http = _as_bool(
        corvus_raw.get("allow_insecure_http"),
        field_name="corvus.allow_insecure_http",
        default=False,
    )
    if url.startswith("http://"):
        if not allow_insecure_http:
            raise ConfigError(
                "'corvus.url' must use https:// (set allow_insecure_http = true in [corvus] only for local testing)"
            )
    elif not url.startswith("https://"):
        raise ConfigError("'corvus.url' must be an https:// URL")

    token = _as_str(corvus_raw.get("token"), field_name="corvus.token")
    token_file_raw = _as_str(corvus_raw.get("token_file"), field_name="corvus.token_file")
    if not token and token_file_raw:
        tf_path = Path(token_file_raw)
        if not tf_path.exists():
            raise ConfigError(f"Token file not found: {tf_path}")
        if strict_permissions:
            _check_secure_file_permissions(tf_path, label="token_file")
        try:
            token = tf_path.read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise ConfigError(f"Failed to read token_file '{tf_path}': {exc}") from exc

    if not token:
        raise ConfigError("Provide 'corvus.token' or 'corvus.token_file'")
    if not token.startswith(_TOKEN_PREFIXES):
        raise ConfigError(
            "Invalid 'corvus.token' format; expected a MachineAccount token (corvus_ma_...) or Personal Access Token (corvus_pat_...)"
        )

    ca_file = _as_str(corvus_raw.get("ca_file"), field_name="corvus.ca_file") or None
    if ca_file and not Path(ca_file).is_file():
        raise ConfigError(f"'corvus.ca_file' does not exist: {ca_file}")

    corvus_cfg = CorvusConnectionConfig(
        url=url,
        token=token,
        ca_file=ca_file,
        verify_tls=_as_bool(corvus_raw.get("verify_tls"), field_name="corvus.verify_tls", default=True),
        allow_insecure_http=allow_insecure_http,
        timeout_seconds=_as_int(
            corvus_raw.get("timeout_seconds"),
            field_name="corvus.timeout_seconds",
            default=15,
            minimum=1,
            maximum=300,
        ),
        base_path=_as_str(
            corvus_raw.get("base_path"),
            field_name="corvus.base_path",
            default="/servers/{fqdn}",
        ),
        password_secret_template=_as_str(
            corvus_raw.get("password_secret_template"),
            field_name="corvus.password_secret_template",
            default="{base_path}/{username}/password",
        ),
        ssh_secret_template=_as_str(
            corvus_raw.get("ssh_secret_template"),
            field_name="corvus.ssh_secret_template",
            default="{base_path}/{username}/ssh",
        ),
        fqdn=_as_str(corvus_raw.get("fqdn"), field_name="corvus.fqdn"),
    )

    interval_hours = _as_int(
        rot_raw.get("interval_hours"),
        field_name="rotation.interval_hours",
        default=168,
        minimum=1,
        maximum=8760,
    )
    rotate_before_expiry_hours = _as_int(
        rot_raw.get("rotate_before_expiry_hours"),
        field_name="rotation.rotate_before_expiry_hours",
        default=24,
        minimum=0,
        maximum=8760,
    )
    state_dir = _as_str(rot_raw.get("state_dir"), field_name="rotation.state_dir", default="/var/lib/corvus-agent")
    if not state_dir:
        raise ConfigError("'rotation.state_dir' must not be empty")

    rotation_cfg = RotationConfig(
        interval_hours=interval_hours,
        rotate_before_expiry_hours=rotate_before_expiry_hours,
        state_dir=state_dir,
        strict_permissions=strict_permissions,
    )

    pw_raw = data.get("password_policy") or {}
    if not isinstance(pw_raw, dict):
        raise ConfigError("[password_policy] must be a TOML table")
    pw_cfg = PasswordPolicyConfig(
        length=_as_int(pw_raw.get("length"), field_name="password_policy.length", default=28, minimum=12, maximum=128),
        include_symbols=_as_bool(
            pw_raw.get("include_symbols"), field_name="password_policy.include_symbols", default=True
        ),
        symbols=_as_str(
            pw_raw.get("symbols"),
            field_name="password_policy.symbols",
            default="!@#%^&*()-_=+[]{}:,.?",
        ),
        exclude_ambiguous=_as_bool(
            pw_raw.get("exclude_ambiguous"), field_name="password_policy.exclude_ambiguous", default=True
        ),
    )
    if pw_cfg.include_symbols and not pw_cfg.symbols:
        raise ConfigError("'password_policy.symbols' cannot be empty when include_symbols = true")

    ssh_raw = data.get("ssh_policy") or {}
    if not isinstance(ssh_raw, dict):
        raise ConfigError("[ssh_policy] must be a TOML table")
    key_type = _as_str(ssh_raw.get("key_type"), field_name="ssh_policy.key_type", default="ed25519").lower()
    if key_type not in _VALID_KEY_TYPES:
        raise ConfigError(f"'ssh_policy.key_type' must be one of: {', '.join(sorted(_VALID_KEY_TYPES))}")
    rsa_bits = _as_int(ssh_raw.get("rsa_bits"), field_name="ssh_policy.rsa_bits", default=4096, minimum=2048, maximum=8192)
    ecdsa_bits = _as_int(ssh_raw.get("ecdsa_bits"), field_name="ssh_policy.ecdsa_bits", default=384, minimum=256, maximum=521)
    if ecdsa_bits not in {256, 384, 521}:
        raise ConfigError("'ssh_policy.ecdsa_bits' must be 256, 384, or 521")

    ssh_cfg = SSHPolicyConfig(
        key_type=key_type,
        rsa_bits=rsa_bits,
        ecdsa_bits=ecdsa_bits,
        comment_template=_as_str(
            ssh_raw.get("comment_template"),
            field_name="ssh_policy.comment_template",
            default="corvus-agent:{short_hostname}:{username}:{timestamp}",
        ),
    )

    accounts_raw = data.get("accounts")
    if not isinstance(accounts_raw, list) or not accounts_raw:
        raise ConfigError("At least one [[accounts]] entry is required")

    accounts: list[AccountConfig] = []
    seen_users: set[str] = set()
    for idx, acc in enumerate(accounts_raw):
        if not isinstance(acc, dict):
            raise ConfigError(f"accounts[{idx}] must be a TOML table")
        username = _as_str(acc.get("username"), field_name=f"accounts[{idx}].username")
        if not username or not _USERNAME_RE.match(username):
            raise ConfigError(f"Invalid POSIX username '{username}' in accounts[{idx}]")
        if username in seen_users:
            raise ConfigError(f"Duplicate [[accounts]] entry for '{username}'")
        seen_users.add(username)

        mode = _as_str(acc.get("mode"), field_name=f"accounts[{idx}].mode", default="push").lower()
        if mode not in _VALID_MODES:
            raise ConfigError(f"accounts[{idx}].mode must be 'push' or 'pull'")

        auth_keys_mode = _as_str(
            acc.get("authorized_keys_mode"),
            field_name=f"accounts[{idx}].authorized_keys_mode",
            default="managed",
        ).lower()
        if auth_keys_mode not in _VALID_AUTH_KEYS_MODES:
            raise ConfigError(f"accounts[{idx}].authorized_keys_mode must be 'managed' or 'exclusive'")

        raw_groups = acc.get("groups") or []
        if not isinstance(raw_groups, list) or not all(isinstance(g, str) and g.strip() for g in raw_groups):
            raise ConfigError(f"accounts[{idx}].groups must be a list of non-empty group names")

        rotate_pw = _as_bool(acc.get("rotate_password"), field_name=f"accounts[{idx}].rotate_password", default=True)
        rotate_ssh = _as_bool(acc.get("rotate_ssh_key"), field_name=f"accounts[{idx}].rotate_ssh_key", default=True)
        if not rotate_pw and not rotate_ssh:
            raise ConfigError(f"accounts[{idx}] ({username}) must enable rotate_password and/or rotate_ssh_key")

        accounts.append(
            AccountConfig(
                username=username,
                mode=mode,
                ensure_present=_as_bool(
                    acc.get("ensure_present"), field_name=f"accounts[{idx}].ensure_present", default=False
                ),
                groups=tuple(g.strip() for g in raw_groups),
                exclusive_groups=_as_bool(
                    acc.get("exclusive_groups"), field_name=f"accounts[{idx}].exclusive_groups", default=False
                ),
                shell=_as_str(acc.get("shell"), field_name=f"accounts[{idx}].shell", default="/bin/bash"),
                create_home=_as_bool(acc.get("create_home"), field_name=f"accounts[{idx}].create_home", default=True),
                rotate_password=rotate_pw,
                rotate_ssh_key=rotate_ssh,
                password_secret_path=_as_str(
                    acc.get("password_secret_path"), field_name=f"accounts[{idx}].password_secret_path"
                ),
                ssh_secret_path=_as_str(acc.get("ssh_secret_path"), field_name=f"accounts[{idx}].ssh_secret_path"),
                authorized_keys_mode=auth_keys_mode,
                install_client_key=_as_bool(
                    acc.get("install_client_key"), field_name=f"accounts[{idx}].install_client_key", default=False
                ),
            )
        )

    cfg = AgentConfig(
        config_path=cfg_path,
        corvus=corvus_cfg,
        rotation=rotation_cfg,
        password_policy=pw_cfg,
        ssh_policy=ssh_cfg,
        accounts=tuple(accounts),
        host_vars=get_host_template_vars(fqdn_override=corvus_cfg.fqdn),
    )
    for acc in cfg.accounts:
        if acc.rotate_password:
            cfg.resolve_password_path(acc)
        if acc.rotate_ssh_key:
            cfg.resolve_ssh_path(acc)
    return cfg


def render_example_config(
    *,
    url: str = "https://corvus.example.com",
    token: str = "corvus_ma_replace_me",
) -> str:
    return f"""# /etc/corvus/config.toml - corvus-agent configuration (chmod 0600 root:root)

[corvus]
url = "{url}"
# MachineAccount token (corvus_ma_...) bound to 'corvus-agent' role, or PAT (corvus_pat_...)
token = "{token}"
# token_file = "/etc/corvus/token"
ca_file = ""
verify_tls = true
timeout_seconds = 15
base_path = "/servers/{{fqdn}}"
# Optional global overrides:
# fqdn = "web01.prod.example.com"
# password_secret_template = "{{base_path}}/{{username}}/password"
# ssh_secret_template = "{{base_path}}/{{username}}/ssh"

[rotation]
interval_hours = 168
rotate_before_expiry_hours = 24
state_dir = "/var/lib/corvus-agent"
strict_permissions = true

[password_policy]
length = 28
include_symbols = true
symbols = "!@#%^&*()-_=+[]{{}}:,.?"
exclude_ambiguous = true

[ssh_policy]
key_type = "ed25519"
rsa_bits = 4096
ecdsa_bits = 384
comment_template = "corvus-agent:{{short_hostname}}:{{username}}:{{timestamp}}"

[[accounts]]
username = "root"
mode = "push"
rotate_password = true
rotate_ssh_key = true
authorized_keys_mode = "managed"
install_client_key = false
"""
