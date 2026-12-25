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
_VALID_MODES = frozenset({"push"})
_VALID_PASSWORD_MODES = frozenset({"grouped", "random", "passphrase"})
_VALID_AUTH_KEYS_MODES = frozenset({"managed", "exclusive"})
_TOKEN_PREFIXES = ("corvus_ma_", "corvus_pat_")

_TOP_LEVEL_KEYS = frozenset({"corvus", "rotation", "password_policy", "ssh_policy", "accounts"})
_CORVUS_KEYS = frozenset(
    {
        "url",
        "token",
        "token_file",
        "ca_file",
        "verify_tls",
        "allow_insecure_http",
        "timeout_seconds",
        "base_path",
        "password_secret_template",
        "ssh_secret_template",
        "fqdn",
        "labels",
    }
)
_ROTATION_KEYS = frozenset(
    {
        "interval_hours",
        "rotate_before_expiry_hours",
        "state_dir",
        "strict_permissions",
        "max_consecutive_failures",
        "failure_backoff_minutes",
    }
)
_PASSWORD_POLICY_KEYS = frozenset(
    {
        "mode",
        "group_count",
        "group_length",
        "group_separator",
        "word_count",
        "length",
        "include_symbols",
        "symbols",
        "exclude_ambiguous",
    }
)
_SSH_POLICY_KEYS = frozenset({"key_type", "rsa_bits", "ecdsa_bits", "comment_template"})
_ACCOUNT_KEYS = frozenset(
    {
        "username",
        "mode",
        "ensure_present",
        "groups",
        "exclusive_groups",
        "shell",
        "create_home",
        "rotate_password",
        "rotate_ssh_key",
        "password_secret_path",
        "ssh_secret_path",
        "authorized_keys_mode",
        "install_client_key",
        "labels",
    }
)


class ConfigError(ValueError):
    """Raised when configuration loading or validation fails."""


def _default_shell() -> str:
    return "/bin/sh" if sys.platform.startswith("freebsd") else "/bin/bash"


@dataclass(frozen=True)
class CorvusConnectionConfig:
    url: str
    token: str
    ca_file: str | None = None
    verify_tls: bool = True
    allow_insecure_http: bool = False
    timeout_seconds: int = 15
    base_path: str = "/servers/{fqdn}"
    login_path_template: str = "{base_path}/{username}/password"
    ssh_path_template: str = "{base_path}/{username}/ssh"
    fqdn: str = ""
    labels: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class RotationConfig:
    interval_hours: int = 168
    rotate_before_expiry_hours: int = 0
    state_dir: str = "/var/lib/corvus-agent"
    strict_permissions: bool = True
    max_consecutive_failures: int = 3
    failure_backoff_minutes: int = 60


@dataclass(frozen=True)
class PasswordPolicyConfig:
    mode: str = "grouped"
    group_count: int = 5
    group_length: int = 4
    group_separator: str = "-"
    word_count: int = 5
    length: int = 28
    include_symbols: bool = True
    symbols: str = "!@#%^&*()-_=+[]{}:,.?"
    exclude_ambiguous: bool = True


@dataclass(frozen=True)
class SSHPolicyConfig:
    key_type: str = "ecdsa"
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
    shell: str = field(default_factory=_default_shell)
    create_home: bool = True
    rotate_password: bool = True
    rotate_ssh_key: bool = True
    login_path_override: str = ""
    ssh_path_override: str = ""
    authorized_keys_mode: str = "managed"
    install_client_key: bool = False
    labels: dict[str, str] = field(default_factory=dict)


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

    def resolve_vault_path(self, account: AccountConfig, kind: str) -> str:
        if kind == "login":
            template = account.login_path_override or self.corvus.login_path_template
        elif kind == "ssh":
            template = account.ssh_path_override or self.corvus.ssh_path_template
        else:
            raise ConfigError(f"Unknown credential path kind: {kind}")
        return _normalize_vault_path(
            interpolate_template(
                template,
                self.host_vars,
                username=account.username,
                base_path=self.resolve_base_path(),
            )
        )

    def resolve_password_path(self, account: AccountConfig) -> str:
        return self.resolve_vault_path(account, "login")

    def resolve_ssh_path(self, account: AccountConfig) -> str:
        return self.resolve_vault_path(account, "ssh")


def resolve_default_config_path(explicit_path: str | Path | None = None) -> Path:
    if explicit_path is not None:
        return Path(explicit_path)
    env_path = os.environ.get("CORVUS_AGENT_CONFIG", "").strip()
    if env_path:
        return Path(env_path)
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


def _reject_unknown_keys(table: dict[str, Any], allowed: frozenset[str], *, section: str) -> None:
    unknown = sorted(set(table.keys()) - allowed)
    if unknown:
        joined = ", ".join(unknown)
        raise ConfigError(f"Unknown configuration key(s) in {section}: {joined}")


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


def _as_labels(raw: Any, *, field_name: str) -> dict[str, str]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ConfigError(f"'{field_name}' must be a TOML table of string key/value pairs")
    out: dict[str, str] = {}
    for k, v in raw.items():
        if not isinstance(k, str) or not k.strip() or not isinstance(v, str) or not v.strip():
            raise ConfigError(f"'{field_name}' entries must have non-empty string keys and values")
        out[k.strip()] = v.strip()
    return out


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
    _reject_unknown_keys(data, _TOP_LEVEL_KEYS, section="root config")

    rot_raw = data.get("rotation") or {}
    if not isinstance(rot_raw, dict):
        raise ConfigError("[rotation] must be a TOML table")
    _reject_unknown_keys(rot_raw, _ROTATION_KEYS, section="[rotation]")
    strict_permissions = _as_bool(rot_raw.get("strict_permissions"), field_name="rotation.strict_permissions", default=True)

    if strict_permissions:
        _check_secure_file_permissions(cfg_path, label="config file")

    corvus_raw = data.get("corvus")
    if not isinstance(corvus_raw, dict):
        raise ConfigError("[corvus] section is required")
    _reject_unknown_keys(corvus_raw, _CORVUS_KEYS, section="[corvus]")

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
        login_path_template=_as_str(
            corvus_raw.get("password_secret_template"),
            field_name="corvus.password_secret_template",
            default="{base_path}/{username}/password",
        ),
        ssh_path_template=_as_str(
            corvus_raw.get("ssh_secret_template"),
            field_name="corvus.ssh_secret_template",
            default="{base_path}/{username}/ssh",
        ),
        fqdn=_as_str(corvus_raw.get("fqdn"), field_name="corvus.fqdn"),
        labels=_as_labels(corvus_raw.get("labels"), field_name="corvus.labels"),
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
        default=0,
        minimum=0,
        maximum=8760,
    )
    state_dir = _as_str(rot_raw.get("state_dir"), field_name="rotation.state_dir", default="/var/lib/corvus-agent")
    if not state_dir:
        raise ConfigError("'rotation.state_dir' must not be empty")
    max_consecutive_failures = _as_int(
        rot_raw.get("max_consecutive_failures"),
        field_name="rotation.max_consecutive_failures",
        default=3,
        minimum=1,
        maximum=20,
    )
    failure_backoff_minutes = _as_int(
        rot_raw.get("failure_backoff_minutes"),
        field_name="rotation.failure_backoff_minutes",
        default=60,
        minimum=1,
        maximum=1440,
    )

    rotation_cfg = RotationConfig(
        interval_hours=interval_hours,
        rotate_before_expiry_hours=rotate_before_expiry_hours,
        state_dir=state_dir,
        strict_permissions=strict_permissions,
        max_consecutive_failures=max_consecutive_failures,
        failure_backoff_minutes=failure_backoff_minutes,
    )

    pw_raw = data.get("password_policy") or {}
    if not isinstance(pw_raw, dict):
        raise ConfigError("[password_policy] must be a TOML table")
    _reject_unknown_keys(pw_raw, _PASSWORD_POLICY_KEYS, section="[password_policy]")
    pw_mode = _as_str(pw_raw.get("mode"), field_name="password_policy.mode", default="grouped").lower()
    if pw_mode not in _VALID_PASSWORD_MODES:
        raise ConfigError(f"'password_policy.mode' must be one of: {', '.join(sorted(_VALID_PASSWORD_MODES))}")
    group_sep_raw = pw_raw.get("group_separator")
    if group_sep_raw is None:
        group_sep = "-"
    elif isinstance(group_sep_raw, str):
        group_sep = group_sep_raw
    else:
        raise ConfigError("'password_policy.group_separator' must be a string")
    if len(group_sep) > 2 or any(ch.isspace() for ch in group_sep):
        raise ConfigError("'password_policy.group_separator' must be 0-2 non-whitespace characters")

    pw_cfg = PasswordPolicyConfig(
        mode=pw_mode,
        group_count=_as_int(pw_raw.get("group_count"), field_name="password_policy.group_count", default=5, minimum=3, maximum=10),
        group_length=_as_int(pw_raw.get("group_length"), field_name="password_policy.group_length", default=4, minimum=3, maximum=8),
        group_separator=group_sep,
        word_count=_as_int(pw_raw.get("word_count"), field_name="password_policy.word_count", default=5, minimum=4, maximum=12),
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
    if pw_cfg.mode == "random" and pw_cfg.include_symbols and not pw_cfg.symbols:
        raise ConfigError("'password_policy.symbols' cannot be empty when include_symbols = true")

    ssh_raw = data.get("ssh_policy") or {}
    if not isinstance(ssh_raw, dict):
        raise ConfigError("[ssh_policy] must be a TOML table")
    _reject_unknown_keys(ssh_raw, _SSH_POLICY_KEYS, section="[ssh_policy]")
    key_type = _as_str(ssh_raw.get("key_type"), field_name="ssh_policy.key_type", default="ecdsa").lower()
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
    default_shell = _default_shell()
    for idx, acc in enumerate(accounts_raw):
        if not isinstance(acc, dict):
            raise ConfigError(f"accounts[{idx}] must be a TOML table")
        _reject_unknown_keys(acc, _ACCOUNT_KEYS, section=f"accounts[{idx}]")
        username = _as_str(acc.get("username"), field_name=f"accounts[{idx}].username")
        if not username or not _USERNAME_RE.match(username):
            raise ConfigError(f"Invalid POSIX username '{username}' in accounts[{idx}]")
        if username in seen_users:
            raise ConfigError(f"Duplicate [[accounts]] entry for '{username}'")
        seen_users.add(username)

        mode = _as_str(acc.get("mode"), field_name=f"accounts[{idx}].mode", default="push").lower()
        if mode == "pull":
            raise ConfigError(
                f"accounts[{idx}] ({username}): corvus-agent is strictly push-only for safety ('pull' mode is not supported)"
            )
        if mode not in _VALID_MODES:
            raise ConfigError(f"accounts[{idx}].mode must be 'push'")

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
                shell=_as_str(acc.get("shell"), field_name=f"accounts[{idx}].shell", default=default_shell),
                create_home=_as_bool(acc.get("create_home"), field_name=f"accounts[{idx}].create_home", default=True),
                rotate_password=rotate_pw,
                rotate_ssh_key=rotate_ssh,
                login_path_override=_as_str(
                    acc.get("password_secret_path"), field_name=f"accounts[{idx}].password_secret_path"
                ),
                ssh_path_override=_as_str(acc.get("ssh_secret_path"), field_name=f"accounts[{idx}].ssh_secret_path"),
                authorized_keys_mode=auth_keys_mode,
                install_client_key=_as_bool(
                    acc.get("install_client_key"), field_name=f"accounts[{idx}].install_client_key", default=False
                ),
                labels=_as_labels(acc.get("labels"), field_name=f"accounts[{idx}].labels"),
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
    base_path: str = "/servers/{fqdn}",
    fqdn: str = "",
    ca_file: str = "",
    policy_mode: str = "grouped",
    config_path_hint: str | None = None,
) -> str:
    if policy_mode not in _VALID_PASSWORD_MODES:
        raise ConfigError(f"Unsupported policy mode '{policy_mode}'; expected one of: {', '.join(sorted(_VALID_PASSWORD_MODES))}")
    hint = config_path_hint or (FREEBSD_CONFIG_PATH if sys.platform.startswith("freebsd") else DEFAULT_CONFIG_PATH)
    fqdn_line = f'fqdn = "{fqdn}"' if fqdn else '# fqdn = "web01.prod.example.com"'
    return f"""# {hint} - corvus-agent configuration (chmod 0600 root:root)

[corvus]
url = "{url}"
# MachineAccount token (corvus_ma_...) bound to 'secret-escrow' role, or PAT (corvus_pat_...)
token = "{token}"
# token_file = "/etc/corvus/token"
ca_file = "{ca_file}"
verify_tls = true
timeout_seconds = 15
base_path = "{base_path}"
# Optional global overrides:
{fqdn_line}
# password_secret_template = "{{base_path}}/{{username}}/password"
# ssh_secret_template = "{{base_path}}/{{username}}/ssh"
# [corvus.labels]
# env = "prod"

[rotation]
interval_hours = 168
rotate_before_expiry_hours = 0
state_dir = "/var/lib/corvus-agent"
strict_permissions = true
max_consecutive_failures = 3
failure_backoff_minutes = 60

[password_policy]
# Modes: "grouped" (KVM/IPMI-friendly 5x4 alphanumerics), "random", or "passphrase"
mode = "{policy_mode}"
group_count = 5
group_length = 4
group_separator = "-"
# Options for mode = "random":
length = 28
include_symbols = true
symbols = "!@#%^&*()-_=+[]{{}}:,.?"
exclude_ambiguous = true
# Options for mode = "passphrase":
word_count = 5

[ssh_policy]
key_type = "ecdsa"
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
