"""CLI entrypoint for corvus-agent."""

from __future__ import annotations

import argparse
from dataclasses import asdict
from datetime import datetime, timezone
import getpass
import json
import os
from pathlib import Path
import random
import signal
import sys
import time
import traceback
from typing import Any, Sequence

from corvus_agent import __version__
from corvus_agent.client import CorvusAPIError, CorvusClient, verify_rbac_bindings, verify_rbac_warnings
from corvus_agent.config import (
    ConfigError,
    load_config,
    render_example_config,
    resolve_default_config_path,
)
from corvus_agent.os_backend import get_os_backend
from corvus_agent.os_backend.base import OSBackendError
from corvus_agent.rotator import collect_status, run_rotation
from corvus_agent.state import StateStore

EXIT_OK = 0
EXIT_ROTATION_ERROR = 1
EXIT_CONFIG_ERROR = 2
EXIT_AUTH_RBAC_ERROR = 3


def _build_parser() -> argparse.ArgumentParser:
    default_cfg = str(resolve_default_config_path())
    parser = argparse.ArgumentParser(
        prog="corvus-agent",
        description="Push-only host password and SSH key rotation agent for Corvus",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--config", "-c", default=None, help=f"Path to TOML config (default: {default_cfg})")
    parser.add_argument("--debug", action="store_true", help="Show full tracebacks on unexpected errors")
    subparsers = parser.add_subparsers(dest="command", required=True)

    p_rotate = subparsers.add_parser("rotate", help="Evaluate and rotate credentials if due")
    p_rotate.add_argument("--config", "-c", default=argparse.SUPPRESS, help=f"Path to TOML config (default: {default_cfg})")
    p_rotate.add_argument("--account", "-a", default=None, help="Rotate only the specified local username")
    p_rotate.add_argument(
        "--credential",
        choices=("password", "ssh_key"),
        default=None,
        help="Rotate only passwords or only SSH keys",
    )
    p_rotate.add_argument("--force", action="store_true", help="Force rotation even if not yet due or in backoff")
    p_rotate.add_argument("--dry-run", action="store_true", help="Check status without mutating Corvus or local OS")
    p_rotate.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")
    p_rotate.add_argument("--quiet", "-q", action="store_true", help="Suppress non-error output")

    p_status = subparsers.add_parser("status", help="Show local state and Corvus metadata status")
    p_status.add_argument("--config", "-c", default=argparse.SUPPRESS, help=f"Path to TOML config (default: {default_cfg})")
    p_status.add_argument("--account", "-a", default=None, help="Show status for only the specified local username")
    p_status.add_argument("--offline", action="store_true", help="Show local state only without contacting Corvus")
    p_status.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")

    p_check = subparsers.add_parser("check-config", help="Validate config, permissions, OS tools, and Corvus auth")
    p_check.add_argument("--config", "-c", default=argparse.SUPPRESS, help=f"Path to TOML config (default: {default_cfg})")
    p_check.add_argument("--offline", action="store_true", help="Skip live Corvus /api/v1/whoami connectivity check")
    p_check.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")

    p_init = subparsers.add_parser("init-config", help="Write a starter config.toml with 0600 permissions")
    p_init.add_argument("--output", "-o", default=None, help=f"Output file path (default: {default_cfg})")
    p_init.add_argument("--url", default="https://corvus.example.com", help="Corvus server base URL")
    p_init.add_argument(
        "--token",
        default=None,
        help="Corvus MachineAccount or PAT token (prefer CORVUS_AGENT_TOKEN env var, --token-file, or interactive prompt)",
    )
    p_init.add_argument("--token-file", default=None, help="Read Corvus token from a file and write it into config.toml")
    p_init.add_argument("--base-path", default="/servers/{fqdn}", help="Vault base path template (default: /servers/{fqdn})")
    p_init.add_argument("--fqdn", default="", help="Explicit FQDN override for {fqdn} template variable")
    p_init.add_argument("--ca-file", default="", help="Path to custom CA certificate bundle")
    p_init.add_argument(
        "--password-mode",
        dest="policy_mode",
        choices=("grouped", "random", "passphrase"),
        default="grouped",
        help="Password generation mode (default: grouped)",
    )
    p_init.add_argument("--force", action="store_true", help="Overwrite existing config file")

    p_daemon = subparsers.add_parser("daemon", help="Run periodic rotation loop in foreground (for FreeBSD rc.d)")
    p_daemon.add_argument("--config", "-c", default=argparse.SUPPRESS, help=f"Path to TOML config (default: {default_cfg})")
    p_daemon.add_argument("--check-interval", type=int, default=900, help="Seconds between rotation checks (default: 900)")

    return parser


def _fmt_ver(ver: int | None) -> str:
    return f"v{ver}" if ver is not None else "-"


def _fmt_val(val: Any) -> str:
    if val is None or val == "":
        return "-"
    return str(val)


def _cmd_rotate(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    client = CorvusClient(cfg.corvus)
    backend = get_os_backend()
    store = StateStore(cfg.rotation.state_dir)

    results = run_rotation(
        cfg,
        client,
        backend,
        store,
        account_filter=args.account,
        credential_filter=args.credential,
        force=args.force,
        dry_run=args.dry_run,
    )
    has_errors = any(r.action == "error" for r in results)

    if args.as_json:
        print(json.dumps({"results": [asdict(r) for r in results]}, indent=2))
    elif not args.quiet or has_errors:
        for r in results:
            if args.quiet and r.action != "error":
                continue
            ver_str = f" v{r.version}" if r.version is not None else ""
            fp_str = f" [{r.fingerprint}]" if r.fingerprint else ""
            path_str = f" -> {r.path}" if (args.dry_run and r.path) else ""
            out = sys.stderr if r.action == "error" else sys.stdout
            print(f"[{r.action.upper()}] {r.username} ({r.credential}/{r.mode}){ver_str}{fp_str}{path_str}: {r.reason}", file=out)

    return EXIT_ROTATION_ERROR if has_errors else EXIT_OK


def _cmd_status(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    client = None if args.offline else CorvusClient(cfg.corvus)
    store = StateStore(cfg.rotation.state_dir)
    rows = collect_status(cfg, client, store, offline=args.offline, account_filter=args.account)

    if args.as_json:
        print(json.dumps({"offline": args.offline, "accounts": rows}, indent=2))
        return EXIT_OK

    for row in rows:
        print(f"Account: {row['username']} (mode={row['mode']})")
        if row["password"]:
            login_info = row["password"]
            mismatch = " [WARN: remote version differs from local]" if login_info["remote_version_mismatch"] else ""
            fail_str = f" failures={login_info['consecutive_failures']}" if login_info["consecutive_failures"] else ""
            status_str = f" status={login_info['agent_status']}" if login_info["agent_status"] else ""
            print(
                f"  password: path={login_info['path']} local={_fmt_ver(login_info['local_applied_version'])} "
                f"remote={_fmt_ver(login_info['remote_version'])} expires={_fmt_val(login_info['expires_at'])} "
                f"next_due={_fmt_val(login_info['next_due_at'])}{status_str}{fail_str}{mismatch}"
            )
        if row["ssh_key"]:
            ssh_info = row["ssh_key"]
            mismatch = " [WARN: remote version differs from local]" if ssh_info["remote_version_mismatch"] else ""
            fail_str = f" failures={ssh_info['consecutive_failures']}" if ssh_info["consecutive_failures"] else ""
            status_str = f" status={ssh_info['agent_status']}" if ssh_info["agent_status"] else ""
            print(
                f"  ssh_key:  path={ssh_info['path']} local={_fmt_ver(ssh_info['local_applied_version'])} "
                f"remote={_fmt_ver(ssh_info['remote_version'])} fp={_fmt_val(ssh_info['fingerprint'])} "
                f"expires={_fmt_val(ssh_info['expires_at'])} next_due={_fmt_val(ssh_info['next_due_at'])}{status_str}{fail_str}{mismatch}"
            )
        if row["last_error"]:
            print(f"  last_error: {row['last_error']}")
    return EXIT_OK


def _cmd_check_config(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    backend = get_os_backend()
    missing = backend.check_prerequisites()

    warnings: list[str] = []
    errors: list[str] = []
    auth_errors: list[str] = []

    if missing:
        errors.append(f"Missing OS prerequisites for {backend.platform_name}: {', '.join(missing)}")

    if os.geteuid() != 0:
        warnings.append("Running as non-root user; live password/SSH rotation typically requires root privileges.")

    state_dir = Path(cfg.rotation.state_dir)
    if state_dir.exists() and not os.access(state_dir, os.W_OK):
        warnings.append(f"State directory '{state_dir}' is not writable by current user (uid={os.geteuid()}).")

    resolved_accounts: list[dict[str, Any]] = []
    for acc in cfg.accounts:
        acc_entry: dict[str, Any] = {
            "username": acc.username,
            "mode": acc.mode,
            "exists_locally": backend.user_exists(acc.username),
            "password_path": cfg.resolve_vault_path(acc, "login") if acc.rotate_password else None,
            "ssh_path": cfg.resolve_vault_path(acc, "ssh") if acc.rotate_ssh_key else None,
        }
        if not acc_entry["exists_locally"] and not acc.ensure_present:
            warnings.append(f"Local user '{acc.username}' does not exist and ensure_present = false.")
        elif acc_entry["exists_locally"] and acc.rotate_ssh_key:
            try:
                backend.validate_ssh_paths(acc)
            except OSBackendError as exc:
                warnings.append(f"SSH path check for '{acc.username}': {exc}")
        resolved_accounts.append(acc_entry)

    auth_info: dict[str, Any] | None = None
    if not args.offline:
        client = CorvusClient(cfg.corvus)
        try:
            who = client.whoami()
            auth_info = {
                "subject_type": who.subject_type,
                "subject_id": who.subject_id,
                "auth_method": who.auth_method,
                "bindings": len(who.effective_bindings),
            }
            rbac_errors = verify_rbac_bindings(cfg, who)
            auth_errors.extend(rbac_errors)
            warnings.extend(verify_rbac_warnings(cfg, who))
        except CorvusAPIError as exc:
            auth_errors.append(str(exc))

    policy_mode_label = {"grouped": "grouped", "random": "random", "passphrase": "passphrase"}.get(
        cfg.password_policy.mode, "grouped"
    )
    ok = not errors and not auth_errors
    report: dict[str, Any] = {
        "ok": ok,
        "config_path": str(cfg.config_path),
        "platform": backend.platform_name,
        "host_vars": cfg.host_vars,
        "password_policy_mode": policy_mode_label,
        "accounts": resolved_accounts,
        "auth": auth_info,
        "warnings": warnings,
        "errors": errors + auth_errors,
    }

    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        print(
            f"Config OK: {cfg.config_path} (platform={backend.platform_name}, "
            f"fqdn={cfg.host_vars.get('fqdn')}, password_mode={policy_mode_label}, accounts={len(cfg.accounts)})"
        )
        for acc_entry in resolved_accounts:
            login_path = acc_entry["password_path"] or "-"
            ssh_path = acc_entry["ssh_path"] or "-"
            print(f"  account {acc_entry['username']}: password={login_path} ssh={ssh_path}")
        if auth_info:
            print(
                f"Corvus Auth OK: {auth_info['subject_type']}:{auth_info['subject_id']} "
                f"(auth_method={auth_info['auth_method']}, bindings={auth_info['bindings']})"
            )
        for warn in warnings:
            print(f"WARNING: {warn}", file=sys.stderr)
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        for err in auth_errors:
            print(f"ERROR: RBAC/Auth check failed: {err}", file=sys.stderr)
        if ok and not args.offline:
            print("Corvus RBAC OK: all configured accounts match effective bindings.")

    if auth_errors:
        return EXIT_AUTH_RBAC_ERROR
    if errors:
        return EXIT_CONFIG_ERROR
    return EXIT_OK


def _cmd_init_config(args: argparse.Namespace) -> int:
    out_path = Path(args.output) if args.output else resolve_default_config_path()
    if out_path.exists() and not args.force:
        print(f"ERROR: '{out_path}' already exists (pass --force to overwrite)", file=sys.stderr)
        return EXIT_CONFIG_ERROR

    token = args.token
    if not token and args.token_file:
        token = Path(args.token_file).read_text(encoding="utf-8").strip()
    if not token:
        token = os.environ.get("CORVUS_AGENT_TOKEN", "").strip()
    if not token and sys.stdin.isatty():
        entered = getpass.getpass("Corvus MachineAccount/PAT token (leave blank for placeholder): ").strip()
        if entered:
            token = entered
    if not token:
        token = "corvus_ma_replace_me"

    out_path.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
    content = render_example_config(
        url=args.url,
        token=token,
        base_path=args.base_path,
        fqdn=args.fqdn,
        ca_file=args.ca_file,
        policy_mode=args.policy_mode,
        config_path_hint=str(out_path),
    )
    fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(content)
    os.chmod(out_path, 0o600)
    print(f"Wrote starter config to {out_path} (mode 0600, password_mode={args.policy_mode})")
    return EXIT_OK


def _ts() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _cmd_daemon(args: argparse.Namespace) -> int:
    interval = max(60, int(args.check_interval))
    running = True
    wake_now = False

    def _stop(_signum: int, _frame: object) -> None:
        nonlocal running
        running = False

    def _wake(signum: int, _frame: object) -> None:
        nonlocal wake_now
        wake_now = True
        sig_name = "SIGHUP" if signum == getattr(signal, "SIGHUP", -1) else "SIGUSR1"
        print(f"{_ts()} corvus-agent daemon: received {sig_name}, triggering rotation cycle", file=sys.stderr)

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    if hasattr(signal, "SIGHUP"):
        signal.signal(signal.SIGHUP, _wake)
    if hasattr(signal, "SIGUSR1"):
        signal.signal(signal.SIGUSR1, _wake)

    while running:
        wake_now = False
        try:
            rc = _cmd_rotate(
                argparse.Namespace(
                    config=args.config,
                    account=None,
                    credential=None,
                    force=False,
                    dry_run=False,
                    as_json=False,
                    quiet=False,
                )
            )
            if rc != EXIT_OK:
                print(f"{_ts()} corvus-agent daemon: rotation cycle completed with errors (rc={rc})", file=sys.stderr)
        except Exception as exc:
            print(f"{_ts()} corvus-agent daemon error: {exc}", file=sys.stderr)

        jitter = random.randint(0, min(60, interval // 10))
        deadline = time.monotonic() + interval + jitter
        while running and not wake_now and time.monotonic() < deadline:
            time.sleep(min(5.0, max(0.1, deadline - time.monotonic())))

    return EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "rotate":
            return _cmd_rotate(args)
        if args.command == "status":
            return _cmd_status(args)
        if args.command == "check-config":
            return _cmd_check_config(args)
        if args.command == "init-config":
            return _cmd_init_config(args)
        if args.command == "daemon":
            return _cmd_daemon(args)
        parser.print_help()
        return EXIT_CONFIG_ERROR
    except ConfigError as exc:
        if args.debug:
            traceback.print_exc()
        print(f"ERROR: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR
    except CorvusAPIError as exc:
        if args.debug:
            traceback.print_exc()
        print(f"ERROR: {exc}", file=sys.stderr)
        if exc.status_code in {401, 403}:
            return EXIT_AUTH_RBAC_ERROR
        return EXIT_ROTATION_ERROR
    except (ValueError, Exception) as exc:
        if args.debug:
            traceback.print_exc()
        print(f"ERROR: {exc}", file=sys.stderr)
        return EXIT_ROTATION_ERROR


if __name__ == "__main__":
    sys.exit(main())
