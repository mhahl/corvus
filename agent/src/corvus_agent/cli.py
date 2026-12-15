"""CLI entrypoint for corvus-agent."""

from __future__ import annotations

import argparse
from dataclasses import asdict
import json
import os
from pathlib import Path
import random
import signal
import sys
import time
from typing import Sequence

from corvus_agent import __version__
from corvus_agent.client import CorvusClient, verify_rbac_bindings
from corvus_agent.config import (
    DEFAULT_CONFIG_PATH,
    ConfigError,
    load_config,
    render_example_config,
)
from corvus_agent.os_backend import get_os_backend
from corvus_agent.rotator import collect_status, run_rotation
from corvus_agent.state import StateStore


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="corvus-agent",
        description="Automated host password and SSH key rotation agent for Corvus",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    p_rotate = subparsers.add_parser("rotate", help="Evaluate and rotate credentials if due")
    p_rotate.add_argument("--config", "-c", default=None, help=f"Path to TOML config (default: {DEFAULT_CONFIG_PATH})")
    p_rotate.add_argument("--account", "-a", default=None, help="Rotate only the specified local username")
    p_rotate.add_argument("--force", action="store_true", help="Force rotation even if not yet due")
    p_rotate.add_argument("--dry-run", action="store_true", help="Check status without mutating Corvus or local OS")
    p_rotate.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")

    p_status = subparsers.add_parser("status", help="Show local state and Corvus metadata status")
    p_status.add_argument("--config", "-c", default=None, help=f"Path to TOML config (default: {DEFAULT_CONFIG_PATH})")
    p_status.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")

    p_check = subparsers.add_parser("check-config", help="Validate config, permissions, OS tools, and Corvus auth")
    p_check.add_argument("--config", "-c", default=None, help=f"Path to TOML config (default: {DEFAULT_CONFIG_PATH})")
    p_check.add_argument("--offline", action="store_true", help="Skip live Corvus /api/v1/whoami connectivity check")

    p_init = subparsers.add_parser("init-config", help="Write a starter config.toml with 0600 permissions")
    p_init.add_argument("--output", "-o", default=DEFAULT_CONFIG_PATH, help=f"Output file path (default: {DEFAULT_CONFIG_PATH})")
    p_init.add_argument("--url", default="https://corvus.example.com", help="Corvus server base URL")
    p_init.add_argument(
        "--token",
        default=None,
        help="Corvus MachineAccount or PAT token (prefer CORVUS_AGENT_TOKEN env var or --token-file to avoid argv exposure)",
    )
    p_init.add_argument("--token-file", default=None, help="Read Corvus token from a file instead of --token")
    p_init.add_argument("--force", action="store_true", help="Overwrite existing config file")

    p_daemon = subparsers.add_parser("daemon", help="Run periodic rotation loop in foreground (for FreeBSD rc.d)")
    p_daemon.add_argument("--config", "-c", default=None, help=f"Path to TOML config (default: {DEFAULT_CONFIG_PATH})")
    p_daemon.add_argument("--check-interval", type=int, default=3600, help="Seconds between rotation checks (default: 3600)")

    return parser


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
        force=args.force,
        dry_run=args.dry_run,
    )
    has_errors = any(r.action == "error" for r in results)

    if args.as_json:
        print(json.dumps({"results": [asdict(r) for r in results]}, indent=2))
    else:
        for r in results:
            ver_str = f" v{r.version}" if r.version is not None else ""
            fp_str = f" [{r.fingerprint}]" if r.fingerprint else ""
            print(f"[{r.action.upper()}] {r.username} ({r.credential}/{r.mode}){ver_str}{fp_str}: {r.reason}")

    return 1 if has_errors else 0


def _cmd_status(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    client = CorvusClient(cfg.corvus)
    store = StateStore(cfg.rotation.state_dir)
    rows = collect_status(cfg, client, store)

    if args.as_json:
        print(json.dumps({"accounts": rows}, indent=2))
        return 0

    for row in rows:
        print(f"Account: {row['username']} (mode={row['mode']})")
        if row["password"]:
            pw = row["password"]
            print(
                f"  password: path={pw['path']} local=v{pw['local_applied_version']} "
                f"remote=v{pw['remote_version']} expires={pw['expires_at']}"
            )
        if row["ssh_key"]:
            ssh = row["ssh_key"]
            print(
                f"  ssh_key:  path={ssh['path']} local=v{ssh['local_applied_version']} "
                f"remote=v{ssh['remote_version']} fp={ssh['fingerprint']} expires={ssh['expires_at']}"
            )
        if row["last_error"]:
            print(f"  last_error: {row['last_error']}")
    return 0


def _cmd_check_config(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    backend = get_os_backend()
    missing = backend.check_prerequisites()
    if missing:
        print(f"ERROR: Missing OS prerequisites for {backend.platform_name}: {', '.join(missing)}", file=sys.stderr)
        return 1

    print(f"Config OK: {cfg.config_path} (platform={backend.platform_name}, accounts={len(cfg.accounts)})")
    if args.offline:
        return 0

    client = CorvusClient(cfg.corvus)
    who = client.whoami()
    print(
        f"Corvus Auth OK: {who.subject_type}:{who.subject_id} "
        f"(auth_method={who.auth_method}, bindings={len(who.effective_bindings)})"
    )
    rbac_errors = verify_rbac_bindings(cfg, who)
    if rbac_errors:
        for err in rbac_errors:
            print(f"ERROR: RBAC check failed: {err}", file=sys.stderr)
        return 1
    print("Corvus RBAC OK: all configured accounts match effective bindings.")
    return 0


def _cmd_init_config(args: argparse.Namespace) -> int:
    out_path = Path(args.output)
    if out_path.exists() and not args.force:
        print(f"ERROR: '{out_path}' already exists (pass --force to overwrite)", file=sys.stderr)
        return 1

    token = args.token
    if not token and args.token_file:
        token = Path(args.token_file).read_text(encoding="utf-8").strip()
    if not token:
        token = os.environ.get("CORVUS_AGENT_TOKEN", "").strip() or "corvus_ma_replace_me"

    out_path.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
    content = render_example_config(url=args.url, token=token)
    fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(content)
    os.chmod(out_path, 0o600)
    print(f"Wrote starter config to {out_path} (mode 0600)")
    return 0


def _cmd_daemon(args: argparse.Namespace) -> int:
    interval = max(60, int(args.check_interval))
    running = True

    def _stop(_signum: int, _frame: object) -> None:
        nonlocal running
        running = False

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    while running:
        try:
            rc = _cmd_rotate(
                argparse.Namespace(
                    config=args.config,
                    account=None,
                    force=False,
                    dry_run=False,
                    as_json=False,
                )
            )
            if rc != 0:
                print("corvus-agent daemon: rotation cycle completed with errors", file=sys.stderr)
        except Exception as exc:
            print(f"corvus-agent daemon error: {exc}", file=sys.stderr)

        jitter = random.randint(0, min(60, interval // 10))
        deadline = time.monotonic() + interval + jitter
        while running and time.monotonic() < deadline:
            time.sleep(min(5.0, max(0.1, deadline - time.monotonic())))

    return 0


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
        return 2
    except (ConfigError, ValueError, Exception) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
