"""Authentication, profile management, and shell completion commands."""

from __future__ import annotations

import os
from pathlib import Path
import socket
import sys
import time
import webbrowser

import click

from corvus_cli.client import CorvusCLIError
from corvus_cli.commands import CLIContext, pass_ctx
from corvus_cli.config import ConfigError, ProfileConfig, validate_server_url
from corvus_cli.output import emit_structured, print_table


@click.command("login")
@click.option("--url", "server_url", default=None, help="Corvus server base URL (https://...).")
@click.option("--profile", "profile_name", default=None, help="Profile name to save credentials under.")
@click.option("--client-name", default=None, help="Label for the issued CLI access token.")
@click.option("--token", "direct_token", default=None, help="Authenticate directly with an existing token (PAT or Machine Account).")
@click.option("--token-file", type=click.Path(exists=True, dir_okay=False), default=None, help="Read token from a file.")
@click.option("--token-stdin", is_flag=True, help="Read token from standard input.")
@click.option("--keyring", "use_keyring", is_flag=True, help="Store token in Linux Secret Service via secret-tool.")
@click.option("--open-browser", is_flag=True, help="Attempt to open the verification URL in your default browser.")
@click.option("--no-set-active", is_flag=True, help="Save profile without making it the active default.")
@pass_ctx
def login_cmd(
    ctx: CLIContext,
    server_url: str | None,
    profile_name: str | None,
    client_name: str | None,
    direct_token: str | None,
    token_file: str | None,
    token_stdin: bool,
    use_keyring: bool,
    open_browser: bool,
    no_set_active: bool,
) -> None:
    """Sign in to Corvus using browser OIDC device flow or a direct token."""
    chosen_profile = (profile_name or ctx.profile_name or "").strip() or ctx.store.active_profile_name()
    existing = ctx.resolve_profile(profile_override=chosen_profile)

    raw_url = (server_url or ctx.url or existing.url or "").strip()
    if not raw_url:
        raw_url = click.prompt("Corvus server URL (https://...)").strip()

    allow_http = existing.allow_insecure_http if ctx.allow_insecure_http is None else ctx.allow_insecure_http
    verify_tls = existing.verify_tls if ctx.verify_tls is None else ctx.verify_tls
    ca_file = ctx.ca_file or existing.ca_file

    try:
        clean_url = validate_server_url(raw_url, allow_insecure_http=allow_http)
    except ConfigError as exc:
        raise click.ClickException(str(exc)) from exc

    token_sources = sum(bool(x) for x in (direct_token, token_file, token_stdin))
    if token_sources > 1:
        raise click.ClickException("Specify only one of --token, --token-file, or --token-stdin")

    if token_sources == 1:
        if token_file:
            token_val = Path(token_file).read_text(encoding="utf-8").strip()
        elif token_stdin:
            token_val = sys.stdin.read().strip()
        else:
            token_val = (direct_token or "").strip()
        if not token_val:
            raise click.ClickException("Token cannot be empty")

        prof = ProfileConfig(
            name=chosen_profile,
            url=clean_url,
            token=token_val,
            ca_file=ca_file,
            verify_tls=verify_tls,
            allow_insecure_http=allow_http,
            use_keyring=use_keyring,
        )
        client = ctx.get_client(require_token=True, profile=prof)
        who = ctx.call(client.whoami)
        prof.subject_id = str(who.get("subject_id") or "") or None
        prof.pat_id = str(who.get("pat_id") or "") or None
        prof.pat_name = str(who.get("pat_name") or "") or None
        prof.expires_at = str(who.get("pat_expires_at") or "") or None
        try:
            ctx.store.save_profile(prof, set_active=not no_set_active)
        except ConfigError as exc:
            raise click.ClickException(str(exc)) from exc

        if ctx.output_format in {"json", "yaml"}:
            emit_structured({"profile": prof.name, "url": prof.url, "whoami": who}, output_format=ctx.output_format)
            return
        if not ctx.quiet:
            click.echo(f"Logged in as {who.get('subject_id')} ({who.get('auth_method')}) on profile '{prof.name}'.")
        return

    # OIDC Browser Device Flow
    label = (client_name or "").strip() or f"corvus-cli@{socket.gethostname()}"
    anon_prof = ProfileConfig(
        name=chosen_profile,
        url=clean_url,
        ca_file=ca_file,
        verify_tls=verify_tls,
        allow_insecure_http=allow_http,
        use_keyring=use_keyring,
    )
    client = ctx.get_client(require_token=False, profile=anon_prof)
    started = ctx.call(lambda: client.device_auth_start(client_name=label))

    device_code = str(started["device_code"])
    user_code = str(started["user_code"])
    verify_uri = str(started.get("verification_uri") or f"{clean_url}/device")
    verify_complete = str(started.get("verification_uri_complete") or f"{verify_uri}?user_code={user_code}")
    interval = max(1, int(started.get("interval") or 5))
    expires_in = max(30, int(started.get("expires_in") or 600))

    click.echo(f"Open this URL in your browser to sign in:\n  {verify_complete}")
    click.echo(f"Verification code: {click.style(user_code, bold=True)}")
    if open_browser:
        try:
            webbrowser.open(verify_complete)
        except Exception:
            pass
    click.echo("Waiting for approval...", err=True)

    deadline = time.monotonic() + expires_in
    token_resp: dict[str, object] | None = None
    while time.monotonic() < deadline:
        time.sleep(interval)
        try:
            token_resp = client.device_auth_poll(device_code=device_code)
            break
        except CorvusCLIError as exc:
            if exc.error_code == "authorization_pending":
                continue
            if exc.error_code == "slow_down":
                interval += 5
                continue
            if exc.error_code == "access_denied":
                raise click.ClickException("Login request was denied.") from exc
            if exc.error_code == "expired_token":
                raise click.ClickException("Device login code expired. Run 'corvus login' again.") from exc
            raise click.ClickException(str(exc)) from exc

    if token_resp is None:
        raise click.ClickException("Device login timed out waiting for approval.")

    issued_token = str(token_resp.get("access_token") or "")
    if not issued_token:
        raise click.ClickException("Server did not return an access token.")

    saved_prof = ProfileConfig(
        name=chosen_profile,
        url=clean_url,
        token=issued_token,
        ca_file=ca_file,
        verify_tls=verify_tls,
        allow_insecure_http=allow_http,
        use_keyring=use_keyring,
        pat_id=str(token_resp.get("pat_id") or "") or None,
        pat_name=str(token_resp.get("pat_name") or "") or None,
        subject_id=str(token_resp.get("subject_id") or "") or None,
        expires_at=str(token_resp.get("expires_at") or "") or None,
    )
    try:
        ctx.store.save_profile(saved_prof, set_active=not no_set_active)
    except ConfigError as exc:
        raise click.ClickException(str(exc)) from exc

    if ctx.output_format in {"json", "yaml"}:
        emit_structured(
            {
                "profile": saved_prof.name,
                "url": saved_prof.url,
                "subject_id": saved_prof.subject_id,
                "pat_id": saved_prof.pat_id,
                "pat_name": saved_prof.pat_name,
                "expires_at": saved_prof.expires_at,
            },
            output_format=ctx.output_format,
        )
        return
    if not ctx.quiet:
        click.echo(
            f"Logged in as {saved_prof.subject_id or 'user'} on profile '{saved_prof.name}' "
            f"(token expires {saved_prof.expires_at or 'per server policy'})."
        )


@click.command("logout")
@click.option("--profile", "profile_name", default=None, help="Profile to log out.")
@click.option("--local-only", is_flag=True, help="Clear local credentials without revoking the PAT on the server.")
@pass_ctx
def logout_cmd(ctx: CLIContext, profile_name: str | None, local_only: bool) -> None:
    """Revoke the CLI access token on the server and clear local credentials."""
    prof = ctx.resolve_profile(profile_override=profile_name)
    revoked_remote = False
    remote_warning: str | None = None

    if not local_only and prof.pat_id and prof.token and prof.url:
        try:
            client = ctx.get_client(require_token=True, profile=prof)
            client.revoke_token(prof.pat_id)
            revoked_remote = True
        except (click.ClickException, CorvusCLIError) as exc:
            remote_warning = f"Could not revoke remote token {prof.pat_id}: {exc}"

    try:
        ctx.store.clear_profile_credentials(prof.name)
    except ConfigError as exc:
        raise click.ClickException(str(exc)) from exc

    if ctx.output_format in {"json", "yaml"}:
        emit_structured(
            {
                "profile": prof.name,
                "cleared_local": True,
                "revoked_remote": revoked_remote,
                "warning": remote_warning,
            },
            output_format=ctx.output_format,
        )
        return

    if remote_warning:
        click.echo(f"Warning: {remote_warning}", err=True)
    if not ctx.quiet:
        if revoked_remote:
            click.echo(f"Revoked server token and logged out of profile '{prof.name}'.")
        else:
            click.echo(f"Cleared local credentials for profile '{prof.name}'.")


@click.command("whoami")
@pass_ctx
def whoami_cmd(ctx: CLIContext) -> None:
    """Show the current authenticated identity, groups, and effective RBAC bindings."""
    client = ctx.get_client()
    data = ctx.call(client.whoami)
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return

    click.echo(f"Subject:      {data.get('subject_id')} ({data.get('subject_type')})")
    click.echo(f"Display Name: {data.get('display_name')}")
    click.echo(f"Auth Method:  {data.get('auth_method')}")
    if data.get("token_prefix"):
        click.echo(f"Token Prefix: {data.get('token_prefix')}")
    groups = data.get("groups") or []
    click.echo(f"Groups:       {', '.join(groups) if groups else '(none)'}")

    bindings = data.get("effective_bindings") or []
    if bindings:
        click.echo("")
        rows = [
            [
                b.get("binding_name"),
                b.get("role_name"),
                b.get("role_scope"),
                b.get("scope_path") or "/",
                ", ".join(b.get("matched_via") or []),
            ]
            for b in bindings
        ]
        print_table(["Binding", "Role", "Scope", "Path", "Matched Via"], rows)


@click.group("config")
def config_group() -> None:
    """Manage CLI profiles and connection settings."""


@config_group.command("show")
@click.option("--profile", "profile_name", default=None, help="Profile to inspect.")
@pass_ctx
def config_show(ctx: CLIContext, profile_name: str | None) -> None:
    """Show effective configuration for the active or selected profile."""
    prof = ctx.resolve_profile(profile_override=profile_name)
    data = {
        "profile": prof.name,
        "url": prof.url,
        "cwd": prof.cwd,
        "authenticated": bool(prof.token),
        "ca_file": prof.ca_file,
        "verify_tls": prof.verify_tls,
        "allow_insecure_http": prof.allow_insecure_http,
        "use_keyring": prof.use_keyring,
        "subject_id": prof.subject_id,
        "pat_id": prof.pat_id,
        "pat_name": prof.pat_name,
        "expires_at": prof.expires_at,
        "config_file": str(ctx.store.config_file),
        "credentials_file": str(ctx.store.credentials_file),
    }
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    rows = [[k, "" if v is None else str(v)] for k, v in data.items()]
    print_table(["Setting", "Value"], rows)


@config_group.command("list-profiles")
@pass_ctx
def config_list_profiles(ctx: CLIContext) -> None:
    """List saved CLI profiles."""
    try:
        active, profiles = ctx.store.list_profiles()
    except ConfigError as exc:
        raise click.ClickException(str(exc)) from exc

    items = [
        {
            "name": name,
            "active": name == active,
            "url": p.url,
            "subject_id": p.subject_id or "",
            "authenticated": bool(p.token),
            "storage": "keyring" if p.use_keyring else "file",
        }
        for name, p in profiles.items()
    ]
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured({"active_profile": active, "profiles": items}, output_format=ctx.output_format)
        return
    rows = [
        ["*" if item["active"] else "", item["name"], item["url"], item["subject_id"], "yes" if item["authenticated"] else "no"]
        for item in items
    ]
    print_table(["Active", "Profile", "URL", "Subject", "Auth"], rows, empty_message="No profiles configured.")


@config_group.command("use-profile")
@click.argument("profile_name")
@pass_ctx
def config_use_profile(ctx: CLIContext, profile_name: str) -> None:
    """Switch the default active profile."""
    try:
        ctx.store.set_active_profile(profile_name)
    except ConfigError as exc:
        raise click.ClickException(str(exc)) from exc
    if not ctx.quiet:
        click.echo(f"Active profile set to '{profile_name}'.")


@config_group.command("set")
@click.option("--profile", "profile_name", default=None, help="Profile to update.")
@click.option("--url", "server_url", default=None, help="Server URL.")
@click.option("--ca-file", default=None, help="Custom CA bundle path (pass empty string to clear).")
@click.option("--verify-tls/--no-verify-tls", default=None, help="Enable or disable TLS certificate verification.")
@click.option(
    "--allow-insecure-http/--no-allow-insecure-http",
    default=None,
    help="Allow http:// URLs for local development.",
)
@pass_ctx
def config_set(
    ctx: CLIContext,
    profile_name: str | None,
    server_url: str | None,
    ca_file: str | None,
    verify_tls: bool | None,
    allow_insecure_http: bool | None,
) -> None:
    """Update connection settings on a profile."""
    prof = ctx.resolve_profile(profile_override=profile_name)
    if allow_insecure_http is not None:
        prof.allow_insecure_http = allow_insecure_http
    if server_url is not None:
        try:
            prof.url = validate_server_url(server_url, allow_insecure_http=prof.allow_insecure_http)
        except ConfigError as exc:
            raise click.ClickException(str(exc)) from exc
    if ca_file is not None:
        prof.ca_file = ca_file.strip() or None
    if verify_tls is not None:
        prof.verify_tls = verify_tls
    try:
        ctx.store.save_profile(prof, set_active=False)
    except ConfigError as exc:
        raise click.ClickException(str(exc)) from exc
    if not ctx.quiet:
        click.echo(f"Updated profile '{prof.name}'.")


@click.command("completion")
@click.argument("shell", type=click.Choice(["bash", "zsh", "fish"], case_sensitive=False))
@click.pass_context
def completion_cmd(click_ctx: click.Context, shell: str) -> None:
    """Print shell completion script for bash, zsh, or fish."""
    from click.shell_completion import get_completion_class

    shell_name = shell.lower()
    comp_cls = get_completion_class(shell_name)
    if comp_cls is None:
        raise click.ClickException(f"Unsupported shell: {shell_name}")
    root_cmd = click_ctx.find_root().command
    prog = os.path.basename(sys.argv[0]) if sys.argv else "corvus"
    if prog not in {"corvus", "corvus-cli"}:
        prog = "corvus"
    comp = comp_cls(root_cmd, {}, prog, f"_{prog.upper().replace('-', '_')}_COMPLETE")
    click.echo(comp.source())
