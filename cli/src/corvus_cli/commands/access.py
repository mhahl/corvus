"""Access and identity commands: groups, roles, role bindings, machine accounts, and PATs."""

from __future__ import annotations

from typing import Any

import click

from corvus_cli.commands import CLIContext, load_structured_file, pass_ctx
from corvus_cli.output import emit_structured, print_table


def _parse_subjects(items: tuple[str, ...]) -> list[dict[str, str]]:
    subjects: list[dict[str, str]] = []
    for raw in items:
        if ":" not in raw:
            raise click.ClickException(f"Invalid --subject '{raw}': expected KIND:NAME (e.g. Group:admins, User:alice)")
        kind, name = raw.split(":", 1)
        kind = kind.strip()
        name = name.strip()
        if not kind or not name:
            raise click.ClickException(f"Invalid --subject '{raw}': kind and name are required")
        subjects.append({"kind": kind, "name": name})
    return subjects


# --- Groups ---


@click.group("group")
def group_group() -> None:
    """Inspect synced OIDC groups and memberships."""


@group_group.command("list")
@pass_ctx
def group_list(ctx: CLIContext) -> None:
    """List OIDC groups seen by Corvus."""
    client = ctx.get_client()
    data = ctx.call(client.list_groups)
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    groups = data.get("groups") or []
    rows = [[g.get("name"), len(g.get("members") or []), g.get("last_seen_at") or ""] for g in groups]
    print_table(["Group", "Members", "Last Seen"], rows, empty_message="No groups recorded.")


# --- Roles ---


@click.group("role")
def role_group() -> None:
    """Manage RBAC roles."""


@role_group.command("list")
@pass_ctx
def role_list(ctx: CLIContext) -> None:
    """List RBAC roles."""
    client = ctx.get_client()
    data = ctx.call(client.list_roles)
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    roles = data.get("roles") or []
    rows = [
        [r.get("name"), r.get("scope"), "built-in" if r.get("is_builtin") else "custom", len(r.get("rules") or []), r.get("id")]
        for r in roles
    ]
    print_table(["Name", "Scope", "Origin", "Rules", "ID"], rows, empty_message="No roles found.")


@role_group.command("get")
@click.argument("role_id")
@pass_ctx
def role_get(ctx: CLIContext, role_id: str) -> None:
    """Show details and rules for a role by UUID."""
    client = ctx.get_client()
    data = ctx.call(lambda: client.get_role(role_id))
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    click.echo(f"Role:        {data.get('name')} ({data.get('id')})")
    click.echo(f"Scope:       {data.get('scope')}")
    click.echo(f"Built-in:    {data.get('is_builtin')}")
    click.echo(f"Description: {data.get('description') or ''}")
    rows = [[", ".join(r.get("resources") or []), ", ".join(r.get("verbs") or [])] for r in (data.get("rules") or [])]
    print_table(["Resources", "Verbs"], rows)


@role_group.command("create")
@click.option("--name", required=True, help="Role name.")
@click.option("--scope", type=click.Choice(["directory", "global"]), default="directory", show_default=True)
@click.option("--description", default="", help="Role description.")
@click.option("--rules-file", required=True, help="JSON or YAML file containing rules list (or '-').")
@pass_ctx
def role_create(ctx: CLIContext, name: str, scope: str, description: str, rules_file: str) -> None:
    """Create a custom RBAC role."""
    rules = load_structured_file(rules_file)
    if isinstance(rules, dict) and "rules" in rules:
        rules = rules["rules"]
    if not isinstance(rules, list):
        raise click.ClickException("Rules file must contain a list of rule objects")
    client = ctx.get_client()
    data = ctx.call(lambda: client.create_role({"name": name, "scope": scope, "description": description, "rules": rules}))
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    role = data.get("role") or {}
    if not ctx.quiet:
        click.echo(f"Saved role {role.get('name')} ({role.get('id')}).")


@role_group.command("update")
@click.argument("role_id")
@click.option("--scope", type=click.Choice(["directory", "global"]), default=None)
@click.option("--description", default=None)
@click.option("--rules-file", default=None, help="JSON or YAML file containing updated rules list (or '-').")
@pass_ctx
def role_update(ctx: CLIContext, role_id: str, scope: str | None, description: str | None, rules_file: str | None) -> None:
    """Update a custom RBAC role by UUID."""
    body: dict[str, Any] = {}
    if scope is not None:
        body["scope"] = scope
    if description is not None:
        body["description"] = description
    if rules_file is not None:
        rules = load_structured_file(rules_file)
        if isinstance(rules, dict) and "rules" in rules:
            rules = rules["rules"]
        if not isinstance(rules, list):
            raise click.ClickException("Rules file must contain a list of rule objects")
        body["rules"] = rules
    if not body:
        raise click.ClickException("Provide at least one of --scope, --description, or --rules-file")
    client = ctx.get_client()
    data = ctx.call(lambda: client.update_role(role_id, body))
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    role = data.get("role") or {}
    if not ctx.quiet:
        click.echo(f"Updated role {role.get('name')} ({role.get('id')}).")


@role_group.command("delete")
@click.argument("role_id")
@click.option("-y", "--yes", is_flag=True, help="Skip confirmation prompt.")
@pass_ctx
def role_delete(ctx: CLIContext, role_id: str, yes: bool) -> None:
    """Delete a custom RBAC role by UUID."""
    if not yes:
        click.confirm(f"Delete role '{role_id}'?", abort=True)
    client = ctx.get_client()
    data = ctx.call(lambda: client.delete_role(role_id))
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    if not ctx.quiet:
        click.echo(f"Deleted role {data.get('name')} ({data.get('id')}).")


# --- Role Bindings ---


@click.group("binding")
def binding_group() -> None:
    """Manage RBAC role bindings."""


@binding_group.command("list")
@pass_ctx
def binding_list(ctx: CLIContext) -> None:
    """List RBAC role bindings."""
    client = ctx.get_client()
    data = ctx.call(client.list_bindings)
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    bindings = data.get("role_bindings") or []
    rows = [
        [
            b.get("name"),
            b.get("role_name"),
            b.get("scope_path") or "/",
            ", ".join(f"{s.get('kind')}:{s.get('name')}" for s in (b.get("subjects") or [])),
            b.get("id"),
        ]
        for b in bindings
    ]
    print_table(["Name", "Role", "Scope Path", "Subjects", "ID"], rows, empty_message="No role bindings found.")


@binding_group.command("get")
@click.argument("binding_id")
@pass_ctx
def binding_get(ctx: CLIContext, binding_id: str) -> None:
    """Show a role binding by UUID."""
    client = ctx.get_client()
    data = ctx.call(lambda: client.get_binding(binding_id))
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    click.echo(f"Binding:    {data.get('name')} ({data.get('id')})")
    click.echo(f"Role:       {data.get('role_name')}")
    click.echo(f"Scope Path: {data.get('scope_path') or '/'}")
    subjects = [f"{s.get('kind')}:{s.get('name')}" for s in (data.get("subjects") or [])]
    click.echo(f"Subjects:   {', '.join(subjects)}")


@binding_group.command("create")
@click.option("--name", required=True, help="RoleBinding name.")
@click.option("--role", "role_name", required=True, help="Role name to bind.")
@click.option("--scope-path", default="/", show_default=True, help="Directory scope path ('/' for global/root).")
@click.option("--subject", "subjects", multiple=True, required=True, help="Subject in KIND:NAME form (repeatable).")
@pass_ctx
def binding_create(ctx: CLIContext, name: str, role_name: str, scope_path: str, subjects: tuple[str, ...]) -> None:
    """Create a role binding."""
    parsed_subjects = _parse_subjects(subjects)
    body: dict[str, Any] = {
        "name": name,
        "role_name": role_name,
        "scope_path": scope_path,
        "subjects": parsed_subjects,
    }
    client = ctx.get_client()
    data = ctx.call(lambda: client.create_binding(body))
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    rb = data.get("role_binding") or {}
    if not ctx.quiet:
        click.echo(f"Saved role binding {rb.get('name')} ({rb.get('id')}).")


@binding_group.command("update")
@click.argument("binding_id")
@click.option("--role", "role_name", default=None, help="Updated role name.")
@click.option("--scope-path", default=None, help="Updated directory scope path ('/' for global/root).")
@click.option("--subject", "subjects", multiple=True, help="Replacement subjects in KIND:NAME form (repeatable).")
@pass_ctx
def binding_update(
    ctx: CLIContext,
    binding_id: str,
    role_name: str | None,
    scope_path: str | None,
    subjects: tuple[str, ...],
) -> None:
    """Update a role binding by UUID."""
    body: dict[str, Any] = {}
    if role_name is not None:
        body["role_name"] = role_name
    if scope_path is not None:
        body["scope_path"] = scope_path
    if subjects:
        body["subjects"] = _parse_subjects(subjects)
    if not body:
        raise click.ClickException("Provide at least one of --role, --scope-path, or --subject")
    client = ctx.get_client()
    data = ctx.call(lambda: client.update_binding(binding_id, body))
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    rb = data.get("role_binding") or {}
    if not ctx.quiet:
        click.echo(f"Updated role binding {rb.get('name')} ({rb.get('id')}).")


@binding_group.command("delete")
@click.argument("binding_id")
@click.option("-y", "--yes", is_flag=True, help="Skip confirmation prompt.")
@pass_ctx
def binding_delete(ctx: CLIContext, binding_id: str, yes: bool) -> None:
    """Delete a role binding by UUID."""
    if not yes:
        click.confirm(f"Delete role binding '{binding_id}'?", abort=True)
    client = ctx.get_client()
    data = ctx.call(lambda: client.delete_binding(binding_id))
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    if not ctx.quiet:
        click.echo(f"Deleted role binding {data.get('name')} ({data.get('id')}).")


# --- Machine Accounts ---


@click.group("machine-account")
def ma_group() -> None:
    """Manage MachineAccounts for workloads, ESO, and corvus-agent."""


@ma_group.command("list")
@pass_ctx
def ma_list(ctx: CLIContext) -> None:
    """List MachineAccounts."""
    client = ctx.get_client()
    data = ctx.call(client.list_machine_accounts)
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    accounts = data.get("machine_accounts") or []
    rows = [
        [
            a.get("name"),
            "enabled" if a.get("enabled") else "disabled",
            a.get("token_prefix") or "",
            a.get("expires_at") or "",
            a.get("id"),
        ]
        for a in accounts
    ]
    print_table(["Name", "Status", "Prefix", "Expires At", "ID"], rows, empty_message="No machine accounts found.")


@ma_group.command("get")
@click.argument("ma_id")
@pass_ctx
def ma_get(ctx: CLIContext, ma_id: str) -> None:
    """Inspect a MachineAccount by UUID."""
    client = ctx.get_client()
    data = ctx.call(lambda: client.get_machine_account(ma_id))
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    rows = [[k, "" if v is None else str(v)] for k, v in data.items()]
    print_table(["Field", "Value"], rows)


@ma_group.command("create")
@click.option("--name", required=True, help="MachineAccount name.")
@click.option("--description", default="", help="Description.")
@click.option("--expires-days", type=int, default=None, help="Token expiration in days.")
@click.option("--disabled", is_flag=True, help="Create in disabled state.")
@pass_ctx
def ma_create(ctx: CLIContext, name: str, description: str, expires_days: int | None, disabled: bool) -> None:
    """Create a MachineAccount and print its one-time bearer token."""
    body: dict[str, Any] = {"name": name, "description": description, "enabled": not disabled}
    if expires_days is not None:
        body["expires_days"] = expires_days
    client = ctx.get_client()
    data = ctx.call(lambda: client.create_machine_account(body))
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    ma = data.get("machine_account") or {}
    click.echo(f"Created MachineAccount {ma.get('name')} ({ma.get('id')}).")
    click.echo(f"Token (save now, shown once): {data.get('token')}")


@ma_group.command("update")
@click.argument("ma_id")
@click.option("--description", default=None, help="Updated description.")
@click.option("--enabled/--disabled", default=None, help="Enable or disable the MachineAccount.")
@pass_ctx
def ma_update(ctx: CLIContext, ma_id: str, description: str | None, enabled: bool | None) -> None:
    """Update a MachineAccount's description or status."""
    body: dict[str, Any] = {}
    if description is not None:
        body["description"] = description
    if enabled is not None:
        body["enabled"] = enabled
    if not body:
        raise click.ClickException("Specify --description or --enabled/--disabled")
    client = ctx.get_client()
    data = ctx.call(lambda: client.update_machine_account(ma_id, body))
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    ma = data.get("machine_account") or {}
    if not ctx.quiet:
        click.echo(f"Updated MachineAccount {ma.get('name')} (enabled={ma.get('enabled')}).")


@ma_group.command("enable")
@click.argument("ma_id")
@pass_ctx
def ma_enable(ctx: CLIContext, ma_id: str) -> None:
    """Enable a MachineAccount."""
    client = ctx.get_client()
    data = ctx.call(lambda: client.update_machine_account(ma_id, {"enabled": True}))
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    ma = data.get("machine_account") or {}
    if not ctx.quiet:
        click.echo(f"Enabled MachineAccount {ma.get('name')}.")


@ma_group.command("disable")
@click.argument("ma_id")
@pass_ctx
def ma_disable(ctx: CLIContext, ma_id: str) -> None:
    """Disable a MachineAccount."""
    client = ctx.get_client()
    data = ctx.call(lambda: client.update_machine_account(ma_id, {"enabled": False}))
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    ma = data.get("machine_account") or {}
    if not ctx.quiet:
        click.echo(f"Disabled MachineAccount {ma.get('name')}.")


@ma_group.command("rotate")
@click.argument("ma_id")
@click.option("--expires-days", type=int, default=None, help="New token expiration in days.")
@pass_ctx
def ma_rotate(ctx: CLIContext, ma_id: str, expires_days: int | None) -> None:
    """Rotate a MachineAccount's bearer token."""
    client = ctx.get_client()
    data = ctx.call(lambda: client.rotate_machine_account(ma_id, expires_days=expires_days))
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    ma = data.get("machine_account") or {}
    click.echo(f"Rotated token for MachineAccount {ma.get('name')} ({ma.get('id')}).")
    click.echo(f"New token (save now, shown once): {data.get('token')}")


@ma_group.command("delete")
@click.argument("ma_id")
@click.option("-y", "--yes", is_flag=True, help="Skip confirmation prompt.")
@pass_ctx
def ma_delete(ctx: CLIContext, ma_id: str, yes: bool) -> None:
    """Delete a MachineAccount by UUID."""
    if not yes:
        click.confirm(f"Delete MachineAccount '{ma_id}'?", abort=True)
    client = ctx.get_client()
    data = ctx.call(lambda: client.delete_machine_account(ma_id))
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    if not ctx.quiet:
        click.echo(f"Deleted MachineAccount {data.get('name')} ({data.get('id')}).")


# --- Personal Access Tokens ---


@click.group("token")
def token_group() -> None:
    """Manage Personal Access Tokens (PATs)."""


@token_group.command("list")
@click.option("--include-revoked", is_flag=True, help="Include revoked tokens.")
@pass_ctx
def token_list(ctx: CLIContext, include_revoked: bool) -> None:
    """List your personal access tokens."""
    client = ctx.get_client()
    data = ctx.call(lambda: client.list_tokens(include_revoked=include_revoked))
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    tokens = data.get("tokens") or []
    rows = [
        [
            t.get("name"),
            t.get("token_prefix") or "",
            "revoked" if t.get("revoked_at") else "active",
            t.get("expires_at") or "",
            t.get("id"),
        ]
        for t in tokens
    ]
    print_table(["Name", "Prefix", "Status", "Expires At", "ID"], rows, empty_message="No personal access tokens found.")


@token_group.command("create")
@click.option("--name", required=True, help="Token name.")
@click.option("--description", default="", help="Optional description.")
@click.option("--expires-days", type=int, default=30, show_default=True, help="Token lifetime in days.")
@pass_ctx
def token_create(ctx: CLIContext, name: str, description: str, expires_days: int) -> None:
    """Create a Personal Access Token and display it once."""
    client = ctx.get_client()
    body = {"name": name, "description": description, "expires_days": expires_days}
    data = ctx.call(lambda: client.create_token(body))
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    pat = data.get("personal_access_token") or {}
    click.echo(f"Created token {pat.get('name')} ({pat.get('id')}, expires {pat.get('expires_at')}).")
    click.echo(f"Token (save now, shown once): {data.get('token')}")


@token_group.command("revoke")
@click.argument("pat_id")
@click.option("-y", "--yes", is_flag=True, help="Skip confirmation prompt.")
@pass_ctx
def token_revoke(ctx: CLIContext, pat_id: str, yes: bool) -> None:
    """Revoke a Personal Access Token by UUID."""
    if not yes:
        click.confirm(f"Revoke personal access token '{pat_id}'?", abort=True)
    client = ctx.get_client()
    data = ctx.call(lambda: client.revoke_token(pat_id))
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    pat = data.get("personal_access_token") or {}
    if not ctx.quiet:
        click.echo(f"Revoked token {pat.get('name')} ({pat.get('id')}).")
