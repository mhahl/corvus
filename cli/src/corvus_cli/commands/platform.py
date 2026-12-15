"""Platform commands: secret types, audit log, declarative YAML, and platform settings."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import click

from corvus_cli.commands import CLIContext, load_structured_file, pass_ctx, read_text_source
from corvus_cli.output import emit_structured, print_table


# --- Secret Types ---


@click.group("secret-type")
def secret_type_group() -> None:
    """Manage SecretType schemas."""


@secret_type_group.command("list")
@pass_ctx
def st_list(ctx: CLIContext) -> None:
    """List available SecretTypes."""
    client = ctx.get_client()
    data = ctx.call(client.list_secret_types)
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    types = data.get("secret_types") or []
    rows = [
        [t.get("name"), t.get("display_name"), "built-in" if t.get("is_builtin") else "custom", t.get("id")]
        for t in types
    ]
    print_table(["Name", "Display Name", "Origin", "ID"], rows, empty_message="No secret types found.")


@secret_type_group.command("get")
@click.argument("id_or_name")
@pass_ctx
def st_get(ctx: CLIContext, id_or_name: str) -> None:
    """Inspect a SecretType by name or UUID."""
    client = ctx.get_client()
    data = ctx.call(lambda: client.get_secret_type(id_or_name))
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    click.echo(f"Name:         {data.get('name')} ({data.get('id')})")
    click.echo(f"Display Name: {data.get('display_name')}")
    click.echo(f"Built-in:     {data.get('is_builtin')}")
    click.echo(f"Description:  {data.get('description') or ''}")
    spec = data.get("schema_spec") or {}
    inputs = spec.get("inputs") or {}
    fields = inputs.get("fields") or []
    required = set(inputs.get("required") or [])
    rows = [
        [
            f.get("id"),
            f.get("type") or "",
            "yes" if f.get("id") in required else "no",
            "yes" if f.get("secret") else "no",
            f.get("label") or "",
        ]
        for f in fields
    ]
    print_table(["Field", "Type", "Required", "Secret", "Label"], rows, empty_message="Dynamic key-value schema.")


@secret_type_group.command("create")
@click.option("-f", "--file", "spec_file", default=None, help="JSON/YAML file with full SecretType body (or '-').")
@click.option("--name", default=None, help="SecretType slug name.")
@click.option("--display-name", default=None, help="Human-friendly display name.")
@click.option("--description", default="", help="Description.")
@click.option("--schema-file", default=None, help="JSON/YAML file containing schema_spec or inputs.")
@pass_ctx
def st_create(
    ctx: CLIContext,
    spec_file: str | None,
    name: str | None,
    display_name: str | None,
    description: str,
    schema_file: str | None,
) -> None:
    """Create a custom SecretType."""
    body: dict[str, Any] = {}
    if spec_file:
        loaded = load_structured_file(spec_file)
        if not isinstance(loaded, dict):
            raise click.ClickException("SecretType file must contain a JSON/YAML object")
        body.update(loaded)
    if name:
        body["name"] = name
    if display_name:
        body["display_name"] = display_name
    if description:
        body["description"] = description
    if schema_file:
        loaded_schema = load_structured_file(schema_file)
        if not isinstance(loaded_schema, dict):
            raise click.ClickException("Schema file must contain a JSON/YAML object")
        body["schema_spec"] = loaded_schema

    client = ctx.get_client()
    data = ctx.call(lambda: client.create_secret_type(body))
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    st = data.get("secret_type") or {}
    if not ctx.quiet:
        click.echo(f"Created SecretType {st.get('name')} ({st.get('id')}).")


@secret_type_group.command("update")
@click.argument("type_id")
@click.option("--display-name", default=None, help="Updated display name.")
@click.option("--description", default=None, help="Updated description.")
@click.option("--schema-file", default=None, help="JSON/YAML file with updated schema_spec.")
@pass_ctx
def st_update(
    ctx: CLIContext,
    type_id: str,
    display_name: str | None,
    description: str | None,
    schema_file: str | None,
) -> None:
    """Update a custom SecretType by UUID."""
    body: dict[str, Any] = {}
    if display_name is not None:
        body["display_name"] = display_name
    if description is not None:
        body["description"] = description
    if schema_file is not None:
        loaded_schema = load_structured_file(schema_file)
        if not isinstance(loaded_schema, dict):
            raise click.ClickException("Schema file must contain a JSON/YAML object")
        body["schema_spec"] = loaded_schema
    if not body:
        raise click.ClickException("Specify --display-name, --description, or --schema-file")
    client = ctx.get_client()
    data = ctx.call(lambda: client.update_secret_type(type_id, body))
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    st = data.get("secret_type") or {}
    if not ctx.quiet:
        click.echo(f"Updated SecretType {st.get('name')} ({st.get('id')}).")


@secret_type_group.command("delete")
@click.argument("type_id")
@click.option("-y", "--yes", is_flag=True, help="Skip confirmation prompt.")
@pass_ctx
def st_delete(ctx: CLIContext, type_id: str, yes: bool) -> None:
    """Delete an unused custom SecretType by UUID."""
    if not yes:
        click.confirm(f"Delete SecretType '{type_id}'?", abort=True)
    client = ctx.get_client()
    data = ctx.call(lambda: client.delete_secret_type(type_id))
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    if not ctx.quiet:
        click.echo(f"Deleted SecretType {data.get('name')} ({data.get('id')}).")


# --- Audit Log ---


@click.group("audit")
def audit_group() -> None:
    """Query and export audit log records."""


@audit_group.command("list")
@click.option("--action", default=None, help="Filter by action (e.g. read, create, reveal_secret).")
@click.option("--actor", default=None, help="Filter by actor ID.")
@click.option("--status", default=None, help="Filter by status (success, denied, error).")
@click.option("--path", "path_q", default=None, help="Filter by resource path substring.")
@click.option("--from", "date_from", default=None, help="Start date/timestamp (ISO-8601).")
@click.option("--to", "date_to", default=None, help="End date/timestamp (ISO-8601).")
@click.option("--page", type=int, default=1, show_default=True)
@click.option("--per-page", type=int, default=50, show_default=True)
@pass_ctx
def audit_list(
    ctx: CLIContext,
    action: str | None,
    actor: str | None,
    status: str | None,
    path_q: str | None,
    date_from: str | None,
    date_to: str | None,
    page: int,
    per_page: int,
) -> None:
    """List audit log events."""
    params = {
        "action": action,
        "actor": actor,
        "status": status,
        "path": path_q,
        "date_from": date_from,
        "date_to": date_to,
        "page": page,
        "per_page": per_page,
    }
    client = ctx.get_client()
    data = ctx.call(lambda: client.list_audit(params))
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    items = data.get("items") or []
    rows = [
        [
            i.get("id"),
            i.get("timestamp") or "",
            f"{i.get('actor_type')}:{i.get('actor_id')}",
            i.get("action"),
            i.get("resource_type"),
            i.get("resource_path") or "",
            i.get("status"),
        ]
        for i in items
    ]
    print_table(["ID", "Timestamp", "Actor", "Action", "Resource", "Path", "Status"], rows, empty_message="No audit events found.")


@audit_group.command("export")
@click.option("--format", "export_fmt", type=click.Choice(["csv", "json"]), default="csv", show_default=True)
@click.option("--out", "out_file", default=None, help="Write output to a file instead of stdout.")
@click.option("--action", default=None)
@click.option("--actor", default=None)
@click.option("--status", default=None)
@click.option("--path", "path_q", default=None)
@click.option("--from", "date_from", default=None)
@click.option("--to", "date_to", default=None)
@click.option("--per-page", type=int, default=500, show_default=True)
@pass_ctx
def audit_export(
    ctx: CLIContext,
    export_fmt: str,
    out_file: str | None,
    action: str | None,
    actor: str | None,
    status: str | None,
    path_q: str | None,
    date_from: str | None,
    date_to: str | None,
    per_page: int,
) -> None:
    """Export audit log records as CSV or JSON."""
    params = {
        "action": action,
        "actor": actor,
        "status": status,
        "path": path_q,
        "date_from": date_from,
        "date_to": date_to,
        "per_page": per_page,
    }
    client = ctx.get_client()
    if export_fmt == "csv":
        content = ctx.call(lambda: client.export_audit_csv(params))
        if out_file:
            Path(out_file).write_text(content, encoding="utf-8")
            if not ctx.quiet:
                click.echo(f"Exported audit CSV to {out_file}.")
        else:
            click.echo(content, nl=False)
        return

    data = ctx.call(lambda: client.list_audit(params))
    if out_file:
        import json

        Path(out_file).write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        if not ctx.quiet:
            click.echo(f"Exported audit JSON to {out_file}.")
    else:
        emit_structured(data, output_format="json")


# --- Declarative Platform YAML ---


@click.group("yaml")
def yaml_group() -> None:
    """Export and apply Corvus declarative configuration YAML."""


@yaml_group.command("export")
@click.option("--out", "out_file", default=None, help="Write exported YAML to a file instead of stdout.")
@pass_ctx
def yaml_export(ctx: CLIContext, out_file: str | None) -> None:
    """Export platform configuration (roles, bindings, secret types) as YAML."""
    client = ctx.get_client()
    exported = ctx.call(client.export_yaml)
    if out_file:
        Path(out_file).write_text(exported, encoding="utf-8")
        if not ctx.quiet:
            click.echo(f"Exported configuration YAML to {out_file}.")
        return
    click.echo(exported, nl=False)


@yaml_group.command("apply")
@click.option("-f", "--file", "file_path", required=True, help="YAML manifest file path (or '-' for stdin).")
@click.option("--dry-run", is_flag=True, help="Preview changes without persisting them.")
@pass_ctx
def yaml_apply(ctx: CLIContext, file_path: str, dry_run: bool) -> None:
    """Apply declarative Corvus YAML manifests."""
    yaml_text = read_text_source(file_path)
    client = ctx.get_client()
    data = ctx.call(lambda: client.apply_yaml(yaml_text, dry_run=dry_run))
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    results = data.get("results") or []
    rows = [[r.get("kind"), r.get("name"), r.get("action"), "yes" if r.get("dry_run") else "no"] for r in results]
    print_table(["Kind", "Name", "Action", "Dry Run"], rows, empty_message="No documents processed.")


# --- Platform Settings ---


@click.group("settings")
def settings_group() -> None:
    """Inspect and update runtime platform settings."""


@settings_group.command("get")
@pass_ctx
def settings_get(ctx: CLIContext) -> None:
    """Show current runtime platform settings."""
    client = ctx.get_client()
    data = ctx.call(client.get_platform_settings)
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    settings = data.get("settings") or data
    rows = [[k, "" if v is None else str(v)] for k, v in settings.items()]
    print_table(["Setting", "Value"], rows)


@settings_group.command("set")
@click.option("--app-name", default=None, help="Application name displayed in the UI.")
@click.option("--reveal-timeout", type=int, default=None, help="Secret reveal auto-hide timeout in seconds.")
@click.option("--expiry-warning-days", type=int, default=None, help="Days before expiry to flag secrets as expiring soon.")
@click.option("--eso-audit-dedupe", type=int, default=None, help="MachineAccount read audit dedupe window in seconds.")
@click.option("--sign-out-url", default=None, help="Custom sign-out URL (pass empty string to clear).")
@click.option("--env-banner-text", default=None, help="Environment classification banner text (empty string hides banner).")
@click.option("--env-banner-bg", default=None, help="Environment banner background color (#RRGGBB).")
@click.option("--env-banner-fg", default=None, help="Environment banner text color (#RRGGBB).")
@click.option("--pat-max-ttl-days", type=int, default=None, help="Maximum PAT lifetime in days.")
@click.option("--audit-retention-days", type=int, default=None, help="Audit log retention in days (0 keeps forever).")
@pass_ctx
def settings_set(
    ctx: CLIContext,
    app_name: str | None,
    reveal_timeout: int | None,
    expiry_warning_days: int | None,
    eso_audit_dedupe: int | None,
    sign_out_url: str | None,
    env_banner_text: str | None,
    env_banner_bg: str | None,
    env_banner_fg: str | None,
    pat_max_ttl_days: int | None,
    audit_retention_days: int | None,
) -> None:
    """Update one or more runtime platform settings."""
    body: dict[str, Any] = {}
    if app_name is not None:
        body["app_name"] = app_name
    if reveal_timeout is not None:
        body["reveal_timeout_seconds"] = reveal_timeout
    if expiry_warning_days is not None:
        body["expiry_warning_days"] = expiry_warning_days
    if eso_audit_dedupe is not None:
        body["eso_audit_dedupe_seconds"] = eso_audit_dedupe
    if sign_out_url is not None:
        body["sign_out_url"] = sign_out_url
    if env_banner_text is not None:
        body["env_banner_text"] = env_banner_text
    if env_banner_bg is not None:
        body["env_banner_bg"] = env_banner_bg
    if env_banner_fg is not None:
        body["env_banner_fg"] = env_banner_fg
    if pat_max_ttl_days is not None:
        body["pat_max_ttl_days"] = pat_max_ttl_days
    if audit_retention_days is not None:
        body["audit_retention_days"] = audit_retention_days

    if not body:
        raise click.ClickException("Specify at least one setting option to update")

    client = ctx.get_client()
    data = ctx.call(lambda: client.update_platform_settings(body))
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    if not ctx.quiet:
        click.echo("Updated platform settings.")


@settings_group.command("reset")
@click.option("-y", "--yes", is_flag=True, help="Skip confirmation prompt.")
@pass_ctx
def settings_reset(ctx: CLIContext, yes: bool) -> None:
    """Reset runtime platform settings back to environment defaults."""
    if not yes:
        click.confirm("Reset all runtime platform settings to defaults?", abort=True)
    client = ctx.get_client()
    data = ctx.call(client.reset_platform_settings)
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    if not ctx.quiet:
        click.echo("Reset platform settings to defaults.")
