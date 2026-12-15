"""Vault browsing, search, expiry, directory, and trash commands."""

from __future__ import annotations

from typing import Any

import click

from corvus_cli.commands import CLIContext, pass_ctx
from corvus_cli.output import emit_structured, print_table


def _render_tree_lines(nodes: list[dict[str, Any]], prefix: str = "") -> list[str]:
    lines: list[str] = []
    for idx, node in enumerate(nodes):
        is_last = idx == len(nodes) - 1
        branch = "`-- " if is_last else "|-- "
        name = str(node.get("name") or "")
        ntype = str(node.get("node_type") or "")
        suffix = "/" if ntype == "directory" else ""
        lines.append(f"{prefix}{branch}{name}{suffix}")
        children = node.get("children") or []
        if children:
            child_prefix = prefix + ("    " if is_last else "|   ")
            lines.extend(_render_tree_lines(children, child_prefix))
    return lines


@click.command("tree")
@pass_ctx
def tree_cmd(ctx: CLIContext) -> None:
    """Display the accessible directory and secret hierarchy."""
    client = ctx.get_client()
    data = ctx.call(client.tree)
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    items = data.get("items") or []
    if not items:
        click.echo("Vault is empty or no items accessible.")
        return
    click.echo("/")
    for line in _render_tree_lines(items):
        click.echo(line)


@click.command("search")
@click.argument("query")
@click.option("--limit", type=int, default=20, show_default=True, help="Maximum number of results.")
@pass_ctx
def search_cmd(ctx: CLIContext, query: str, limit: int) -> None:
    """Search accessible secrets and directories."""
    client = ctx.get_client()
    data = ctx.call(lambda: client.search(query, limit=limit))
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    results = data.get("results") or data.get("items") or []
    rows = [
        [
            r.get("kind") or r.get("node_type") or "",
            r.get("path") or r.get("full_path") or r.get("name") or "",
            r.get("secret_type") or "",
            r.get("id") or "",
        ]
        for r in results
    ]
    print_table(["Kind", "Path", "Type", "ID"], rows, empty_message="No matching items found.")


@click.command("expiring")
@click.option(
    "--window",
    type=click.Choice(["all", "expired", "7", "30", "90"]),
    default="all",
    show_default=True,
    help="Filter secrets by expiry window in days or expired only.",
)
@pass_ctx
def expiring_cmd(ctx: CLIContext, window: str) -> None:
    """List secrets that are expired or nearing expiration."""
    client = ctx.get_client()
    data = ctx.call(lambda: client.expiring(window=window))
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    secrets = data.get("secrets") or []
    rows = [
        [
            s.get("path"),
            s.get("secret_type"),
            s.get("expiry_status") or "",
            s.get("expires_at") or "",
            s.get("days_remaining") if s.get("days_remaining") is not None else "",
        ]
        for s in secrets
    ]
    print_table(["Path", "Type", "Status", "Expires At", "Days Left"], rows, empty_message="No expiring secrets found.")


@click.group("dir")
def dir_group() -> None:
    """Manage vault directories."""


@dir_group.command("list")
@click.option("--prefix", default=None, help="Filter directories under this path prefix.")
@pass_ctx
def dir_list(ctx: CLIContext, prefix: str | None) -> None:
    """List accessible directories."""
    client = ctx.get_client()
    data = ctx.call(lambda: client.list_directories(prefix=prefix))
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    dirs = data.get("directories") or []
    rows = [[d.get("path"), d.get("id"), d.get("created_at") or ""] for d in dirs]
    print_table(["Path", "ID", "Created At"], rows, empty_message="No directories found.")


@dir_group.command("get")
@click.argument("target")
@pass_ctx
def dir_get(ctx: CLIContext, target: str) -> None:
    """Show directory details and its direct children (by path or UUID)."""
    client = ctx.get_client()
    data = ctx.call(lambda: client.get_directory(target))
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    click.echo(f"Directory: {data.get('path')} ({data.get('id')})")
    children = data.get("children") or []
    rows = [
        [
            c.get("node_type") or ("secret" if "secret_type" in c else "directory"),
            c.get("path") or c.get("name"),
            c.get("secret_type") or "",
            c.get("id"),
        ]
        for c in children
    ]
    print_table(["Kind", "Path", "Type", "ID"], rows, empty_message="Directory is empty.")


@dir_group.command("create")
@click.argument("path")
@click.option("--parents/--no-parents", default=True, show_default=True, help="Create missing parent directories.")
@pass_ctx
def dir_create(ctx: CLIContext, path: str, parents: bool) -> None:
    """Create a vault directory."""
    client = ctx.get_client()
    data = ctx.call(lambda: client.create_directory(path, create_parents=parents))
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    directory = data.get("directory") or {}
    if not ctx.quiet:
        verb = "Created" if data.get("created", True) else "Verified"
        click.echo(f"{verb} directory {directory.get('path')} ({directory.get('id')}).")


@dir_group.command("move")
@click.argument("target")
@click.option("--to", "parent_path", default=None, help="Destination parent directory path.")
@click.option("--name", "new_name", default=None, help="New directory name.")
@click.option("--root", "move_to_root", is_flag=True, help="Move directory to vault root '/'.")
@click.option("--create-parents", is_flag=True, help="Create destination parent directories if missing.")
@pass_ctx
def dir_move(
    ctx: CLIContext,
    target: str,
    parent_path: str | None,
    new_name: str | None,
    move_to_root: bool,
    create_parents: bool,
) -> None:
    """Rename or move a directory."""
    body: dict[str, Any] = {}
    if new_name is not None:
        body["name"] = new_name
    if move_to_root:
        body["move_to_root"] = True
    elif parent_path is not None:
        body["parent_path"] = parent_path
        if create_parents:
            body["create_parents"] = True
    if not body:
        raise click.ClickException("Specify at least one of --to, --name, or --root")

    client = ctx.get_client()
    data = ctx.call(lambda: client.update_directory(target, body))
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    directory = data.get("directory") or {}
    if not ctx.quiet:
        click.echo(f"Moved directory to {directory.get('path')}.")


@dir_group.command("delete")
@click.argument("target")
@click.option("-r", "--recursive", is_flag=True, help="Soft-delete directory and all descendants.")
@click.option("-y", "--yes", is_flag=True, help="Skip confirmation prompt.")
@pass_ctx
def dir_delete(ctx: CLIContext, target: str, recursive: bool, yes: bool) -> None:
    """Soft-delete a directory into Trash."""
    if not yes:
        click.confirm(f"Move directory '{target}' to Trash?", abort=True)
    client = ctx.get_client()
    data = ctx.call(lambda: client.delete_directory(target, recursive=recursive))
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    if not ctx.quiet:
        click.echo(f"Moved directory {data.get('path')} to Trash ({data.get('deleted_count', 1)} item(s)).")


@click.group("trash")
def trash_group() -> None:
    """Inspect, restore, and permanently purge soft-deleted items."""


@trash_group.command("list")
@pass_ctx
def trash_list(ctx: CLIContext) -> None:
    """List soft-deleted directories and secrets."""
    client = ctx.get_client()
    data = ctx.call(client.list_trash)
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    items = data.get("items") or []
    rows = [[i.get("node_type"), i.get("path"), i.get("deleted_by") or "", i.get("deleted_at") or "", i.get("id")] for i in items]
    print_table(["Kind", "Path", "Deleted By", "Deleted At", "ID"], rows, empty_message="Trash is empty.")


@trash_group.command("restore")
@click.argument("node_id")
@pass_ctx
def trash_restore(ctx: CLIContext, node_id: str) -> None:
    """Restore a soft-deleted item from Trash by UUID."""
    client = ctx.get_client()
    data = ctx.call(lambda: client.restore_trash(node_id))
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    if not ctx.quiet:
        click.echo(f"Restored {data.get('path')} ({data.get('count', 1)} item(s)).")


@trash_group.command("purge")
@click.argument("node_id")
@click.option("-y", "--yes", is_flag=True, help="Skip confirmation prompt.")
@pass_ctx
def trash_purge(ctx: CLIContext, node_id: str, yes: bool) -> None:
    """Permanently purge a single item from Trash."""
    if not yes:
        click.confirm(f"Permanently purge '{node_id}' from Trash? This cannot be undone.", abort=True)
    client = ctx.get_client()
    data = ctx.call(lambda: client.purge_trash_item(node_id))
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    if not ctx.quiet:
        click.echo(f"Permanently purged {data.get('path')}.")


@trash_group.command("empty")
@click.option("-y", "--yes", is_flag=True, help="Skip confirmation prompt.")
@pass_ctx
def trash_empty(ctx: CLIContext, yes: bool) -> None:
    """Permanently purge all items in Trash."""
    if not yes:
        click.confirm("Permanently purge ALL items in Trash? This cannot be undone.", abort=True)
    client = ctx.get_client()
    data = ctx.call(client.empty_trash)
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    if not ctx.quiet:
        click.echo(f"Permanently purged {data.get('purged_count', 0)} item(s) from Trash.")
