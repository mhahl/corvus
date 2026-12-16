"""Vault navigation (pwd, cd, ls, tree, search, expiring), directory, and trash commands."""

from __future__ import annotations

from typing import Any

import click

from corvus_cli.client import CorvusCLIError
from corvus_cli.commands import CLIContext, pass_ctx
from corvus_cli.config import ConfigError, normalize_vault_path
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


def _find_tree_node(nodes: list[dict[str, Any]], target_path: str) -> dict[str, Any] | None:
    for node in nodes:
        if node.get("path") == target_path:
            return node
        found = _find_tree_node(node.get("children") or [], target_path)
        if found is not None:
            return found
    return None


def _format_ls_entries(
    ctx: CLIContext,
    entries: list[dict[str, Any]],
    *,
    target: str,
    long_fmt: bool,
    recursive: bool,
) -> None:
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured({"path": target, "count": len(entries), "items": entries}, output_format=ctx.output_format)
        return

    rows: list[list[Any]] = []
    for item in entries:
        is_dir = (item.get("node_type") == "directory") or ("secret_type" not in item and item.get("node_type") != "secret")
        if recursive:
            name_cell = str(item.get("path") or item.get("name") or "")
        else:
            leaf = str(item.get("name") or str(item.get("path") or "").rsplit("/", 1)[-1])
            name_cell = f"{leaf}/" if is_dir else leaf
        kind_cell = "dir" if is_dir else "secret"
        type_cell = "" if is_dir else str(item.get("secret_type") or "")
        ver_cell = "" if is_dir else (f"v{item.get('current_version')}" if item.get("current_version") is not None else "")
        exp_cell = "" if is_dir else str(item.get("expiry_status") or "")
        if long_fmt:
            labels_cell = "" if is_dir else ",".join(f"{k}={v}" for k, v in sorted((item.get("labels") or {}).items()))
            rows.append([name_cell, kind_cell, type_cell, ver_cell, exp_cell, labels_cell, item.get("id") or ""])
        else:
            rows.append([name_cell, kind_cell, type_cell, ver_cell, exp_cell])

    headers = ["Path" if recursive else "Name", "Kind", "Type", "Version", "Expiry"]
    if long_fmt:
        headers.extend(["Labels", "ID"])
    print_table(headers, rows, empty_message=f"No items in {target}.")


@click.command("pwd")
@pass_ctx
def pwd_cmd(ctx: CLIContext) -> None:
    """Print the current vault working directory."""
    cwd = ctx.get_cwd()
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured({"cwd": cwd} if ctx.output_format != "raw" else cwd, output_format=ctx.output_format)
        return
    click.echo(cwd)


@click.command("cd")
@click.argument("path", required=False, default="/")
@click.option("--no-verify", is_flag=True, help="Skip checking whether the directory exists on the server.")
@pass_ctx
def cd_cmd(ctx: CLIContext, path: str, no_verify: bool) -> None:
    """Change the current vault working directory (supports '..', '../dir', '-', and '/')."""
    prof = ctx.resolve_profile()
    raw = (path or "/").strip()
    if raw == "-":
        target = normalize_vault_path(prof.prev_cwd)
    else:
        target = normalize_vault_path(raw, cwd=prof.cwd)

    if target != "/" and not no_verify:
        client = ctx.get_client(profile=prof)
        ctx.call(lambda: client.get_directory(target))

    try:
        _old, updated = ctx.store.update_cwd(prof.name, target)
    except ConfigError as exc:
        raise click.ClickException(str(exc)) from exc

    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured({"cwd": updated, "profile": prof.name} if ctx.output_format != "raw" else updated, output_format=ctx.output_format)
        return
    if not ctx.quiet:
        click.echo(updated)


@click.command("ls")
@click.argument("path", required=False, default=None)
@click.option("-l", "--long", "long_fmt", is_flag=True, help="Show extended columns (labels and UUID).")
@click.option("-R", "--recursive", is_flag=True, help="List all descendant secrets recursively.")
@click.option("--type", "secret_type", default=None, help="Filter secrets by SecretType name (implies recursive search).")
@click.option("--selector", default=None, help="Filter secrets by label selector (e.g. env=prod; implies recursive search).")
@click.option("--dirs-only", is_flag=True, help="Show only directories.")
@click.option("--secrets-only", is_flag=True, help="Show only secrets.")
@click.option("--limit", type=int, default=100, show_default=True, help="Maximum secrets returned in recursive mode.")
@pass_ctx
def ls_cmd(
    ctx: CLIContext,
    path: str | None,
    long_fmt: bool,
    recursive: bool,
    secret_type: str | None,
    selector: str | None,
    dirs_only: bool,
    secrets_only: bool,
    limit: int,
) -> None:
    """List directories and secrets in the current or specified vault path."""
    if dirs_only and secrets_only:
        raise click.ClickException("Cannot combine --dirs-only and --secrets-only")

    target = ctx.resolve_target(path, default_to_cwd=True)
    client = ctx.get_client()

    if recursive or secret_type or selector:
        if dirs_only:
            data = ctx.call(lambda: client.list_directories(prefix=None if target == "/" else target))
            entries = [
                {**d, "node_type": "directory"}
                for d in (data.get("directories") or [])
                if d.get("path") != target
            ]
            _format_ls_entries(ctx, entries, target=target, long_fmt=long_fmt, recursive=True)
            return
        data = ctx.call(
            lambda: client.list_secrets(
                prefix=None if target == "/" else target,
                secret_type=secret_type,
                selector=selector,
                limit=limit,
            )
        )
        entries = [{**s, "node_type": "secret"} for s in (data.get("secrets") or [])]
        _format_ls_entries(ctx, entries, target=target, long_fmt=long_fmt, recursive=True)
        return

    if target == "/":
        tree_data = ctx.call(client.tree)
        children = list(tree_data.get("items") or [])
    else:
        try:
            dir_data = client.get_directory(target)
            children = list(dir_data.get("children") or [])
        except CorvusCLIError as exc:
            if exc.status_code == 404:
                sec = ctx.call(lambda: client.get_secret(target))
                children = [{**sec, "node_type": "secret"}]
            else:
                raise click.ClickException(str(exc)) from exc

    if dirs_only:
        children = [c for c in children if c.get("node_type") == "directory"]
    elif secrets_only:
        children = [c for c in children if c.get("node_type") == "secret" or "secret_type" in c]

    children.sort(key=lambda c: (0 if c.get("node_type") == "directory" else 1, str(c.get("name") or c.get("path") or "").lower()))
    _format_ls_entries(ctx, children, target=target, long_fmt=long_fmt, recursive=False)


@click.command("tree")
@click.argument("path", required=False, default=None)
@pass_ctx
def tree_cmd(ctx: CLIContext, path: str | None) -> None:
    """Display the accessible directory and secret hierarchy."""
    target = ctx.resolve_target(path, default_to_cwd=True)
    client = ctx.get_client()
    data = ctx.call(client.tree)
    all_items = data.get("items") or []

    if target == "/":
        root_label = "/"
        items = all_items
    else:
        found = _find_tree_node(all_items, target)
        if found is None:
            raise click.ClickException(f"Path '{target}' not found or not accessible")
        root_label = target
        items = found.get("children") or []

    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured({"path": root_label, "items": items}, output_format=ctx.output_format)
        return
    if not items and root_label == "/":
        click.echo("Vault is empty or no items accessible.")
        return
    click.echo(root_label)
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


def _do_dir_create(ctx: CLIContext, path: str, *, parents: bool) -> None:
    resolved = ctx.resolve_target(path)
    client = ctx.get_client()
    data = ctx.call(lambda: client.create_directory(resolved, create_parents=parents))
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    directory = data.get("directory") or {}
    if not ctx.quiet:
        verb = "Created" if data.get("created", True) else "Verified"
        click.echo(f"{verb} directory {directory.get('path')} ({directory.get('id')}).")


@click.command("mkdir")
@click.argument("path")
@click.option("-p", "--parents/--no-parents", default=True, show_default=True, help="Create missing parent directories.")
@pass_ctx
def mkdir_cmd(ctx: CLIContext, path: str, parents: bool) -> None:
    """Create a vault directory (relative to current directory or absolute)."""
    _do_dir_create(ctx, path, parents=parents)


@click.group("dir")
def dir_group() -> None:
    """Manage vault directories."""


@dir_group.command("list")
@click.option("--prefix", default=None, help="Filter directories under this path prefix.")
@pass_ctx
def dir_list(ctx: CLIContext, prefix: str | None) -> None:
    """List accessible directories."""
    resolved_prefix = ctx.resolve_target(prefix) if prefix else None
    client = ctx.get_client()
    data = ctx.call(lambda: client.list_directories(prefix=resolved_prefix))
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    dirs = data.get("directories") or []
    rows = [[d.get("path"), d.get("id"), d.get("created_at") or ""] for d in dirs]
    print_table(["Path", "ID", "Created At"], rows, empty_message="No directories found.")


@dir_group.command("get")
@click.argument("target", required=False, default=None)
@pass_ctx
def dir_get(ctx: CLIContext, target: str | None) -> None:
    """Show directory details and its direct children (by path or UUID)."""
    resolved = ctx.resolve_target(target, default_to_cwd=True)
    client = ctx.get_client()
    data = ctx.call(lambda: client.get_directory(resolved))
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
@click.option("-p", "--parents/--no-parents", default=True, show_default=True, help="Create missing parent directories.")
@pass_ctx
def dir_create(ctx: CLIContext, path: str, parents: bool) -> None:
    """Create a vault directory."""
    _do_dir_create(ctx, path, parents=parents)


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
    resolved_target = ctx.resolve_target(target)
    body: dict[str, Any] = {}
    if new_name is not None:
        body["name"] = new_name
    if move_to_root:
        body["move_to_root"] = True
    elif parent_path is not None:
        resolved_parent = ctx.resolve_target(parent_path)
        if resolved_parent == "/":
            body["move_to_root"] = True
        else:
            body["parent_path"] = resolved_parent
            if create_parents:
                body["create_parents"] = True
    if not body:
        raise click.ClickException("Specify at least one of --to, --name, or --root")

    client = ctx.get_client()
    data = ctx.call(lambda: client.update_directory(resolved_target, body))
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
    resolved = ctx.resolve_target(target)
    if not yes:
        click.confirm(f"Move directory '{resolved}' to Trash?", abort=True)
    client = ctx.get_client()
    data = ctx.call(lambda: client.delete_directory(resolved, recursive=recursive))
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
