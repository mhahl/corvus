"""Secret CRUD, reveal/copy, secure $EDITOR edit, versions, diff, metadata, expiry, YAML, and POSIX shortcuts."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile
from typing import Any

import click

from corvus_cli.client import CorvusCLIError, is_uuid
from corvus_cli.commands import (
    CLIContext,
    load_structured_file,
    parse_file_fields,
    parse_key_value_pairs,
    pass_ctx,
    read_text_source,
    split_parent_and_name,
)
from corvus_cli.output import copy_to_clipboard, emit_structured, print_table


def _collect_secret_payload(
    *,
    fields: tuple[str, ...],
    files: tuple[str, ...],
    stdin_fields: tuple[str, ...],
    prompt_fields: tuple[str, ...],
    json_file: str | None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {}
    if json_file:
        loaded = load_structured_file(json_file)
        if not isinstance(loaded, dict):
            raise click.ClickException(f"Expected a JSON/YAML object in '{json_file}'")
        payload.update(loaded)
    payload.update(parse_key_value_pairs(fields, flag_name="--field"))
    payload.update(parse_file_fields(files))
    if len(stdin_fields) > 1:
        raise click.ClickException("Specify --stdin-field at most once per command")
    for key in stdin_fields:
        payload[key.strip()] = sys.stdin.read().rstrip("\r\n")
    for key in prompt_fields:
        clean_key = key.strip()
        payload[clean_key] = click.prompt(f"Value for {clean_key}", hide_input=True)
    return payload


def _emit_secret_list(ctx: CLIContext, data: dict[str, Any]) -> None:
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    secrets = data.get("secrets") or []
    rows = [
        [
            s.get("path"),
            s.get("secret_type"),
            f"v{s.get('current_version', 1)}",
            s.get("expiry_status") or "",
            ",".join(f"{k}={v}" for k, v in sorted((s.get("labels") or {}).items())),
            s.get("id"),
        ]
        for s in secrets
    ]
    print_table(["Path", "Type", "Version", "Expiry", "Labels", "ID"], rows, empty_message="No secrets found.")


def _do_secret_get(
    ctx: CLIContext,
    *,
    target: str,
    reveal: bool,
    field_name: str | None,
    raw: bool,
    version: int | None,
    copy_clip: bool,
    clear_after: int,
) -> None:
    resolved = ctx.resolve_target(target)
    client = ctx.get_client()

    if field_name:
        data = ctx.call(lambda: client.get_secret_value(resolved, version=version, field=field_name))
        val = data.get("value")
        val_str = "" if val is None else str(val)
        if copy_clip:
            tool = copy_to_clipboard(val_str, clear_after_seconds=clear_after)
            if not ctx.quiet:
                extra = f" (clears in {clear_after}s)" if clear_after > 0 else ""
                click.echo(f"Copied field '{field_name}' from {data.get('path')} using {tool}{extra}.")
            return
        if raw or ctx.output_format == "raw":
            click.echo(val_str, nl=not raw)
            return
        if ctx.output_format in {"json", "yaml"}:
            emit_structured(data, output_format=ctx.output_format)
            return
        click.echo(val_str)
        return

    if reveal or copy_clip or version is not None:
        data = ctx.call(lambda: client.get_secret_value(resolved, version=version))
        payload = data.get("data") or {}
        if copy_clip:
            serialized = json.dumps(payload, indent=2)
            tool = copy_to_clipboard(serialized, clear_after_seconds=clear_after)
            if not ctx.quiet:
                extra = f" (clears in {clear_after}s)" if clear_after > 0 else ""
                click.echo(f"Copied JSON payload from {data.get('path')} using {tool}{extra}.")
            return
        if raw or ctx.output_format == "raw":
            emit_structured(payload, output_format="raw")
            return
        if ctx.output_format in {"json", "yaml"}:
            emit_structured(data, output_format=ctx.output_format)
            return
        click.echo(f"Path:    {data.get('path')}")
        click.echo(f"Type:    {data.get('secret_type')}")
        click.echo(f"Version: v{data.get('version')}")
        click.echo("")
        rows = [[k, "" if v is None else str(v)] for k, v in payload.items()]
        print_table(["Field", "Value"], rows, empty_message="Secret has no fields.")
        return

    # Default safe mode: metadata only (never decrypts values)
    meta = ctx.call(lambda: client.get_secret(resolved))
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(meta, output_format=ctx.output_format)
        return

    click.echo(f"ID:      {meta.get('id')}")
    click.echo(f"Path:    {meta.get('path')}")
    click.echo(f"Type:    {meta.get('secret_type')}")
    click.echo(f"Version: v{meta.get('current_version', 1)}")
    if meta.get("expires_at"):
        click.echo(f"Expires: {meta.get('expires_at')} ({meta.get('expiry_status')})")
    labels = meta.get("labels") or {}
    if labels:
        click.echo("Labels:  " + ", ".join(f"{k}={v}" for k, v in sorted(labels.items())))
    fields_meta = meta.get("fields") or []
    if fields_meta:
        click.echo("")
        rows = [
            [
                f.get("id"),
                f.get("type") or "",
                "secret" if f.get("secret") else "plain",
                "[REDACTED]" if f.get("secret") else "(use --reveal)",
            ]
            for f in fields_meta
        ]
        print_table(["Field", "Type", "Visibility", "Value"], rows)
    else:
        click.echo("Hint: pass --reveal or --field <name> to read secret values.")


def _do_secret_create(
    ctx: CLIContext,
    *,
    path: str,
    secret_type: str,
    fields: tuple[str, ...],
    files: tuple[str, ...],
    stdin_fields: tuple[str, ...],
    prompt_fields: tuple[str, ...],
    json_file: str | None,
    labels: tuple[str, ...],
    expires: str | None,
    change_note: str | None,
    create_parents: bool,
) -> None:
    resolved_path = ctx.resolve_target(path)
    payload = _collect_secret_payload(
        fields=fields,
        files=files,
        stdin_fields=stdin_fields,
        prompt_fields=prompt_fields,
        json_file=json_file,
    )
    if not payload:
        raise click.ClickException("Provide at least one field via --field, --file, --stdin-field, --prompt-field, or --json-file")

    body: dict[str, Any] = {
        "path": resolved_path,
        "secret_type": secret_type,
        "data": payload,
        "create_parents": create_parents,
    }
    if labels:
        body["labels"] = parse_key_value_pairs(labels, flag_name="--label")
    if expires:
        body["expires_at"] = expires
    if change_note:
        body["change_note"] = change_note

    client = ctx.get_client()
    data = ctx.call(lambda: client.create_secret(body))
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    sec = data.get("secret") or {}
    if not ctx.quiet:
        click.echo(f"Created secret {sec.get('path')} (v{sec.get('current_version', 1)}, {sec.get('id')}).")


def _do_secret_set(
    ctx: CLIContext,
    *,
    target: str,
    secret_type: str | None,
    fields: tuple[str, ...],
    files: tuple[str, ...],
    stdin_fields: tuple[str, ...],
    prompt_fields: tuple[str, ...],
    json_file: str | None,
    labels: tuple[str, ...],
    expires: str | None,
    clear_expiry: bool,
    change_note: str | None,
    create: bool,
    create_parents: bool,
    preserve_blank: bool,
    skip_unchanged: bool,
) -> None:
    resolved = ctx.resolve_target(target)
    payload = _collect_secret_payload(
        fields=fields,
        files=files,
        stdin_fields=stdin_fields,
        prompt_fields=prompt_fields,
        json_file=json_file,
    )
    if not payload:
        raise click.ClickException("Provide at least one field via --field, --file, --stdin-field, --prompt-field, or --json-file")

    body: dict[str, Any] = {
        "data": payload,
        "preserve_blank_secrets": preserve_blank,
    }
    if secret_type:
        body["secret_type"] = secret_type
    if labels:
        body["labels"] = parse_key_value_pairs(labels, flag_name="--label")
    if clear_expiry:
        body["clear_expiry"] = True
    elif expires is not None:
        body["expires_at"] = expires
    if change_note:
        body["change_note"] = change_note

    client = ctx.get_client()
    data = ctx.call(
        lambda: client.put_secret(
            resolved,
            body,
            create=create,
            create_parents=create_parents,
            skip_unchanged=skip_unchanged,
        )
    )
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    sec = data.get("secret") or {}
    if not ctx.quiet:
        if data.get("unchanged"):
            click.echo(f"Secret {sec.get('path')} is already up to date (v{sec.get('current_version', 1)}).")
        elif data.get("created"):
            click.echo(f"Created secret {sec.get('path')} (v{sec.get('current_version', 1)}).")
        else:
            click.echo(f"Updated secret {sec.get('path')} to v{sec.get('current_version', 1)}.")


def _do_secret_edit(ctx: CLIContext, *, target: str, dry_run: bool, change_note: str | None) -> None:
    resolved = ctx.resolve_target(target)
    client = ctx.get_client()
    original_yaml = ctx.call(lambda: client.get_secret_yaml(resolved, unredact=True))

    editor = os.environ.get("VISUAL") or os.environ.get("EDITOR") or "vi"
    editor_cmd = shlex.split(editor)
    tmp_dir = tempfile.mkdtemp(prefix="corvus-edit-")
    os.chmod(tmp_dir, 0o700)
    tmp_file = Path(tmp_dir) / "secret.yaml"
    try:
        fd = os.open(tmp_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(original_yaml)
        proc = subprocess.run([*editor_cmd, str(tmp_file)], check=False)
        if proc.returncode != 0:
            raise click.ClickException(f"Editor exited with status {proc.returncode}; aborted without saving.")
        edited_yaml = tmp_file.read_text(encoding="utf-8")
    finally:
        try:
            tmp_file.unlink(missing_ok=True)
        except OSError:
            pass
        shutil.rmtree(tmp_dir, ignore_errors=True)

    if edited_yaml == original_yaml:
        if not ctx.quiet:
            click.echo("No changes made.")
        return

    res = ctx.call(lambda: client.apply_secret_yaml(resolved, edited_yaml, dry_run=dry_run, change_note=change_note))
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(res, output_format=ctx.output_format)
        return
    if not ctx.quiet:
        if dry_run:
            click.echo(f"Dry run OK for {res.get('path')} (has_changes={res.get('has_changes')}).")
        elif res.get("has_changes"):
            click.echo(f"Saved changes to {res.get('path')} (version v{res.get('new_version')}).")
        else:
            click.echo(f"No effective changes detected for {res.get('path')}.")


@click.group("secret")
def secret_group() -> None:
    """Create, read, update, duplicate, edit, and manage secrets."""


@secret_group.command("list")
@click.option("--prefix", default=None, help="Filter secrets under this directory path prefix.")
@click.option("--type", "secret_type", default=None, help="Filter by secret type name.")
@click.option("--selector", default=None, help="Filter by label selector (e.g. env=prod,tier=db).")
@click.option("--limit", type=int, default=100, show_default=True, help="Maximum secrets to return.")
@click.option("--offset", type=int, default=0, show_default=True, help="Pagination offset.")
@pass_ctx
def secret_list(
    ctx: CLIContext,
    prefix: str | None,
    secret_type: str | None,
    selector: str | None,
    limit: int,
    offset: int,
) -> None:
    """List accessible secrets."""
    resolved_prefix = ctx.resolve_target(prefix) if prefix else None
    if resolved_prefix == "/":
        resolved_prefix = None
    client = ctx.get_client()
    data = ctx.call(
        lambda: client.list_secrets(
            prefix=resolved_prefix,
            secret_type=secret_type,
            selector=selector,
            limit=limit,
            offset=offset,
        )
    )
    _emit_secret_list(ctx, data)


@secret_group.command("get")
@click.argument("target")
@click.option("--reveal", is_flag=True, help="Decrypt and print secret field values.")
@click.option("--field", "field_name", default=None, help="Decrypt and return a single field value.")
@click.option("--raw", is_flag=True, help="Print raw value without trailing formatting.")
@click.option("--version", type=int, default=None, help="Inspect a specific secret version.")
@click.option("--copy", "copy_clip", is_flag=True, help="Copy secret value directly to clipboard.")
@click.option("--clear-after", type=int, default=45, show_default=True, help="Seconds before clearing clipboard (0 disables).")
@pass_ctx
def secret_get(
    ctx: CLIContext,
    target: str,
    reveal: bool,
    field_name: str | None,
    raw: bool,
    version: int | None,
    copy_clip: bool,
    clear_after: int,
) -> None:
    """Read secret metadata (or decrypted values with --reveal / --field / --copy)."""
    _do_secret_get(
        ctx,
        target=target,
        reveal=reveal,
        field_name=field_name,
        raw=raw,
        version=version,
        copy_clip=copy_clip,
        clear_after=clear_after,
    )


@secret_group.command("create")
@click.argument("path")
@click.option("--type", "secret_type", default="kv", show_default=True, help="SecretType name (e.g. kv, text, account).")
@click.option("-f", "--field", "fields", multiple=True, help="Field value in KEY=VALUE form (repeatable).")
@click.option("--file", "files", multiple=True, help="Read field value from file in KEY=PATH form (repeatable).")
@click.option("--stdin-field", "stdin_fields", multiple=True, help="Read a field value from stdin.")
@click.option("--prompt-field", "prompt_fields", multiple=True, help="Prompt securely for a field value (hidden input).")
@click.option("--json-file", default=None, help="Load data object from a JSON or YAML file (or '-').")
@click.option("--label", "labels", multiple=True, help="Metadata label in KEY=VALUE form (repeatable).")
@click.option("--expires", default=None, help="Expiry timestamp (ISO-8601, e.g. 2027-01-01T00:00:00Z).")
@click.option("--note", "change_note", default=None, help="Change note recorded on version 1.")
@click.option("--create-parents/--no-create-parents", default=True, show_default=True, help="Create missing parent directories.")
@pass_ctx
def secret_create(
    ctx: CLIContext,
    path: str,
    secret_type: str,
    fields: tuple[str, ...],
    files: tuple[str, ...],
    stdin_fields: tuple[str, ...],
    prompt_fields: tuple[str, ...],
    json_file: str | None,
    labels: tuple[str, ...],
    expires: str | None,
    change_note: str | None,
    create_parents: bool,
) -> None:
    """Create a new secret at PATH (relative to current directory or absolute)."""
    _do_secret_create(
        ctx,
        path=path,
        secret_type=secret_type,
        fields=fields,
        files=files,
        stdin_fields=stdin_fields,
        prompt_fields=prompt_fields,
        json_file=json_file,
        labels=labels,
        expires=expires,
        change_note=change_note,
        create_parents=create_parents,
    )


@secret_group.command("set")
@click.argument("target")
@click.option("--type", "secret_type", default=None, help="SecretType name when creating via --create.")
@click.option("-f", "--field", "fields", multiple=True, help="Field value in KEY=VALUE form (repeatable).")
@click.option("--file", "files", multiple=True, help="Read field value from file in KEY=PATH form (repeatable).")
@click.option("--stdin-field", "stdin_fields", multiple=True, help="Read a field value from stdin.")
@click.option("--prompt-field", "prompt_fields", multiple=True, help="Prompt securely for a field value.")
@click.option("--json-file", default=None, help="Load data object from a JSON or YAML file (or '-').")
@click.option("--label", "labels", multiple=True, help="Replace metadata labels with KEY=VALUE pairs.")
@click.option("--expires", default=None, help="Set expiry timestamp (ISO-8601).")
@click.option("--clear-expiry", is_flag=True, help="Remove expiration timestamp.")
@click.option("--note", "change_note", default=None, help="Change note for this version.")
@click.option("--create", is_flag=True, help="Create the secret if it does not exist.")
@click.option("--create-parents", is_flag=True, help="Create missing parent directories when using --create.")
@click.option("--preserve-blank", is_flag=True, help="Keep existing secret field values when blank strings are sent.")
@click.option("--skip-unchanged", is_flag=True, help="Avoid creating a new version if payload is unchanged.")
@pass_ctx
def secret_set(
    ctx: CLIContext,
    target: str,
    secret_type: str | None,
    fields: tuple[str, ...],
    files: tuple[str, ...],
    stdin_fields: tuple[str, ...],
    prompt_fields: tuple[str, ...],
    json_file: str | None,
    labels: tuple[str, ...],
    expires: str | None,
    clear_expiry: bool,
    change_note: str | None,
    create: bool,
    create_parents: bool,
    preserve_blank: bool,
    skip_unchanged: bool,
) -> None:
    """Update (or upsert with --create) a secret by path or UUID."""
    _do_secret_set(
        ctx,
        target=target,
        secret_type=secret_type,
        fields=fields,
        files=files,
        stdin_fields=stdin_fields,
        prompt_fields=prompt_fields,
        json_file=json_file,
        labels=labels,
        expires=expires,
        clear_expiry=clear_expiry,
        change_note=change_note,
        create=create,
        create_parents=create_parents,
        preserve_blank=preserve_blank,
        skip_unchanged=skip_unchanged,
    )


@secret_group.command("edit")
@click.argument("target")
@click.option("--dry-run", is_flag=True, help="Validate changes without saving to the server.")
@click.option("--note", "change_note", default=None, help="Change note recorded on save.")
@pass_ctx
def secret_edit(ctx: CLIContext, target: str, dry_run: bool, change_note: str | None) -> None:
    """Edit a secret interactively in $EDITOR using a 0600 temporary YAML file."""
    _do_secret_edit(ctx, target=target, dry_run=dry_run, change_note=change_note)


@secret_group.command("move")
@click.argument("target")
@click.option("--to", "parent_path", default=None, help="Destination parent directory path.")
@click.option("--name", "new_name", default=None, help="New secret name.")
@click.option("--root", "move_to_root", is_flag=True, help="Move secret to vault root '/'.")
@click.option("--create-parents", is_flag=True, help="Create destination parent directories if missing.")
@pass_ctx
def secret_move(
    ctx: CLIContext,
    target: str,
    parent_path: str | None,
    new_name: str | None,
    move_to_root: bool,
    create_parents: bool,
) -> None:
    """Rename or move a secret."""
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
    data = ctx.call(lambda: client.patch_secret(resolved_target, body))
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    sec = data.get("secret") or {}
    if not ctx.quiet:
        click.echo(f"Moved secret to {sec.get('path')}.")


@secret_group.command("duplicate")
@click.argument("target")
@click.option("--name", "new_name", required=True, help="Name for the duplicated secret.")
@click.option("--to", "dest_parent_path", default=None, help="Destination parent directory path.")
@click.option("--root", "move_to_root", is_flag=True, help="Place duplicate in vault root '/'.")
@click.option("--create-parents", is_flag=True, help="Create destination parent directories if missing.")
@click.option("--note", "change_note", default=None, help="Change note for the duplicate's version 1.")
@pass_ctx
def secret_duplicate(
    ctx: CLIContext,
    target: str,
    new_name: str,
    dest_parent_path: str | None,
    move_to_root: bool,
    create_parents: bool,
    change_note: str | None,
) -> None:
    """Duplicate a secret (values, type, labels, and expiry) to a new name or directory."""
    resolved_target = ctx.resolve_target(target)
    body: dict[str, Any] = {"name": new_name}
    if move_to_root:
        body["move_to_root"] = True
    elif dest_parent_path is not None:
        resolved_dest = ctx.resolve_target(dest_parent_path)
        if resolved_dest == "/":
            body["move_to_root"] = True
        else:
            body["destination_parent_path"] = resolved_dest
            if create_parents:
                body["create_parents"] = True
    if change_note:
        body["change_note"] = change_note

    client = ctx.get_client()
    data = ctx.call(lambda: client.duplicate_secret(resolved_target, body))
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    sec = data.get("secret") or {}
    if not ctx.quiet:
        click.echo(f"Duplicated secret to {sec.get('path')} ({sec.get('id')}).")


@secret_group.command("delete")
@click.argument("target")
@click.option("-y", "--yes", is_flag=True, help="Skip confirmation prompt.")
@pass_ctx
def secret_delete(ctx: CLIContext, target: str, yes: bool) -> None:
    """Soft-delete a secret into Trash."""
    resolved = ctx.resolve_target(target)
    if not yes:
        click.confirm(f"Move secret '{resolved}' to Trash?", abort=True)
    client = ctx.get_client()
    data = ctx.call(lambda: client.delete_secret(resolved))
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    if not ctx.quiet:
        click.echo(f"Moved secret {data.get('path')} to Trash.")


@secret_group.command("metadata")
@click.argument("target")
@click.option("--set", "set_pairs", multiple=True, help="Set label in KEY=VALUE form (repeatable).")
@click.option("--unset", "unset_keys", multiple=True, help="Remove label key (repeatable).")
@click.option("--replace", is_flag=True, help="Replace all labels instead of merging with existing labels.")
@pass_ctx
def secret_metadata(
    ctx: CLIContext,
    target: str,
    set_pairs: tuple[str, ...],
    unset_keys: tuple[str, ...],
    replace: bool,
) -> None:
    """Update custom metadata labels on a secret without creating a new secret version."""
    if not set_pairs and not unset_keys and not replace:
        raise click.ClickException("Specify --set, --unset, or --replace")

    resolved = ctx.resolve_target(target)
    client = ctx.get_client()
    if replace:
        labels = parse_key_value_pairs(set_pairs, flag_name="--set")
    else:
        meta = ctx.call(lambda: client.get_secret(resolved))
        labels = dict(meta.get("labels") or {})
        labels.update(parse_key_value_pairs(set_pairs, flag_name="--set"))
        for key in unset_keys:
            labels.pop(key.strip(), None)

    data = ctx.call(lambda: client.update_secret_metadata(resolved, {"labels": labels}, merge=False))
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    if not ctx.quiet:
        click.echo(f"Updated labels on {data.get('path')}: {data.get('labels')}")


@secret_group.command("expiry")
@click.argument("target")
@click.option("--set", "expires_at", default=None, help="Set expiration timestamp (ISO-8601).")
@click.option("--now", "expire_now", is_flag=True, help="Set expiration timestamp to the current UTC time (expire immediately).")
@click.option("--clear", "clear_exp", is_flag=True, help="Clear expiration timestamp.")
@pass_ctx
def secret_expiry(ctx: CLIContext, target: str, expires_at: str | None, expire_now: bool, clear_exp: bool) -> None:
    """Set, expire immediately, or clear a secret's expiration timestamp."""
    selected = int(bool(expires_at)) + int(expire_now) + int(clear_exp)
    if selected != 1:
        raise click.ClickException("Specify exactly one of --set <ISO8601>, --now, or --clear")
    resolved = ctx.resolve_target(target)
    client = ctx.get_client()
    if clear_exp:
        eff_expires_at: str | None = None
    elif expire_now:
        eff_expires_at = datetime.now(timezone.utc).isoformat()
    else:
        eff_expires_at = expires_at
    body = {"expires_at": eff_expires_at}
    data = ctx.call(lambda: client.update_secret_expiry(resolved, body))
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    if not ctx.quiet:
        if clear_exp:
            click.echo(f"Cleared expiration on {data.get('path')}.")
        else:
            click.echo(f"Set expiration on {data.get('path')} to {data.get('expires_at')} ({data.get('expiry_status')}).")


@secret_group.command("versions")
@click.argument("target")
@pass_ctx
def secret_versions(ctx: CLIContext, target: str) -> None:
    """List version history for a secret."""
    resolved = ctx.resolve_target(target)
    client = ctx.get_client()
    data = ctx.call(lambda: client.list_secret_versions(resolved))
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    versions = data.get("versions") or []
    rows = [
        [
            f"v{v.get('version')}",
            v.get("created_by") or "",
            v.get("created_at") or "",
            v.get("change_note") or "",
        ]
        for v in versions
    ]
    print_table(["Version", "Author", "Created At", "Change Note"], rows, empty_message="No versions found.")


@secret_group.command("diff")
@click.argument("target")
@click.argument("version", type=int)
@click.option("--against", "target_version", type=int, default=None, help="Target version to diff against (defaults to current).")
@click.option("--reveal", is_flag=True, help="Reveal plaintext secret field values in the diff.")
@pass_ctx
def secret_diff(ctx: CLIContext, target: str, version: int, target_version: int | None, reveal: bool) -> None:
    """Compare two versions of a secret."""
    resolved = ctx.resolve_target(target)
    client = ctx.get_client()
    data = ctx.call(lambda: client.diff_secret_versions(resolved, version, target_version=target_version, reveal=reveal))
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    src_v = (data.get("source_version") or {}).get("version")
    dst_v = (data.get("target_version") or {}).get("version")
    click.echo(f"Diff {data.get('path')}: v{src_v} -> v{dst_v} ({data.get('changed_count', 0)} changed)")
    rows = [
        [
            r.get("field") or r.get("key") or "",
            r.get("status") or "",
            "" if r.get("old_value") is None else str(r.get("old_value")),
            "" if r.get("new_value") is None else str(r.get("new_value")),
        ]
        for r in (data.get("rows") or [])
    ]
    print_table(["Field", "Status", f"v{src_v}", f"v{dst_v}"], rows, empty_message="No differences.")


@secret_group.command("restore")
@click.argument("target")
@click.argument("version", type=int)
@click.option("--note", "change_note", default=None, help="Optional change note for the restored version.")
@pass_ctx
def secret_restore(ctx: CLIContext, target: str, version: int, change_note: str | None) -> None:
    """Restore an older version of a secret as a new latest version."""
    resolved = ctx.resolve_target(target)
    client = ctx.get_client()
    data = ctx.call(lambda: client.restore_secret_version(resolved, version, change_note=change_note))
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    ver = data.get("version") or {}
    if not ctx.quiet:
        click.echo(f"Restored v{version} as new version v{ver.get('version')}.")


@secret_group.group("yaml")
def secret_yaml_group() -> None:
    """Export or apply single-secret YAML documents."""


@secret_yaml_group.command("get")
@click.argument("target")
@click.option("--unredact", is_flag=True, help="Include decrypted secret field values in the YAML output.")
@pass_ctx
def secret_yaml_get(ctx: CLIContext, target: str, unredact: bool) -> None:
    """Export a secret as YAML (redacted by default)."""
    resolved = ctx.resolve_target(target)
    client = ctx.get_client()
    text = ctx.call(lambda: client.get_secret_yaml(resolved, unredact=unredact))
    click.echo(text, nl=False)


@secret_yaml_group.command("apply")
@click.argument("target")
@click.option("-f", "--file", "file_path", required=True, help="YAML file path (or '-' for stdin).")
@click.option("--dry-run", is_flag=True, help="Validate without persisting changes.")
@click.option("--note", "change_note", default=None, help="Change note recorded if changes are applied.")
@pass_ctx
def secret_yaml_apply(ctx: CLIContext, target: str, file_path: str, dry_run: bool, change_note: str | None) -> None:
    """Apply a single-secret YAML document to TARGET."""
    resolved = ctx.resolve_target(target)
    yaml_text = read_text_source(file_path)
    client = ctx.get_client()
    res = ctx.call(lambda: client.apply_secret_yaml(resolved, yaml_text, dry_run=dry_run, change_note=change_note))
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(res, output_format=ctx.output_format)
        return
    if not ctx.quiet:
        mode = "Dry run" if dry_run else "Applied"
        click.echo(f"{mode} for {res.get('path')} (has_changes={res.get('has_changes')}, version=v{res.get('new_version')}).")


# --- Top-level ergonomic POSIX / secret shortcuts ---


@click.command("get")
@click.argument("target")
@click.option("--reveal", is_flag=True, help="Decrypt and print secret field values.")
@click.option("--field", "field_name", default=None, help="Decrypt and return a single field value.")
@click.option("--raw", is_flag=True, help="Print raw value without trailing formatting.")
@click.option("--version", type=int, default=None, help="Inspect a specific secret version.")
@click.option("--copy", "copy_clip", is_flag=True, help="Copy secret value directly to clipboard.")
@click.option("--clear-after", type=int, default=45, show_default=True, help="Seconds before clearing clipboard (0 disables).")
@pass_ctx
def get_shortcut(
    ctx: CLIContext,
    target: str,
    reveal: bool,
    field_name: str | None,
    raw: bool,
    version: int | None,
    copy_clip: bool,
    clear_after: int,
) -> None:
    """Read a secret (masked by default; pass --reveal, --field, or --copy)."""
    _do_secret_get(
        ctx,
        target=target,
        reveal=reveal,
        field_name=field_name,
        raw=raw,
        version=version,
        copy_clip=copy_clip,
        clear_after=clear_after,
    )


@click.command("set")
@click.argument("target")
@click.option("--type", "secret_type", default=None, help="SecretType name when creating via --create.")
@click.option("-f", "--field", "fields", multiple=True, help="Field value in KEY=VALUE form (repeatable).")
@click.option("--file", "files", multiple=True, help="Read field value from file in KEY=PATH form (repeatable).")
@click.option("--stdin-field", "stdin_fields", multiple=True, help="Read a field value from stdin.")
@click.option("--prompt-field", "prompt_fields", multiple=True, help="Prompt securely for a field value.")
@click.option("--json-file", default=None, help="Load data object from a JSON or YAML file (or '-').")
@click.option("--label", "labels", multiple=True, help="Replace metadata labels with KEY=VALUE pairs.")
@click.option("--expires", default=None, help="Set expiry timestamp (ISO-8601).")
@click.option("--clear-expiry", is_flag=True, help="Remove expiration timestamp.")
@click.option("--note", "change_note", default=None, help="Change note for this version.")
@click.option("--create", is_flag=True, help="Create the secret if it does not exist.")
@click.option("--create-parents", is_flag=True, help="Create missing parent directories when using --create.")
@click.option("--preserve-blank", is_flag=True, help="Keep existing secret field values when blank strings are sent.")
@click.option("--skip-unchanged", is_flag=True, help="Avoid creating a new version if payload is unchanged.")
@pass_ctx
def set_shortcut(
    ctx: CLIContext,
    target: str,
    secret_type: str | None,
    fields: tuple[str, ...],
    files: tuple[str, ...],
    stdin_fields: tuple[str, ...],
    prompt_fields: tuple[str, ...],
    json_file: str | None,
    labels: tuple[str, ...],
    expires: str | None,
    clear_expiry: bool,
    change_note: str | None,
    create: bool,
    create_parents: bool,
    preserve_blank: bool,
    skip_unchanged: bool,
) -> None:
    """Update (or upsert with --create) a secret."""
    _do_secret_set(
        ctx,
        target=target,
        secret_type=secret_type,
        fields=fields,
        files=files,
        stdin_fields=stdin_fields,
        prompt_fields=prompt_fields,
        json_file=json_file,
        labels=labels,
        expires=expires,
        clear_expiry=clear_expiry,
        change_note=change_note,
        create=create,
        create_parents=create_parents,
        preserve_blank=preserve_blank,
        skip_unchanged=skip_unchanged,
    )


@click.command("create")
@click.argument("path")
@click.option("--type", "secret_type", default="kv", show_default=True, help="SecretType name (e.g. kv, text, account).")
@click.option("-f", "--field", "fields", multiple=True, help="Field value in KEY=VALUE form (repeatable).")
@click.option("--file", "files", multiple=True, help="Read field value from file in KEY=PATH form (repeatable).")
@click.option("--stdin-field", "stdin_fields", multiple=True, help="Read a field value from stdin.")
@click.option("--prompt-field", "prompt_fields", multiple=True, help="Prompt securely for a field value (hidden input).")
@click.option("--json-file", default=None, help="Load data object from a JSON or YAML file (or '-').")
@click.option("--label", "labels", multiple=True, help="Metadata label in KEY=VALUE form (repeatable).")
@click.option("--expires", default=None, help="Expiry timestamp (ISO-8601, e.g. 2027-01-01T00:00:00Z).")
@click.option("--note", "change_note", default=None, help="Change note recorded on version 1.")
@click.option("--create-parents/--no-create-parents", default=True, show_default=True, help="Create missing parent directories.")
@pass_ctx
def create_shortcut(
    ctx: CLIContext,
    path: str,
    secret_type: str,
    fields: tuple[str, ...],
    files: tuple[str, ...],
    stdin_fields: tuple[str, ...],
    prompt_fields: tuple[str, ...],
    json_file: str | None,
    labels: tuple[str, ...],
    expires: str | None,
    change_note: str | None,
    create_parents: bool,
) -> None:
    """Create a new secret (relative to current directory or absolute)."""
    _do_secret_create(
        ctx,
        path=path,
        secret_type=secret_type,
        fields=fields,
        files=files,
        stdin_fields=stdin_fields,
        prompt_fields=prompt_fields,
        json_file=json_file,
        labels=labels,
        expires=expires,
        change_note=change_note,
        create_parents=create_parents,
    )


@click.command("edit")
@click.argument("target")
@click.option("--dry-run", is_flag=True, help="Validate changes without saving to the server.")
@click.option("--note", "change_note", default=None, help="Change note recorded on save.")
@pass_ctx
def edit_shortcut(ctx: CLIContext, target: str, dry_run: bool, change_note: str | None) -> None:
    """Edit a secret interactively in $EDITOR using a 0600 temp file."""
    _do_secret_edit(ctx, target=target, dry_run=dry_run, change_note=change_note)


@click.command("cp")
@click.argument("source")
@click.argument("destination")
@click.option("--create-parents", is_flag=True, help="Create missing destination parent directories.")
@click.option("--note", "change_note", default=None, help="Change note for the duplicated secret.")
@pass_ctx
def cp_shortcut(ctx: CLIContext, source: str, destination: str, create_parents: bool, change_note: str | None) -> None:
    """Duplicate a secret to a new name or directory."""
    resolved_src = ctx.resolve_target(source)
    raw_dest = destination.strip()
    resolved_dest = ctx.resolve_target(raw_dest)
    client = ctx.get_client()

    if raw_dest.endswith("/") or resolved_dest == "/" or raw_dest in {".", ".."}:
        if is_uuid(resolved_src):
            src_meta = ctx.call(lambda: client.get_secret(resolved_src))
            leaf = str(src_meta.get("name") or str(src_meta.get("path") or "").rsplit("/", 1)[-1])
        else:
            _, leaf = split_parent_and_name(resolved_src)
        dest_parent = resolved_dest
        new_name = leaf
    else:
        dest_parent, new_name = split_parent_and_name(resolved_dest)

    body: dict[str, Any] = {"name": new_name}
    if dest_parent == "/":
        body["move_to_root"] = True
    else:
        body["destination_parent_path"] = dest_parent
        if create_parents:
            body["create_parents"] = True
    if change_note:
        body["change_note"] = change_note

    data = ctx.call(lambda: client.duplicate_secret(resolved_src, body))
    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    sec = data.get("secret") or {}
    if not ctx.quiet:
        click.echo(f"Copied to {sec.get('path')} ({sec.get('id')}).")


@click.command("mv")
@click.argument("source")
@click.argument("destination")
@click.option("--create-parents", is_flag=True, help="Create missing destination parent directories.")
@pass_ctx
def mv_shortcut(ctx: CLIContext, source: str, destination: str, create_parents: bool) -> None:
    """Move or rename a secret or directory."""
    resolved_src = ctx.resolve_target(source)
    raw_dest = destination.strip()
    resolved_dest = ctx.resolve_target(raw_dest)
    client = ctx.get_client()

    body: dict[str, Any] = {}
    if raw_dest.endswith("/") or resolved_dest == "/" or raw_dest in {".", ".."}:
        if resolved_dest == "/":
            body["move_to_root"] = True
        else:
            body["parent_path"] = resolved_dest
            if create_parents:
                body["create_parents"] = True
    else:
        dest_parent, new_name = split_parent_and_name(resolved_dest)
        body["name"] = new_name
        if dest_parent == "/":
            body["move_to_root"] = True
        else:
            body["parent_path"] = dest_parent
            if create_parents:
                body["create_parents"] = True

    try:
        data = client.patch_secret(resolved_src, body)
        moved_path = (data.get("secret") or {}).get("path")
    except CorvusCLIError as exc:
        if exc.status_code == 404:
            data = ctx.call(lambda: client.update_directory(resolved_src, body))
            moved_path = (data.get("directory") or {}).get("path")
        else:
            raise click.ClickException(str(exc)) from exc

    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    if not ctx.quiet:
        click.echo(f"Moved to {moved_path}.")


@click.command("rm")
@click.argument("target")
@click.option("-r", "--recursive", is_flag=True, help="Soft-delete a directory and its descendants.")
@click.option("-y", "--yes", is_flag=True, help="Skip confirmation prompt.")
@pass_ctx
def rm_shortcut(ctx: CLIContext, target: str, recursive: bool, yes: bool) -> None:
    """Soft-delete a secret (or directory with -r) into Trash."""
    resolved = ctx.resolve_target(target)
    if not yes:
        kind = "directory" if recursive else "item"
        click.confirm(f"Move {kind} '{resolved}' to Trash?", abort=True)

    client = ctx.get_client()
    if recursive:
        data = ctx.call(lambda: client.delete_directory(resolved, recursive=True))
    else:
        try:
            data = client.delete_secret(resolved)
        except CorvusCLIError as exc:
            if exc.status_code == 404:
                data = ctx.call(lambda: client.delete_directory(resolved, recursive=False))
            else:
                raise click.ClickException(str(exc)) from exc

    if ctx.output_format in {"json", "yaml", "raw"}:
        emit_structured(data, output_format=ctx.output_format)
        return
    if not ctx.quiet:
        click.echo(f"Moved {data.get('path')} to Trash.")
