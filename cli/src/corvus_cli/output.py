"""Formatting helpers (table, JSON, YAML, raw) and clipboard utilities for corvus-cli."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from typing import Any, Sequence

import click
import yaml


def emit_structured(data: Any, *, output_format: str) -> None:
    if output_format == "json":
        click.echo(json.dumps(data, indent=2, sort_keys=False))
        return
    if output_format == "yaml":
        click.echo(yaml.safe_dump(data, sort_keys=False), nl=False)
        return
    if output_format == "raw":
        if isinstance(data, (dict, list)):
            click.echo(json.dumps(data))
        else:
            click.echo(str(data))
        return
    click.echo(json.dumps(data, indent=2))


def print_table(headers: Sequence[str], rows: Sequence[Sequence[Any]], *, empty_message: str = "No items found.") -> None:
    if not rows:
        click.echo(empty_message)
        return

    str_rows = [["" if cell is None else str(cell) for cell in row] for row in rows]
    widths = [len(h) for h in headers]
    for row in str_rows:
        for i, cell in enumerate(row):
            if i < len(widths):
                widths[i] = max(widths[i], len(cell))

    header_line = "  ".join(h.upper().ljust(widths[i]) for i, h in enumerate(headers))
    sep_line = "  ".join("-" * widths[i] for i in range(len(headers)))
    click.echo(click.style(header_line, bold=True))
    click.echo(sep_line)
    for row in str_rows:
        line = "  ".join(row[i].ljust(widths[i]) if i < len(row) else "" for i in range(len(headers)))
        click.echo(line.rstrip())


def copy_to_clipboard(value: str, *, clear_after_seconds: int = 0) -> str:
    """Copy a secret string to the system clipboard using wl-copy, xclip, or xsel."""
    if os.environ.get("WAYLAND_DISPLAY") and shutil.which("wl-copy"):
        cmd = ["wl-copy"]
        clear_cmd = ["wl-copy", "--clear"]
        tool = "wl-copy"
    elif shutil.which("xclip"):
        cmd = ["xclip", "-selection", "clipboard"]
        clear_cmd = ["xclip", "-selection", "clipboard", "/dev/null"]
        tool = "xclip"
    elif shutil.which("xsel"):
        cmd = ["xsel", "--clipboard", "--input"]
        clear_cmd = ["xsel", "--clipboard", "--clear"]
        tool = "xsel"
    elif shutil.which("wl-copy"):
        cmd = ["wl-copy"]
        clear_cmd = ["wl-copy", "--clear"]
        tool = "wl-copy"
    else:
        raise click.ClickException("No clipboard utility found (install wl-clipboard, xclip, or xsel)")

    proc = subprocess.run(cmd, input=value, text=True, capture_output=True, check=False)
    if proc.returncode != 0:
        raise click.ClickException(f"{tool} failed: {proc.stderr.strip()}")

    if clear_after_seconds > 0:
        # Spawn a detached background helper to clear clipboard after timeout
        clear_str = " ".join(clear_cmd)
        subprocess.Popen(
            ["/bin/sh", "-c", f"sleep {int(clear_after_seconds)} && {clear_str} >/dev/null 2>&1"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    return tool
