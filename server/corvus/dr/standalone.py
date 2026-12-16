"""Standalone 'corvus-dr' CLI entry point with minimal per-command environment requirements."""
from __future__ import annotations

import os

import click

from corvus.audit.logger import configure_logging
from corvus.dr.cli import build_dr_commands


@click.group(
    name="corvus-dr",
    help=(
        "Corvus Backup, Restore, Offline Key Escrow, and Disaster Recovery CLI. "
        "Runs without Flask runtime secrets so backup pods never mount CORVUS_MASTER_KEY "
        "and offline key recovery works with zero CORVUS_* environment variables."
    ),
)
def cli() -> None:
    configure_logging(os.environ.get("CORVUS_LOG_LEVEL", "WARNING"))


for _cmd in build_dr_commands(cfg=None):
    cli.add_command(_cmd)


def main() -> None:
    cli()


if __name__ == "__main__":
    main()
