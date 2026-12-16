"""Standalone 'corvus-maintain' CLI entry point with minimal per-command environment requirements."""
from __future__ import annotations

import os

import click

from corvus.audit.logger import configure_logging
from corvus.maintain.cli import build_maintain_commands


@click.group(
    name="corvus-maintain",
    help=(
        "Corvus Server Maintenance, KEK Lifecycle, Backup, Restore, and Disaster Recovery CLI. "
        "Runs without booting Flask so Day-2 jobs (migrate, seed, backup, audit-prune) never need "
        "CORVUS_MASTER_KEY and air-gapped key recovery works with zero CORVUS_* environment variables."
    ),
)
def cli() -> None:
    configure_logging(os.environ.get("CORVUS_LOG_LEVEL", "WARNING"))


for _cmd in build_maintain_commands(cfg=None):
    cli.add_command(_cmd)


def main() -> None:
    cli()


if __name__ == "__main__":
    main()
