"""Root Click application entrypoint for corvus / corvus-cli."""

from __future__ import annotations

import click

from corvus_cli import __version__
from corvus_cli.commands import CLIContext
from corvus_cli.commands.access import token_group
from corvus_cli.commands.adm import adm_group
from corvus_cli.commands.auth import (
    completion_cmd,
    config_group,
    login_cmd,
    logout_cmd,
    whoami_cmd,
)
from corvus_cli.commands.secrets import (
    cp_shortcut,
    create_shortcut,
    edit_shortcut,
    get_shortcut,
    mv_shortcut,
    rm_shortcut,
    secret_group,
    set_shortcut,
)
from corvus_cli.commands.vault import (
    cd_cmd,
    dir_group,
    expiring_cmd,
    ls_cmd,
    mkdir_cmd,
    pwd_cmd,
    search_cmd,
    trash_group,
    tree_cmd,
)


_HELP_SECTIONS: list[tuple[str, list[str]]] = [
    ("Navigation", ["pwd", "cd", "ls", "tree", "search", "expiring"]),
    ("Secrets & Vault", ["get", "set", "create", "edit", "cp", "mv", "rm", "mkdir", "secret", "dir", "trash"]),
    ("Account & CLI", ["login", "logout", "whoami", "token", "config", "completion"]),
    ("Administration", ["adm"]),
]


class SectionedGroup(click.Group):
    """Click Group that renders commands under logical help sections."""

    def format_commands(self, ctx: click.Context, formatter: click.HelpFormatter) -> None:
        commands = {name: self.get_command(ctx, name) for name in self.list_commands(ctx)}
        seen: set[str] = set()
        limit = formatter.width - 6 - max((len(n) for n in commands), default=0)

        for title, names in _HELP_SECTIONS:
            rows: list[tuple[str, str]] = []
            for name in names:
                cmd = commands.get(name)
                if cmd is None or cmd.hidden:
                    continue
                seen.add(name)
                rows.append((name, cmd.get_short_help_str(limit=limit)))
            if rows:
                with formatter.section(title):
                    formatter.write_dl(rows)

        other_rows: list[tuple[str, str]] = []
        for name, cmd in sorted(commands.items()):
            if name in seen or cmd is None or cmd.hidden:
                continue
            other_rows.append((name, cmd.get_short_help_str(limit=limit)))
        if other_rows:
            with formatter.section("Other Commands"):
                formatter.write_dl(other_rows)


@click.group(cls=SectionedGroup, context_settings={"help_option_names": ["-h", "--help"]})
@click.option("--profile", default=None, help="Configuration profile name (overrides CORVUS_PROFILE).")
@click.option("--url", default=None, help="Corvus server base URL (overrides CORVUS_URL).")
@click.option("--ca-file", default=None, help="Custom CA bundle path (overrides CORVUS_CA_FILE).")
@click.option("--insecure-skip-tls-verify", is_flag=True, help="Disable TLS certificate verification.")
@click.option("--allow-insecure-http", is_flag=True, help="Allow plain http:// URLs (for local development only).")
@click.option(
    "-o",
    "--output",
    "output_format",
    type=click.Choice(["table", "json", "yaml", "raw"], case_sensitive=False),
    default="table",
    show_default=True,
    help="Output format.",
)
@click.option("--no-color", is_flag=True, help="Disable colored terminal output.")
@click.option("-q", "--quiet", is_flag=True, help="Suppress informational messages.")
@click.version_option(version=__version__, prog_name="corvus-cli")
@click.pass_context
def cli(
    click_ctx: click.Context,
    profile: str | None,
    url: str | None,
    ca_file: str | None,
    insecure_skip_tls_verify: bool,
    allow_insecure_http: bool,
    output_format: str,
    no_color: bool,
    quiet: bool,
) -> None:
    """Corvus CLI for navigating vaults and managing secrets."""
    if no_color:
        click_ctx.color = False
    click_ctx.obj = CLIContext(
        profile_name=profile,
        url=url,
        ca_file=ca_file,
        verify_tls=False if insecure_skip_tls_verify else None,
        allow_insecure_http=True if allow_insecure_http else None,
        output_format=output_format.lower(),
        no_color=no_color,
        quiet=quiet,
    )


# Navigation
cli.add_command(pwd_cmd)
cli.add_command(cd_cmd)
cli.add_command(ls_cmd)
cli.add_command(tree_cmd)
cli.add_command(search_cmd)
cli.add_command(expiring_cmd)

# Secrets & Vault
cli.add_command(get_shortcut)
cli.add_command(set_shortcut)
cli.add_command(create_shortcut)
cli.add_command(edit_shortcut)
cli.add_command(cp_shortcut)
cli.add_command(mv_shortcut)
cli.add_command(rm_shortcut)
cli.add_command(mkdir_cmd)
cli.add_command(secret_group)
cli.add_command(dir_group)
cli.add_command(trash_group)

# Account & CLI
cli.add_command(login_cmd)
cli.add_command(logout_cmd)
cli.add_command(whoami_cmd)
cli.add_command(token_group)
cli.add_command(config_group)
cli.add_command(completion_cmd)

# Administration
cli.add_command(adm_group)


if __name__ == "__main__":
    cli()
