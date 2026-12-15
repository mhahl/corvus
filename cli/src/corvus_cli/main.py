"""Root Click application entrypoint for corvus / corvus-cli."""

from __future__ import annotations

import click

from corvus_cli import __version__
from corvus_cli.commands import CLIContext
from corvus_cli.commands.access import (
    binding_group,
    group_group,
    ma_group,
    role_group,
    token_group,
)
from corvus_cli.commands.auth import (
    completion_cmd,
    config_group,
    login_cmd,
    logout_cmd,
    whoami_cmd,
)
from corvus_cli.commands.platform import (
    audit_group,
    secret_type_group,
    settings_group,
    yaml_group,
)
from corvus_cli.commands.secrets import (
    get_shortcut,
    ls_shortcut,
    secret_group,
    set_shortcut,
)
from corvus_cli.commands.vault import (
    dir_group,
    expiring_cmd,
    search_cmd,
    trash_group,
    tree_cmd,
)


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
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
    """Corvus CLI for managing secrets, directories, RBAC, and platform settings."""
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


# Auth & profile commands
cli.add_command(login_cmd)
cli.add_command(logout_cmd)
cli.add_command(whoami_cmd)
cli.add_command(config_group)
cli.add_command(completion_cmd)

# Top-level ergonomic shortcuts
cli.add_command(ls_shortcut)
cli.add_command(get_shortcut)
cli.add_command(set_shortcut)
cli.add_command(search_cmd)
cli.add_command(tree_cmd)
cli.add_command(expiring_cmd)

# Structured vault subgroups
cli.add_command(secret_group)
cli.add_command(dir_group)
cli.add_command(trash_group)

# Access & identity subgroups (with concise aliases)
cli.add_command(group_group)
cli.add_command(role_group)
cli.add_command(binding_group)
cli.add_command(ma_group)
cli.add_command(ma_group, name="ma")
cli.add_command(token_group)

# Platform subgroups (with concise alias)
cli.add_command(secret_type_group)
cli.add_command(secret_type_group, name="st")
cli.add_command(audit_group)
cli.add_command(yaml_group)
cli.add_command(settings_group)


if __name__ == "__main__":
    cli()
