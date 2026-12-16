"""Administrative command group ('corvus adm') for RBAC, identity, schemas, audit, YAML, and platform settings."""

from __future__ import annotations

import click

from corvus_cli.commands.access import (
    binding_group,
    group_group,
    ma_group,
    role_group,
)
from corvus_cli.commands.platform import (
    audit_group,
    secret_type_group,
    settings_group,
    yaml_group,
)


@click.group("adm")
def adm_group() -> None:
    """Administrative commands for RBAC, machine accounts, secret types, audit, YAML, and settings."""


adm_group.add_command(group_group)
adm_group.add_command(role_group)
adm_group.add_command(binding_group)
adm_group.add_command(ma_group)
adm_group.add_command(ma_group, name="ma")
adm_group.add_command(secret_type_group)
adm_group.add_command(secret_type_group, name="st")
adm_group.add_command(audit_group)
adm_group.add_command(yaml_group)
adm_group.add_command(settings_group)
