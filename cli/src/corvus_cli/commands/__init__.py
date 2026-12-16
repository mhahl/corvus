"""Shared CLI runtime context, input parsers, and error helpers."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path
import sys
from typing import Any, Callable, TypeVar

import click
import yaml

from corvus_cli.client import CorvusAPIClient, CorvusCLIError, is_uuid
from corvus_cli.config import ConfigError, ConfigStore, ProfileConfig, normalize_vault_path

T = TypeVar("T")


@dataclass
class CLIContext:
    store: ConfigStore = field(default_factory=ConfigStore)
    profile_name: str | None = None
    url: str | None = None
    token: str | None = None
    ca_file: str | None = None
    verify_tls: bool | None = None
    allow_insecure_http: bool | None = None
    output_format: str = "table"
    no_color: bool = False
    quiet: bool = False

    def resolve_profile(self, *, profile_override: str | None = None) -> ProfileConfig:
        try:
            return self.store.load_profile(
                profile_override or self.profile_name,
                url_override=self.url,
                token_override=self.token,
                ca_file_override=self.ca_file,
                verify_tls_override=self.verify_tls,
                allow_insecure_http_override=self.allow_insecure_http,
            )
        except ConfigError as exc:
            raise click.ClickException(str(exc)) from exc

    def get_client(
        self,
        *,
        require_token: bool = True,
        profile: ProfileConfig | None = None,
    ) -> CorvusAPIClient:
        prof = profile or self.resolve_profile()
        try:
            return CorvusAPIClient(prof, require_token=require_token)
        except (ConfigError, CorvusCLIError) as exc:
            raise click.ClickException(str(exc)) from exc

    def call(self, fn: Callable[[], T]) -> T:
        try:
            return fn()
        except (CorvusCLIError, ConfigError) as exc:
            raise click.ClickException(str(exc)) from exc

    def get_cwd(self) -> str:
        return self.resolve_profile().cwd

    def resolve_target(self, raw: str | None, *, default_to_cwd: bool = False) -> str:
        cleaned = (raw or "").strip()
        if not cleaned:
            if default_to_cwd:
                return self.get_cwd()
            raise click.ClickException("A secret or directory path is required")
        if is_uuid(cleaned):
            return cleaned
        return normalize_vault_path(cleaned, cwd=self.get_cwd())


def split_parent_and_name(vault_path: str) -> tuple[str, str]:
    clean = normalize_vault_path(vault_path)
    if clean == "/":
        raise click.ClickException("Path cannot be '/'")
    parent, leaf = clean.rsplit("/", 1)
    return (parent or "/"), leaf


pass_ctx = click.make_pass_decorator(CLIContext, ensure=True)


def parse_key_value_pairs(pairs: tuple[str, ...], *, flag_name: str = "--field") -> dict[str, str]:
    out: dict[str, str] = {}
    for item in pairs:
        if "=" not in item:
            raise click.ClickException(f"Invalid {flag_name} '{item}': expected KEY=VALUE")
        key, value = item.split("=", 1)
        key = key.strip()
        if not key:
            raise click.ClickException(f"Invalid {flag_name} '{item}': key cannot be empty")
        out[key] = value
    return out


def parse_file_fields(pairs: tuple[str, ...]) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in pairs:
        if "=" not in item:
            raise click.ClickException(f"Invalid --file '{item}': expected KEY=PATH")
        key, raw_path = item.split("=", 1)
        key = key.strip()
        if not key:
            raise click.ClickException(f"Invalid --file '{item}': key cannot be empty")
        clean_path = raw_path[1:] if raw_path.startswith("@") else raw_path
        path = Path(clean_path).expanduser()
        if not path.is_file():
            raise click.ClickException(f"File not found for field '{key}': {path}")
        out[key] = path.read_text(encoding="utf-8")
    return out


def read_text_source(file_path: str) -> str:
    if file_path == "-":
        return sys.stdin.read()
    path = Path(file_path).expanduser()
    if not path.is_file():
        raise click.ClickException(f"File not found: {path}")
    return path.read_text(encoding="utf-8")


def load_structured_file(file_path: str) -> Any:
    raw = read_text_source(file_path)
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        try:
            return yaml.safe_load(raw)
        except yaml.YAMLError as exc:
            raise click.ClickException(f"Failed to parse JSON/YAML from '{file_path}': {exc}") from exc
