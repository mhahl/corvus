"""Spec-accurate External Secrets Operator (ESO) v1 / v1beta1 Webhook manifest & CLI generator."""
from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote

import yaml

from corvus.secrets.metadata import parse_selector_expression

REDACTED_TOKEN_PLACEHOLDER = "<REPLACE_WITH_CORVUS_TOKEN>"
VALID_API_VERSIONS = ("external-secrets.io/v1", "external-secrets.io/v1beta1")
VALID_STORE_KINDS = ("SecretStore", "ClusterSecretStore")
VALID_SYNC_MODES = ("single_data", "single_extract", "prefix_extract")
VALID_REFRESH_INTERVALS = ("1m", "5m", "15m", "30m", "1h", "6h", "12h", "24h")
VALID_CA_TYPES = ("none", "ConfigMap", "Secret")

_K8S_NAME_BAD_RE = re.compile(r"[^a-z0-9-]+")
_K8S_KEY_BAD_RE = re.compile(r"[^A-Za-z0-9._-]+")


def sanitize_k8s_name(raw: str | None, fallback: str = "corvus-secret", max_len: int = 63) -> str:
    """Sanitize a string into a valid RFC 1123 Kubernetes resource name."""
    cleaned = (raw or "").strip().lower()
    cleaned = _K8S_NAME_BAD_RE.sub("-", cleaned)
    cleaned = re.sub(r"-{2,}", "-", cleaned).strip("-")
    if not cleaned:
        cleaned = fallback
    cleaned = cleaned[:max_len].strip("-")
    return cleaned or fallback


def sanitize_k8s_secret_key(raw: str) -> str:
    """Sanitize a string into a valid Kubernetes Secret data key ([A-Za-z0-9._-]+, max 253 chars)."""
    cleaned = _K8S_KEY_BAD_RE.sub("_", raw.strip())
    cleaned = re.sub(r"_{2,}", "_", cleaned).strip("_")
    if not cleaned:
        cleaned = "value"
    return cleaned[:253]


def flatten_prefix_secret_keys(clean_prefix: str, secret_path: str, field_ids: list[str]) -> dict[str, str]:
    """Return mapping of field_id -> Kubernetes-safe flat_data key ('<rel_path>.<field_id>')."""
    base_prefix = clean_prefix.rstrip("/")
    if base_prefix and secret_path.startswith(base_prefix + "/"):
        rel = secret_path[len(base_prefix) + 1 :]
    else:
        rel = secret_path.lstrip("/")
    rel_slug = sanitize_k8s_secret_key(rel.replace("/", "_"))
    out: dict[str, str] = {}
    for fid in field_ids:
        safe_fid = sanitize_k8s_secret_key(str(fid))
        out[str(fid)] = f"{rel_slug}.{safe_fid}"[:253]
    return out


def flatten_prefix_secrets(clean_prefix: str, results: dict[str, Any]) -> dict[str, str]:
    """Flatten nested ESO prefix webhook results into a flat string->string map for dataFrom.extract."""
    flat: dict[str, str] = {}
    for full_path in sorted(results.keys()):
        entry = results[full_path]
        data = entry.get("data") or {}
        if not isinstance(data, dict):
            continue
        key_map = flatten_prefix_secret_keys(clean_prefix, full_path, list(data.keys()))
        for fid, raw_val in data.items():
            if raw_val is None:
                continue
            flat_key = key_map[str(fid)]
            if isinstance(raw_val, bool):
                flat[flat_key] = "true" if raw_val else "false"
            else:
                flat[flat_key] = str(raw_val)
    return flat


def parse_allowed_namespaces(raw: str | list[str] | None) -> list[str]:
    """Parse comma-separated or list Kubernetes namespace names for ClusterSecretStore conditions."""
    if not raw:
        return []
    items = raw.split(",") if isinstance(raw, str) else list(raw)
    out: list[str] = []
    seen: set[str] = set()
    for item in items:
        trimmed = str(item).strip()
        if not trimmed:
            continue
        ns = sanitize_k8s_name(trimmed, fallback="")
        if not ns:
            raise ValueError(f"Invalid Kubernetes namespace '{trimmed}'")
        if ns not in seen:
            seen.add(ns)
            out.append(ns)
    return out


@dataclass
class ESOWizardOptions:
    eso_base_url: str
    api_version: str = "external-secrets.io/v1"
    store_kind: str = "SecretStore"
    store_name: str = "corvus-webhook"
    namespace: str = "default"
    auth_secret_name: str = "corvus-eso-token"
    auth_secret_namespace: str = ""
    allowed_namespaces: list[str] = field(default_factory=list)
    token_value: str | None = None
    refresh_interval: str = "1h"
    sync_mode: str = "single_data"
    external_secret_name: str = "corvus-synced-secret"
    target_secret_name: str = "corvus-synced-secret"
    secret_path: str = "/production/example"
    secret_fields: list[str] = field(default_factory=lambda: ["content"])
    secret_version: str = ""
    prefix_path: str = "/production/"
    label_selector: str = ""
    ca_provider_type: str = "none"
    ca_provider_name: str = ""
    ca_provider_key: str = "ca.crt"

    def normalized(self) -> "ESOWizardOptions":
        base_url = (self.eso_base_url or "https://corvus.example.com").strip().rstrip("/")
        api_ver = self.api_version if self.api_version in VALID_API_VERSIONS else VALID_API_VERSIONS[0]
        kind = self.store_kind if self.store_kind in VALID_STORE_KINDS else "SecretStore"
        sync = self.sync_mode if self.sync_mode in VALID_SYNC_MODES else "single_data"
        refresh = self.refresh_interval if self.refresh_interval in VALID_REFRESH_INTERVALS else "1h"
        ca_type = self.ca_provider_type if self.ca_provider_type in VALID_CA_TYPES else "none"

        ns = sanitize_k8s_name(self.namespace, fallback="default")
        auth_ns = (
            sanitize_k8s_name(self.auth_secret_namespace, fallback="external-secrets")
            if kind == "ClusterSecretStore"
            else ns
        )
        store_name = sanitize_k8s_name(self.store_name, fallback="corvus-webhook")
        auth_secret_name = sanitize_k8s_name(self.auth_secret_name, fallback="corvus-eso-token")
        es_name = sanitize_k8s_name(self.external_secret_name, fallback="corvus-synced-secret")
        target_name = sanitize_k8s_name(self.target_secret_name, fallback=es_name)

        clean_selector = (self.label_selector or "").strip()
        if clean_selector:
            # Validate selector syntax strictly
            parse_selector_expression(clean_selector)

        clean_secret_path = "/" + (self.secret_path or "/example").strip().strip("/")
        clean_prefix = "/" + (self.prefix_path or "/").strip().strip("/")
        if clean_prefix != "/":
            clean_prefix = clean_prefix + "/"

        clean_ver = (self.secret_version or "").strip()
        if clean_ver:
            if not clean_ver.isdigit() or int(clean_ver) < 1:
                raise ValueError("Pinned secret version must be a positive integer")

        ca_name = sanitize_k8s_name(self.ca_provider_name, fallback="") if ca_type != "none" else ""
        ca_key = (self.ca_provider_key or "ca.crt").strip() if ca_type != "none" else ""
        if ca_type != "none" and not ca_name:
            raise ValueError(f"CA {ca_type} name is required when TLS caProvider is enabled")
        if ca_type != "none" and not ca_key:
            raise ValueError(f"CA {ca_type} key is required when TLS caProvider is enabled")

        allowed_ns = parse_allowed_namespaces(self.allowed_namespaces) if kind == "ClusterSecretStore" else []
        fields = [str(f).strip() for f in (self.secret_fields or []) if str(f).strip()]
        if not fields:
            fields = ["content"]

        return ESOWizardOptions(
            eso_base_url=base_url,
            api_version=api_ver,
            store_kind=kind,
            store_name=store_name,
            namespace=ns,
            auth_secret_name=auth_secret_name,
            auth_secret_namespace=auth_ns,
            allowed_namespaces=allowed_ns,
            token_value=self.token_value,
            refresh_interval=refresh,
            sync_mode=sync,
            external_secret_name=es_name,
            target_secret_name=target_name,
            secret_path=clean_secret_path,
            secret_fields=fields,
            secret_version=clean_ver,
            prefix_path=clean_prefix,
            label_selector=clean_selector,
            ca_provider_type=ca_type,
            ca_provider_name=ca_name,
            ca_provider_key=ca_key,
        )


def build_auth_secret_manifest(opts: ESOWizardOptions, *, include_live_token: bool = False) -> dict[str, Any]:
    """Build the Kubernetes Secret storing the Corvus MachineAccount Bearer token for ESO."""
    n = opts.normalized()
    token_str = n.token_value if (include_live_token and n.token_value) else REDACTED_TOKEN_PLACEHOLDER
    return {
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {
            "name": n.auth_secret_name,
            "namespace": n.auth_secret_namespace,
            "labels": {
                "external-secrets.io/type": "webhook",
            },
        },
        "type": "Opaque",
        "stringData": {
            "token": token_str,
        },
    }


def build_secret_store_manifest(opts: ESOWizardOptions) -> dict[str, Any]:
    """Build a spec-accurate ESO SecretStore or ClusterSecretStore using the Webhook provider."""
    n = opts.normalized()
    if n.sync_mode == "prefix_extract":
        url = f"{n.eso_base_url}/api/v1/eso/webhook?prefix={{{{ .remoteRef.key }}}}"
        if n.label_selector:
            url += f"&selector={quote(n.label_selector, safe='=,./_-')}"
        json_path = "$.flat_data"
    else:
        url = f"{n.eso_base_url}/api/v1/eso/webhook?path={{{{ .remoteRef.key }}}}&version={{{{ .remoteRef.version }}}}"
        json_path = "$.data"

    secret_ref: dict[str, Any] = {"name": n.auth_secret_name}
    if n.store_kind == "ClusterSecretStore":
        secret_ref["namespace"] = n.auth_secret_namespace

    webhook_cfg: dict[str, Any] = {
        "url": url,
        "method": "GET",
        "headers": {
            "Authorization": "Bearer {{ .auth.token }}",
        },
        "secrets": [
            {
                "name": "auth",
                "secretRef": secret_ref,
            }
        ],
        "result": {
            "jsonPath": json_path,
        },
        "timeout": "10s",
    }

    if n.ca_provider_type != "none":
        ca_cfg: dict[str, Any] = {
            "type": n.ca_provider_type,
            "name": n.ca_provider_name,
            "key": n.ca_provider_key,
        }
        if n.store_kind == "ClusterSecretStore":
            ca_cfg["namespace"] = n.auth_secret_namespace
        webhook_cfg["caProvider"] = ca_cfg

    metadata: dict[str, Any] = {"name": n.store_name}
    if n.store_kind == "SecretStore":
        metadata["namespace"] = n.namespace

    spec: dict[str, Any] = {
        "provider": {
            "webhook": webhook_cfg,
        }
    }
    if n.store_kind == "ClusterSecretStore" and n.allowed_namespaces:
        spec["conditions"] = [
            {
                "namespaces": list(n.allowed_namespaces),
            }
        ]

    return {
        "apiVersion": n.api_version,
        "kind": n.store_kind,
        "metadata": metadata,
        "spec": spec,
    }


def build_external_secret_manifest(opts: ESOWizardOptions) -> dict[str, Any]:
    """Build an ESO ExternalSecret manifest for single-secret or prefix bulk sync."""
    n = opts.normalized()
    spec: dict[str, Any] = {
        "refreshInterval": n.refresh_interval,
        "secretStoreRef": {
            "name": n.store_name,
            "kind": n.store_kind,
        },
        "target": {
            "name": n.target_secret_name,
            "creationPolicy": "Owner",
        },
    }

    if n.sync_mode == "single_data":
        data_items: list[dict[str, Any]] = []
        for fid in n.secret_fields:
            remote_ref: dict[str, Any] = {
                "key": n.secret_path,
                "property": fid,
            }
            if n.secret_version:
                remote_ref["version"] = n.secret_version
            data_items.append(
                {
                    "secretKey": sanitize_k8s_secret_key(fid),
                    "remoteRef": remote_ref,
                }
            )
        spec["data"] = data_items
    elif n.sync_mode == "single_extract":
        extract_ref: dict[str, Any] = {"key": n.secret_path}
        if n.secret_version:
            extract_ref["version"] = n.secret_version
        spec["dataFrom"] = [{"extract": extract_ref}]
    else:
        spec["dataFrom"] = [
            {
                "extract": {
                    "key": n.prefix_path,
                }
            }
        ]

    return {
        "apiVersion": n.api_version,
        "kind": "ExternalSecret",
        "metadata": {
            "name": n.external_secret_name,
            "namespace": n.namespace,
        },
        "spec": spec,
    }


def _dump_docs(docs: list[dict[str, Any]]) -> str:
    if len(docs) == 1:
        return yaml.safe_dump(docs[0], sort_keys=False, default_flow_style=False, allow_unicode=True)
    return yaml.safe_dump_all(docs, sort_keys=False, default_flow_style=False, allow_unicode=True)


def render_eso_manifests(opts: ESOWizardOptions) -> dict[str, str]:
    """Render all ESO manifest variants (redacted & live) plus kubectl/curl verification commands."""
    n = opts.normalized()
    auth_redacted = build_auth_secret_manifest(n, include_live_token=False)
    auth_live = build_auth_secret_manifest(n, include_live_token=True)
    store_doc = build_secret_store_manifest(n)
    es_doc = build_external_secret_manifest(n)

    full_redacted = _dump_docs([auth_redacted, store_doc, es_doc])
    full_live = _dump_docs([auth_live, store_doc, es_doc])
    store_redacted = _dump_docs([auth_redacted, store_doc])
    store_live = _dump_docs([auth_live, store_doc])
    es_yaml = _dump_docs([es_doc])

    def _kubectl_secret_cmd(tok: str) -> str:
        return (
            f"kubectl -n {shlex.quote(n.auth_secret_namespace)} create secret generic "
            f"{shlex.quote(n.auth_secret_name)} \\\n"
            f"  --from-literal=token={shlex.quote(tok)} \\\n"
            f"  --dry-run=client -o yaml | kubectl apply -f -\n"
            f"kubectl -n {shlex.quote(n.auth_secret_namespace)} label secret "
            f"{shlex.quote(n.auth_secret_name)} external-secrets.io/type=webhook --overwrite"
        )

    store_resource = "clustersecretstore" if n.store_kind == "ClusterSecretStore" else "secretstore"
    store_ns_flag = "" if n.store_kind == "ClusterSecretStore" else f"-n {shlex.quote(n.namespace)} "
    kubectl_apply_cmd = (
        f"kubectl apply -f {shlex.quote(n.store_name + '-eso-bundle.yaml')}\n"
        f"kubectl {store_ns_flag}get {store_resource} {shlex.quote(n.store_name)}\n"
        f"kubectl -n {shlex.quote(n.namespace)} get externalsecret {shlex.quote(n.external_secret_name)}"
    )

    if n.sync_mode == "prefix_extract":
        endpoint = f"{n.eso_base_url}/api/v1/eso/webhook?prefix={quote(n.prefix_path, safe='/')}"
        if n.label_selector:
            endpoint += f"&selector={quote(n.label_selector, safe='=,./_-')}"
    else:
        endpoint = f"{n.eso_base_url}/api/v1/eso/webhook?path={quote(n.secret_path, safe='/')}"
        if n.secret_version:
            endpoint += f"&version={n.secret_version}"

    def _curl_cmd(tok: str) -> str:
        return f"curl -fsS -H {shlex.quote(f'Authorization: Bearer {tok}')} \\\n  {shlex.quote(endpoint)}"

    live_tok = n.token_value or REDACTED_TOKEN_PLACEHOLDER
    return {
        "full_bundle_redacted": full_redacted,
        "full_bundle_live": full_live,
        "store_yaml_redacted": store_redacted,
        "store_yaml_live": store_live,
        "external_secret_yaml": es_yaml,
        "kubectl_secret_cmd_redacted": _kubectl_secret_cmd(REDACTED_TOKEN_PLACEHOLDER),
        "kubectl_secret_cmd_live": _kubectl_secret_cmd(live_tok),
        "kubectl_apply_cmd": kubectl_apply_cmd,
        "curl_cmd_redacted": _curl_cmd(REDACTED_TOKEN_PLACEHOLDER),
        "curl_cmd_live": _curl_cmd(live_tok),
        "webhook_url_preview": endpoint,
    }


def render_default_secret_store_yaml(
    eso_base_url: str,
    *,
    store_name: str = "corvus-webhook",
    auth_secret_name: str = "corvus-eso-token",
    namespace: str = "default",
) -> str:
    """Render a clean default SecretStore + Auth Secret snippet for MachineAccounts page."""
    opts = ESOWizardOptions(
        eso_base_url=eso_base_url,
        store_kind="SecretStore",
        store_name=store_name,
        namespace=namespace,
        auth_secret_name=auth_secret_name,
        sync_mode="single_data",
    )
    return _dump_docs([build_secret_store_manifest(opts)])


def render_single_secret_external_secret_yaml(
    eso_base_url: str,
    *,
    node_name: str,
    full_path: str,
    field_ids: list[str],
) -> str:
    """Render a clean ESO v1 ExternalSecret snippet for the Secret Detail modal."""
    safe_name = sanitize_k8s_name(node_name, fallback="corvus-secret")
    opts = ESOWizardOptions(
        eso_base_url=eso_base_url,
        store_kind="SecretStore",
        store_name="corvus-webhook",
        namespace="default",
        sync_mode="single_data",
        external_secret_name=safe_name,
        target_secret_name=safe_name,
        secret_path=full_path,
        secret_fields=field_ids or ["content"],
    )
    return _dump_docs([build_external_secret_manifest(opts)])
