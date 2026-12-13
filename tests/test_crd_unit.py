from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from corvus.crd.models import parse_crd_document


def test_seed_yaml_files_are_valid_crds():
    seeds_dir = Path(__file__).resolve().parent.parent / "seeds"
    yaml_files = sorted(seeds_dir.glob("*.yaml"))
    assert len(yaml_files) >= 2

    parsed_kinds: list[str] = []
    for path in yaml_files:
        for doc in yaml.safe_load_all(path.read_text(encoding="utf-8")):
            if doc is None:
                continue
            model = parse_crd_document(doc)
            parsed_kinds.append(model.kind)

    assert "ClusterRole" in parsed_kinds
    assert "SecretType" in parsed_kinds


def test_plaintext_secret_crd_is_rejected_on_apply():
    doc = {
        "apiVersion": "corvus.io/v1alpha1",
        "kind": "Secret",
        "metadata": {"name": "db-pass"},
        "data": {"password": "plaintext-not-allowed"},
    }
    with pytest.raises(ValueError, match="Plaintext Secret documents cannot be applied"):
        parse_crd_document(doc)


def test_secret_yaml_dumper_formats_multiline_as_literal_block():
    from corvus.crd.engine import _dump_secret_yaml

    pem = "-----BEGIN PRIVATE KEY-----\nLINE1\nLINE2\n-----END PRIVATE KEY-----\n"
    dumped = _dump_secret_yaml({"spec": {"data": {"private_key": pem, "label": "single"}}})
    assert "private_key: |" in dumped
    reloaded = yaml.safe_load(dumped)
    assert reloaded["spec"]["data"]["private_key"] == pem
    assert reloaded["spec"]["data"]["label"] == "single"


@pytest.mark.parametrize("bad_name", ["../escape", "bad/slash", "has space", ".leading-dot", "-leading-dash"])
def test_crd_metadata_name_rejects_invalid_characters(bad_name: str):
    doc = {
        "apiVersion": "corvus.io/v1alpha1",
        "kind": "Directory",
        "metadata": {"name": bad_name},
        "spec": {"path": "/valid"},
    }
    with pytest.raises(Exception):
        parse_crd_document(doc)
