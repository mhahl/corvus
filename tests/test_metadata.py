from __future__ import annotations

import json

import pytest

from corvus.secrets.metadata import (
    MAX_METADATA_ENTRIES,
    diff_custom_metadata,
    format_label_chip,
    has_metadata_diff,
    parse_metadata_form_json,
    parse_search_tokens,
    parse_selector_expression,
    validate_custom_metadata,
    validate_label_key,
    validate_label_value,
)


@pytest.mark.parametrize(
    "key",
    [
        "env",
        "a",
        "team_owner",
        "app.version",
        "tier-1",
        "corvus.io/env",
        "app.kubernetes.io/part-of",
        "a.b-c.d/Name_1.2-3",
        "a" * 63,
        f"{'a' * 63}.{'b' * 63}/{'c' * 63}",
    ],
)
def test_validate_label_key_valid(key: str):
    assert validate_label_key(key) == key


@pytest.mark.parametrize(
    "key",
    [
        "",
        "   ",
        " env",
        "-leading",
        "trailing-",
        ".leading",
        "trailing.",
        "_leading",
        "trailing_",
        "has space",
        "a" * 64,
        "UPPER.prefix/env",
        "/missing-prefix",
        "corvus.io/",
        "corvus.io/a/b",
        "bad_prefix/env",
        f"{'a' * 254}/env",
        "corvus..io/env",
    ],
)
def test_validate_label_key_invalid(key: str):
    with pytest.raises(ValueError):
        validate_label_key(key)


@pytest.mark.parametrize(
    "val",
    [
        "",
        "a",
        "prod",
        "v1.2_3-rc1",
        "A" * 63,
    ],
)
def test_validate_label_value_valid(val: str):
    assert validate_label_value(val) == val


def test_validate_label_value_none_normalizes_to_empty():
    assert validate_label_value(None) == ""


@pytest.mark.parametrize(
    "val",
    [
        "has space",
        "-leading",
        "trailing-",
        "https://example.com",
        "a" * 64,
        True,
        False,
        123,
        ["a"],
        {"a": "b"},
    ],
)
def test_validate_label_value_invalid(val):
    with pytest.raises(ValueError):
        validate_label_value(val)


def test_validate_custom_metadata_sorting_and_limits():
    out = validate_custom_metadata({"z": "last", "a": "first", "pci-dss": None})
    assert list(out.keys()) == ["a", "pci-dss", "z"]
    assert out["pci-dss"] == ""

    ok_max = {f"k{i}": f"v{i}" for i in range(MAX_METADATA_ENTRIES)}
    assert len(validate_custom_metadata(ok_max)) == MAX_METADATA_ENTRIES

    too_many = {f"k{i}": f"v{i}" for i in range(MAX_METADATA_ENTRIES + 1)}
    with pytest.raises(ValueError, match="At most"):
        validate_custom_metadata(too_many)


def test_parse_metadata_form_json():
    payload = json.dumps(
        [
            {"key": "", "value": ""},
            {"key": "team", "value": "payments"},
            {"key": "env", "value": "prod"},
            {"key": "pci-dss", "value": ""},
        ]
    )
    assert parse_metadata_form_json(payload) == {
        "env": "prod",
        "pci-dss": "",
        "team": "payments",
    }

    # Duplicate key rejected
    with pytest.raises(ValueError, match="Duplicate"):
        parse_metadata_form_json(
            json.dumps([{"key": "env", "value": "prod"}, {"key": "env", "value": "dev"}])
        )

    # Value without key rejected
    with pytest.raises(ValueError, match="missing a key"):
        parse_metadata_form_json(json.dumps([{"key": "", "value": "orphan"}]))

    # Dict format also accepted
    assert parse_metadata_form_json(json.dumps({"b": "2", "a": "1"})) == {"a": "1", "b": "2"}


def test_diff_custom_metadata():
    diff = diff_custom_metadata(
        {"env": "staging", "owner": "core", "legacy": "true"},
        {"env": "prod", "owner": "core", "corvus.io/tier": "critical"},
    )
    assert diff == {
        "added": {"corvus.io/tier": "critical"},
        "updated": {"env": {"old": "staging", "new": "prod"}},
        "removed": {"legacy": "true"},
    }
    assert has_metadata_diff(diff) is True
    assert has_metadata_diff(diff_custom_metadata({"a": "1"}, {"a": "1"})) is False


def test_parse_selector_expression():
    clauses = parse_selector_expression("env=prod, corvus.io/tier=gold, pci-dss=, active")
    assert clauses == [
        ("env", "prod"),
        ("corvus.io/tier", "gold"),
        ("pci-dss", ""),
        ("active", None),
    ]
    assert parse_selector_expression("") == []

    with pytest.raises(ValueError, match="empty clause"):
        parse_selector_expression("env=prod,")
    with pytest.raises(ValueError, match="Duplicate key"):
        parse_selector_expression("env=prod,env=dev")
    with pytest.raises(ValueError):
        parse_selector_expression("bad key=prod")
    with pytest.raises(ValueError):
        parse_selector_expression("env=bad value")


def test_parse_search_tokens_and_chip_format():
    labels, texts = parse_search_tokens("env=prod corvus.io/tier=gold pci-dss= postgres")
    assert labels == [("env", "prod"), ("corvus.io/tier", "gold"), ("pci-dss", "")]
    assert texts == ["postgres"]

    # Invalid key on LHS falls back to plain text token
    labels2, texts2 = parse_search_tokens("not a=b =badkey")
    assert labels2 == [("a", "b")]
    assert texts2 == ["not", "=badkey"]

    assert format_label_chip("env", "prod") == "env=prod"
    assert format_label_chip("pci-dss", "") == "pci-dss"
