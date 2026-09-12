import json
from pathlib import Path

import pytest

from did_agent.config import AppSettings
from did_agent.registry import (
    build_agent_registry,
    normalize_datetime,
    provision_agent_registry,
)


settings = AppSettings()

VERSION_ID = (
    "c9acb2f856281156bdcdb72ff618fb3b331bdd76"
)
CREATED = "2026-09-12T13:30:59+02:00"


def build_test_registry() -> dict:
    return build_agent_registry(
        settings=settings,
        agent_id="planner-01",
        version_id=VERSION_ID,
        created=CREATED,
    )


def test_registry_identity_and_agent_entry() -> None:
    registry = build_test_registry()
    agent_entry = registry["agents"]["planner-01"]

    assert registry["controller"] == settings.controller_did
    assert registry["registryVersion"] == "1.0"
    assert agent_entry["id"] == (
        settings.agent_did("planner-01")
    )
    assert agent_entry["deactivated"] is False


def test_registry_uses_immutable_document_url() -> None:
    registry = build_test_registry()
    agent_entry = registry["agents"]["planner-01"]

    assert agent_entry["versionId"] == VERSION_ID
    assert agent_entry["didDocumentUrl"] == (
        "https://raw.githubusercontent.com/"
        "Kanzo-Tech/did-agent-demo-identities/"
        f"{VERSION_ID}/agents/planner-01/did.json"
    )


def test_registry_normalizes_timestamps_to_utc() -> None:
    registry = build_test_registry()
    agent_entry = registry["agents"]["planner-01"]

    assert registry["updated"] == (
        "2026-09-12T11:30:59Z"
    )
    assert agent_entry["created"] == (
        "2026-09-12T11:30:59Z"
    )
    assert agent_entry["updated"] == (
        "2026-09-12T11:30:59Z"
    )


def test_datetime_requires_timezone() -> None:
    with pytest.raises(
        ValueError,
        match="must include a timezone",
    ):
        normalize_datetime("2026-09-12T13:30:59")


def test_registry_rejects_invalid_version_id() -> None:
    with pytest.raises(
        ValueError,
        match="40-character",
    ):
        build_agent_registry(
            settings=settings,
            agent_id="planner-01",
            version_id="invalid",
            created=CREATED,
        )


def test_registry_provisioning_writes_json(
    tmp_path: Path,
) -> None:
    output_path = tmp_path / "registry.json"

    result = provision_agent_registry(
        settings=settings,
        agent_id="planner-01",
        version_id=VERSION_ID,
        created=CREATED,
        output_path=output_path,
    )

    registry = json.loads(
        result.read_text(encoding="utf-8")
    )

    assert result == output_path
    assert registry["agents"]["planner-01"][
        "versionId"
    ] == VERSION_ID


def test_registry_provisioning_refuses_overwrite(
    tmp_path: Path,
) -> None:
    output_path = tmp_path / "registry.json"

    provision_agent_registry(
        settings=settings,
        agent_id="planner-01",
        version_id=VERSION_ID,
        created=CREATED,
        output_path=output_path,
    )

    with pytest.raises(
        FileExistsError,
        match="refusing to overwrite",
    ):
        provision_agent_registry(
            settings=settings,
            agent_id="planner-01",
            version_id=VERSION_ID,
            created=CREATED,
            output_path=output_path,
        )