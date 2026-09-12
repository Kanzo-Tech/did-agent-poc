import json
import sys
from typing import Any

import pytest

from did_agent.cli import main
from did_agent.http_fetcher import fetch_json_document
from did_agent.resolver import DidResolutionError


AGENT_DID = (
    "did:agent:web:raw.githubusercontent.com:"
    "Kanzo-Tech:did-agent-poc:main:demo:controller:planner-01"
)


def test_resolve_command(
    monkeypatch,
    capsys,
) -> None:
    expected_result: dict[str, Any] = {
        "didResolutionMetadata": {
            "contentType": "application/did+ld+json",
        },
        "didDocument": {
            "id": AGENT_DID,
        },
        "didDocumentMetadata": {
            "deactivated": False,
        },
    }

    captured_call: dict[str, Any] = {}

    def fake_resolve_agent_did(did, fetch_json):
        captured_call["did"] = did
        captured_call["fetch_json"] = fetch_json
        return expected_result

    monkeypatch.setattr(
        "did_agent.cli.resolve_agent_did",
        fake_resolve_agent_did,
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "did-agent",
            "resolve",
            "--did",
            AGENT_DID,
        ],
    )

    main()

    output = capsys.readouterr()

    assert json.loads(output.out) == expected_result
    assert output.err == ""
    assert captured_call["did"] == AGENT_DID
    assert captured_call["fetch_json"] is fetch_json_document


def test_resolve_command_error(
    monkeypatch,
    capsys,
) -> None:
    def fake_resolve_agent_did(did, fetch_json):
        raise DidResolutionError(
            "notFound",
            "Agent not found.",
        )

    monkeypatch.setattr(
        "did_agent.cli.resolve_agent_did",
        fake_resolve_agent_did,
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "did-agent",
            "resolve",
            "--did",
            AGENT_DID,
        ],
    )

    with pytest.raises(SystemExit) as exit_info:
        main()

    output = capsys.readouterr()
    error_result = json.loads(output.err)

    assert exit_info.value.code == 1
    assert output.out == ""
    assert error_result == {
        "didResolutionMetadata": {
            "error": "notFound",
            "message": "Agent not found.",
        },
        "didDocument": None,
        "didDocumentMetadata": {},
    }