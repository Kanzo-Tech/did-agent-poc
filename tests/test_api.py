from typing import Any

import pytest
from fastapi.testclient import TestClient

from did_agent.http_fetcher import fetch_json_document
from did_agent.main import app
from did_agent.resolver import DidResolutionError


client = TestClient(app)

AGENT_DID = (
    "did:agent:web:raw.githubusercontent.com:"
    "Kanzo-Tech:did-agent-poc:main:demo:controller:planner-01"
)


def test_resolution_endpoint(monkeypatch) -> None:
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
        "did_agent.main.resolve_agent_did",
        fake_resolve_agent_did,
    )

    response = client.get(
        f"/1.0/identifiers/{AGENT_DID}"
    )

    assert response.status_code == 200
    assert response.json() == expected_result
    assert captured_call["did"] == AGENT_DID
    assert captured_call["fetch_json"] is fetch_json_document


@pytest.mark.parametrize(
    ("error_code", "expected_status"),
    [
        ("invalidDid", 400),
        ("methodNotSupported", 501),
        ("notFound", 404),
        ("invalidDidDocument", 502),
        ("internalError", 502),
    ],
)
def test_resolution_endpoint_errors(
    monkeypatch,
    error_code: str,
    expected_status: int,
) -> None:
    def fake_resolve_agent_did(did, fetch_json):
        raise DidResolutionError(
            error_code,
            "Controlled resolution failure.",
        )

    monkeypatch.setattr(
        "did_agent.main.resolve_agent_did",
        fake_resolve_agent_did,
    )

    response = client.get(
        f"/1.0/identifiers/{AGENT_DID}"
    )

    assert response.status_code == expected_status

    assert response.json() == {
        "didResolutionMetadata": {
            "error": error_code,
            "message": "Controlled resolution failure.",
        },
        "didDocument": None,
        "didDocumentMetadata": {},
    }