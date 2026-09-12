from copy import deepcopy

import pytest

from did_agent.resolver import (
    DidResolutionError,
    did_web_to_url,
    parse_agent_did,
    resolve_agent_did,
)


CONTROLLER_DID = (
    "did:web:raw.githubusercontent.com:"
    "Kanzo-Tech:did-agent-poc:main:demo:controller"
)

AGENT_DID = (
    "did:agent:web:raw.githubusercontent.com:"
    "Kanzo-Tech:did-agent-poc:main:demo:controller:planner-01"
)

CONTROLLER_URL = (
    "https://raw.githubusercontent.com/"
    "Kanzo-Tech/did-agent-poc/main/demo/controller/did.json"
)

REGISTRY_URL = (
    "https://raw.githubusercontent.com/"
    "Kanzo-Tech/did-agent-poc/main/demo/controller/registry.json"
)

VERSION_ID = "c9acb2f856281156bdcdb72ff618fb3b331bdd76"

AGENT_DOCUMENT_URL = (
    "https://raw.githubusercontent.com/"
    f"Kanzo-Tech/did-agent-demo-identities/{VERSION_ID}/"
    "agents/planner-01/did.json"
)

CREATED = "2026-09-12T11:30:59Z"


def make_documents() -> dict[str, dict]:
    controller_document = {
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": CONTROLLER_DID,
        "service": [
            {
                "id": f"{CONTROLLER_DID}#agent-registry",
                "type": "AgentRegistryService",
                "serviceEndpoint": REGISTRY_URL,
            }
        ],
    }

    registry = {
        "id": f"{CONTROLLER_DID}#agent-registry",
        "type": "AgentRegistry",
        "controller": CONTROLLER_DID,
        "registryVersion": "1.0",
        "updated": CREATED,
        "agents": {
            "planner-01": {
                "id": AGENT_DID,
                "didDocumentUrl": AGENT_DOCUMENT_URL,
                "created": CREATED,
                "updated": CREATED,
                "versionId": VERSION_ID,
                "deactivated": False,
            }
        },
    }

    agent_document = {
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": AGENT_DID,
        "controller": CONTROLLER_DID,
        "agentProfile": ["basic"],
        "agentStatus": "active",
    }

    return {
        CONTROLLER_URL: controller_document,
        REGISTRY_URL: registry,
        AGENT_DOCUMENT_URL: agent_document,
    }


def make_fetcher(
    documents: dict[str, dict],
    requested_urls: list[str] | None = None,
):
    def fetch_json(url: str) -> dict:
        if requested_urls is not None:
            requested_urls.append(url)

        return deepcopy(documents[url])

    return fetch_json


def test_parse_agent_did() -> None:
    parsed = parse_agent_did(AGENT_DID)

    assert parsed.did == AGENT_DID
    assert parsed.controller_did == CONTROLLER_DID
    assert parsed.agent_id == "planner-01"


def test_did_web_to_url_with_path() -> None:
    assert did_web_to_url(CONTROLLER_DID) == CONTROLLER_URL


def test_did_web_to_url_without_path_uses_well_known() -> None:
    assert (
        did_web_to_url("did:web:example.com")
        == "https://example.com/.well-known/did.json"
    )


@pytest.mark.parametrize(
    ("did", "expected_code"),
    [
        ("not-a-did", "invalidDid"),
        ("did:web:example.com:planner-01", "invalidDid"),
        ("did:agent:key:abc:planner-01", "methodNotSupported"),
        ("did:agent:web:example.com:Planner-01", "invalidDid"),
    ],
)
def test_invalid_agent_dids(
    did: str,
    expected_code: str,
) -> None:
    with pytest.raises(DidResolutionError) as error:
        parse_agent_did(did)

    assert error.value.code == expected_code


def test_resolve_agent_did() -> None:
    documents = make_documents()
    requested_urls: list[str] = []

    result = resolve_agent_did(
        AGENT_DID,
        make_fetcher(documents, requested_urls),
    )

    assert requested_urls == [
        CONTROLLER_URL,
        REGISTRY_URL,
        AGENT_DOCUMENT_URL,
    ]

    assert result["didResolutionMetadata"] == {
        "contentType": "application/did+ld+json",
    }

    assert result["didDocument"]["id"] == AGENT_DID
    assert result["didDocument"]["controller"] == CONTROLLER_DID

    assert result["didDocumentMetadata"] == {
        "created": CREATED,
        "updated": CREATED,
        "versionId": VERSION_ID,
        "deactivated": False,
    }


def test_unknown_agent_returns_not_found() -> None:
    documents = make_documents()

    unknown_did = (
        "did:agent:web:raw.githubusercontent.com:"
        "Kanzo-Tech:did-agent-poc:main:demo:controller:unknown-agent"
    )

    with pytest.raises(DidResolutionError) as error:
        resolve_agent_did(
            unknown_did,
            make_fetcher(documents),
        )

    assert error.value.code == "notFound"


def test_deactivated_agent_returns_no_did_document() -> None:
    documents = make_documents()
    documents[REGISTRY_URL]["agents"]["planner-01"]["deactivated"] = True
    documents.pop(AGENT_DOCUMENT_URL)

    requested_urls: list[str] = []

    result = resolve_agent_did(
        AGENT_DID,
        make_fetcher(documents, requested_urls),
    )

    assert requested_urls == [
        CONTROLLER_URL,
        REGISTRY_URL,
    ]

    assert result["didDocument"] is None
    assert result["didDocumentMetadata"]["deactivated"] is True


def test_rejects_unexpected_controller_document() -> None:
    documents = make_documents()
    documents[CONTROLLER_URL]["id"] = "did:web:example.com"

    with pytest.raises(DidResolutionError) as error:
        resolve_agent_did(
            AGENT_DID,
            make_fetcher(documents),
        )

    assert error.value.code == "invalidDidDocument"


def test_rejects_registry_with_different_controller() -> None:
    documents = make_documents()
    documents[REGISTRY_URL]["controller"] = "did:web:example.com"

    with pytest.raises(DidResolutionError) as error:
        resolve_agent_did(
            AGENT_DID,
            make_fetcher(documents),
        )

    assert error.value.code == "invalidDidDocument"


def test_rejects_agent_document_with_different_controller() -> None:
    documents = make_documents()
    documents[AGENT_DOCUMENT_URL]["controller"] = "did:web:example.com"

    with pytest.raises(DidResolutionError) as error:
        resolve_agent_did(
            AGENT_DID,
            make_fetcher(documents),
        )

    assert error.value.code == "invalidDidDocument"