import json

import pytest

from did_agent.config import AppSettings
from did_agent.crypto import generate_p256_key_pair
from did_agent.documents import (
    build_agent_did_document,
    build_controller_did_document,
)


settings = AppSettings()


def build_test_controller_document() -> dict:
    key_pair = generate_p256_key_pair()

    return build_controller_did_document(
        settings=settings,
        public_jwk=key_pair.public_jwk,
    )


def build_test_agent_document() -> dict:
    key_pair = generate_p256_key_pair()

    return build_agent_did_document(
        settings=settings,
        agent_id="planner-01",
        public_jwk=key_pair.public_jwk,
    )


def test_controller_document_identity_and_key() -> None:
    document = build_test_controller_document()
    controller_did = settings.controller_did
    verification_method = document["verificationMethod"][0]

    assert document["id"] == controller_did
    assert verification_method["id"] == (
        f"{controller_did}#controller-key-1"
    )
    assert verification_method["controller"] == controller_did
    assert verification_method["type"] == "JsonWebKey2020"
    assert "d" not in verification_method["publicKeyJwk"]


def test_controller_document_verification_relationships() -> None:
    document = build_test_controller_document()
    verification_method_id = (
        f"{settings.controller_did}#controller-key-1"
    )

    assert document["authentication"] == [
        verification_method_id
    ]
    assert document["assertionMethod"] == [
        verification_method_id
    ]


def test_controller_document_registry_service() -> None:
    document = build_test_controller_document()
    service = document["service"][0]

    assert service == {
        "id": f"{settings.controller_did}#agent-registry",
        "type": "AgentRegistryService",
        "serviceEndpoint": settings.registry_url,
    }


def test_controller_document_is_json_serializable() -> None:
    document = build_test_controller_document()

    assert json.dumps(document)


def test_controller_document_rejects_private_material() -> None:
    key_pair = generate_p256_key_pair()
    private_jwk = {
        **key_pair.public_jwk,
        "d": "private-value",
    }

    with pytest.raises(
        ValueError,
        match="private key material",
    ):
        build_controller_did_document(
            settings=settings,
            public_jwk=private_jwk,
        )


def test_agent_document_identity_and_governance() -> None:
    document = build_test_agent_document()
    agent_did = settings.agent_did("planner-01")

    assert document["id"] == agent_did
    assert document["controller"] == settings.controller_did


def test_agent_operational_key_is_controlled_by_agent() -> None:
    document = build_test_agent_document()
    agent_did = settings.agent_did("planner-01")
    verification_method = document["verificationMethod"][0]

    assert verification_method["id"] == (
        f"{agent_did}#p256-key-1"
    )
    assert verification_method["controller"] == agent_did
    assert "d" not in verification_method["publicKeyJwk"]


def test_agent_verification_relationships_and_profile() -> None:
    document = build_test_agent_document()
    key_id = (
        f"{settings.agent_did('planner-01')}#p256-key-1"
    )

    assert document["authentication"] == [key_id]
    assert document["assertionMethod"] == [key_id]
    assert document["agentProfile"] == ["basic"]
    assert document["agentStatus"] == "active"


def test_agent_services() -> None:
    document = build_test_agent_document()
    services = {
        service["type"]: service["serviceEndpoint"]
        for service in document["service"]
    }
    base_url = (
        "https://raw.githubusercontent.com/"
        "Kanzo-Tech/did-agent-demo-identities/"
        "main/agents/planner-01/services"
    )

    assert services == {
        "AgentInteractionService": (
            f"{base_url}/interaction.json"
        ),
        "AgentCredentialService": (
            f"{base_url}/credentials.json"
        ),
        "AgentContractService": (
            f"{base_url}/contracts.json"
        ),
    }


def test_agent_requires_basic_profile() -> None:
    key_pair = generate_p256_key_pair()

    with pytest.raises(
        ValueError,
        match="basic profile is required",
    ):
        build_agent_did_document(
            settings=settings,
            agent_id="planner-01",
            public_jwk=key_pair.public_jwk,
            profiles=("regulated",),
        )


def test_agent_rejects_unknown_profile() -> None:
    key_pair = generate_p256_key_pair()

    with pytest.raises(
        ValueError,
        match="unsupported agent profiles",
    ):
        build_agent_did_document(
            settings=settings,
            agent_id="planner-01",
            public_jwk=key_pair.public_jwk,
            profiles=("basic", "unknown"),
        )


def test_agent_rejects_invalid_status() -> None:
    key_pair = generate_p256_key_pair()

    with pytest.raises(
        ValueError,
        match="unsupported agent status",
    ):
        build_agent_did_document(
            settings=settings,
            agent_id="planner-01",
            public_jwk=key_pair.public_jwk,
            status="unknown",
        )


def test_agent_rejects_private_material() -> None:
    key_pair = generate_p256_key_pair()
    private_jwk = {
        **key_pair.public_jwk,
        "d": "private-value",
    }

    with pytest.raises(
        ValueError,
        match="private key material",
    ):
        build_agent_did_document(
            settings=settings,
            agent_id="planner-01",
            public_jwk=private_jwk,
        )