from collections.abc import Mapping, Sequence
from typing import Any

from did_agent.config import AppSettings, validate_agent_id


DID_CORE_CONTEXT = "https://www.w3.org/ns/did/v1"
JWS_2020_CONTEXT = "https://w3id.org/security/suites/jws-2020/v1"
DID_AGENT_VOCABULARY = "urn:kanzo:did-agent:v1#"

SUPPORTED_AGENT_PROFILES = frozenset(
    {
        "basic",
        "dataspace",
        "regulated",
        "secure-communications",
    }
)

SUPPORTED_AGENT_STATUSES = frozenset(
    {
        "provisioned",
        "active",
        "suspended",
        "retired",
    }
)


def validate_p256_public_jwk(
    public_jwk: Mapping[str, str],
) -> None:
    expected_values = {
        "kty": "EC",
        "crv": "P-256",
        "alg": "ES256",
        "use": "sig",
    }

    for field, expected_value in expected_values.items():
        if public_jwk.get(field) != expected_value:
            raise ValueError(
                f"public_jwk field '{field}' "
                f"must be '{expected_value}'"
            )

    for coordinate in ("x", "y"):
        if not public_jwk.get(coordinate):
            raise ValueError(
                f"public_jwk must contain coordinate '{coordinate}'"
            )

    if "d" in public_jwk:
        raise ValueError(
            "private key material must not be included "
            "in a DID Document"
        )


def validate_agent_profiles(
    profiles: Sequence[str],
) -> list[str]:
    normalized_profiles = list(profiles)

    if "basic" not in normalized_profiles:
        raise ValueError(
            "the basic profile is required for every agent"
        )

    if len(normalized_profiles) != len(set(normalized_profiles)):
        raise ValueError(
            "agent profiles must not contain duplicates"
        )

    unsupported_profiles = (
        set(normalized_profiles) - SUPPORTED_AGENT_PROFILES
    )

    if unsupported_profiles:
        raise ValueError(
            "unsupported agent profiles: "
            + ", ".join(sorted(unsupported_profiles))
        )

    return normalized_profiles


def validate_agent_status(status: str) -> str:
    if status not in SUPPORTED_AGENT_STATUSES:
        raise ValueError(
            f"unsupported agent status: {status}"
        )

    return status


def build_controller_did_document(
    settings: AppSettings,
    public_jwk: Mapping[str, str],
) -> dict[str, Any]:
    validate_p256_public_jwk(public_jwk)

    controller_did = settings.controller_did
    verification_method_id = (
        f"{controller_did}#controller-key-1"
    )
    registry_service_id = (
        f"{controller_did}#agent-registry"
    )

    return {
        "@context": [
            DID_CORE_CONTEXT,
            JWS_2020_CONTEXT,
            {
                "AgentRegistryService": (
                    f"{DID_AGENT_VOCABULARY}"
                    "AgentRegistryService"
                )
            },
        ],
        "id": controller_did,
        "verificationMethod": [
            {
                "id": verification_method_id,
                "type": "JsonWebKey2020",
                "controller": controller_did,
                "publicKeyJwk": dict(public_jwk),
            }
        ],
        "authentication": [
            verification_method_id,
        ],
        "assertionMethod": [
            verification_method_id,
        ],
        "service": [
            {
                "id": registry_service_id,
                "type": "AgentRegistryService",
                "serviceEndpoint": settings.registry_url,
            }
        ],
    }


def build_agent_did_document(
    settings: AppSettings,
    agent_id: str,
    public_jwk: Mapping[str, str],
    profiles: Sequence[str] = ("basic",),
    status: str = "active",
) -> dict[str, Any]:
    validated_agent_id = validate_agent_id(agent_id)
    validated_profiles = validate_agent_profiles(profiles)
    validated_status = validate_agent_status(status)
    validate_p256_public_jwk(public_jwk)

    agent_did = settings.agent_did(validated_agent_id)
    verification_method_id = (
        f"{agent_did}#p256-key-1"
    )

    agent_base_url = settings.agent_document_url(
        validated_agent_id
    ).removesuffix("/did.json")

    return {
        "@context": [
            DID_CORE_CONTEXT,
            JWS_2020_CONTEXT,
            {
                "agentProfile": {
                    "@id": (
                        f"{DID_AGENT_VOCABULARY}agentProfile"
                    ),
                    "@container": "@set",
                },
                "agentStatus": (
                    f"{DID_AGENT_VOCABULARY}agentStatus"
                ),
                "AgentInteractionService": (
                    f"{DID_AGENT_VOCABULARY}"
                    "AgentInteractionService"
                ),
                "AgentCredentialService": (
                    f"{DID_AGENT_VOCABULARY}"
                    "AgentCredentialService"
                ),
                "AgentContractService": (
                    f"{DID_AGENT_VOCABULARY}"
                    "AgentContractService"
                ),
            },
        ],
        "id": agent_did,
        "controller": settings.controller_did,
        "verificationMethod": [
            {
                "id": verification_method_id,
                "type": "JsonWebKey2020",
                "controller": agent_did,
                "publicKeyJwk": dict(public_jwk),
            }
        ],
        "authentication": [
            verification_method_id,
        ],
        "assertionMethod": [
            verification_method_id,
        ],
        "agentProfile": validated_profiles,
        "agentStatus": validated_status,
        "service": [
            {
                "id": f"{agent_did}#interaction",
                "type": "AgentInteractionService",
                "serviceEndpoint": (
                    f"{agent_base_url}/services/"
                    "interaction.json"
                ),
            },
            {
                "id": f"{agent_did}#credentials",
                "type": "AgentCredentialService",
                "serviceEndpoint": (
                    f"{agent_base_url}/services/"
                    "credentials.json"
                ),
            },
            {
                "id": f"{agent_did}#contracts",
                "type": "AgentContractService",
                "serviceEndpoint": (
                    f"{agent_base_url}/services/"
                    "contracts.json"
                ),
            },
        ],
    }