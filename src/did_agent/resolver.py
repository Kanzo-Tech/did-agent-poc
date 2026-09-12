from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote

from did_agent.config import validate_agent_id


JsonDocument = dict[str, Any]
JsonFetcher = Callable[[str], JsonDocument]


class DidResolutionError(Exception):
    """Controlled error raised during did:agent resolution."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class ParsedAgentDid:
    did: str
    controller_did: str
    agent_id: str


def parse_agent_did(did: str) -> ParsedAgentDid:
    prefix = "did:agent:"

    if not isinstance(did, str) or not did.startswith(prefix):
        raise DidResolutionError(
            "invalidDid",
            "The identifier must start with 'did:agent:'.",
        )

    method_specific_id = did[len(prefix):]
    controller_reference, separator, agent_id = method_specific_id.rpartition(":")

    if not separator or not controller_reference or not agent_id:
        raise DidResolutionError(
            "invalidDid",
            "The DID must contain a controller reference and an agent identifier.",
        )

    if not controller_reference.startswith("web:"):
        raise DidResolutionError(
            "methodNotSupported",
            "This proof of concept only supports did:web controllers.",
        )

    try:
        validate_agent_id(agent_id)
    except ValueError as exc:
        raise DidResolutionError("invalidDid", str(exc)) from exc

    return ParsedAgentDid(
        did=did,
        controller_did=f"did:{controller_reference}",
        agent_id=agent_id,
    )


def did_web_to_url(did: str) -> str:
    prefix = "did:web:"

    if not isinstance(did, str) or not did.startswith(prefix):
        raise DidResolutionError(
            "invalidDid",
            "The controller identifier must be a did:web.",
        )

    method_specific_id = did[len(prefix):]
    encoded_parts = method_specific_id.split(":")

    if not encoded_parts or any(not part for part in encoded_parts):
        raise DidResolutionError(
            "invalidDid",
            "The did:web identifier contains an empty path component.",
        )

    parts = [unquote(part) for part in encoded_parts]
    host = parts[0]

    if not host or "/" in host or "\\" in host:
        raise DidResolutionError(
            "invalidDid",
            "The did:web host is not valid.",
        )

    path_segments = parts[1:]

    if any("/" in segment or "\\" in segment for segment in path_segments):
        raise DidResolutionError(
            "invalidDid",
            "The did:web path contains an invalid separator.",
        )

    if not path_segments:
        return f"https://{host}/.well-known/did.json"

    path = "/".join(path_segments)
    return f"https://{host}/{path}/did.json"


def resolve_agent_did(
    did: str,
    fetch_json: JsonFetcher,
) -> JsonDocument:
    parsed = parse_agent_did(did)

    controller_url = did_web_to_url(parsed.controller_did)
    controller_document = _fetch_document(
        controller_url,
        fetch_json,
        resource_name="controller DID Document",
    )

    if controller_document.get("id") != parsed.controller_did:
        raise DidResolutionError(
            "invalidDidDocument",
            "The resolved controller DID Document has an unexpected identifier.",
        )

    registry_service = _find_registry_service(controller_document)
    registry_url = registry_service["serviceEndpoint"]

    registry = _fetch_document(
        registry_url,
        fetch_json,
        resource_name="agent registry",
    )

    _validate_registry(
        registry=registry,
        registry_service=registry_service,
        controller_did=parsed.controller_did,
    )

    agents = registry.get("agents")
    if not isinstance(agents, dict):
        raise DidResolutionError(
            "invalidDidDocument",
            "The agent registry does not contain a valid 'agents' object.",
        )

    registry_entry = agents.get(parsed.agent_id)
    if not isinstance(registry_entry, dict):
        raise DidResolutionError(
            "notFound",
            f"Agent '{parsed.agent_id}' is not present in the controller registry.",
        )

    if registry_entry.get("id") != parsed.did:
        raise DidResolutionError(
            "invalidDidDocument",
            "The registry entry does not match the requested did:agent.",
        )

    document_metadata = _read_document_metadata(registry_entry)

    if document_metadata["deactivated"]:
        return {
            "didResolutionMetadata": {
                "contentType": "application/did+ld+json",
            },
            "didDocument": None,
            "didDocumentMetadata": document_metadata,
        }

    agent_document_url = registry_entry.get("didDocumentUrl")
    if (
        not isinstance(agent_document_url, str)
        or not agent_document_url.startswith("https://")
    ):
        raise DidResolutionError(
            "invalidDidDocument",
            "The registry entry does not contain a valid HTTPS DID Document URL.",
        )

    agent_document = _fetch_document(
        agent_document_url,
        fetch_json,
        resource_name="agent DID Document",
    )

    if agent_document.get("id") != parsed.did:
        raise DidResolutionError(
            "invalidDidDocument",
            "The resolved agent DID Document has an unexpected identifier.",
        )

    if agent_document.get("controller") != parsed.controller_did:
        raise DidResolutionError(
            "invalidDidDocument",
            "The agent DID Document is not governed by the expected controller.",
        )

    return {
        "didResolutionMetadata": {
            "contentType": "application/did+ld+json",
        },
        "didDocument": agent_document,
        "didDocumentMetadata": document_metadata,
    }


def _fetch_document(
    url: str,
    fetch_json: JsonFetcher,
    resource_name: str,
) -> JsonDocument:
    try:
        document = fetch_json(url)
    except DidResolutionError:
        raise
    except Exception as exc:
        raise DidResolutionError(
            "notFound",
            f"Unable to retrieve the {resource_name} from '{url}'.",
        ) from exc

    if not isinstance(document, dict):
        raise DidResolutionError(
            "invalidDidDocument",
            f"The retrieved {resource_name} is not a JSON object.",
        )

    return document


def _find_registry_service(
    controller_document: JsonDocument,
) -> JsonDocument:
    services = controller_document.get("service")

    if not isinstance(services, list):
        raise DidResolutionError(
            "invalidDidDocument",
            "The controller DID Document does not contain a service collection.",
        )

    matching_services = [
        service
        for service in services
        if isinstance(service, dict)
        and service.get("type") == "AgentRegistryService"
    ]

    if len(matching_services) != 1:
        raise DidResolutionError(
            "invalidDidDocument",
            "The controller must declare exactly one AgentRegistryService.",
        )

    service = matching_services[0]

    if not isinstance(service.get("id"), str):
        raise DidResolutionError(
            "invalidDidDocument",
            "The AgentRegistryService does not contain a valid identifier.",
        )

    endpoint = service.get("serviceEndpoint")
    if not isinstance(endpoint, str) or not endpoint.startswith("https://"):
        raise DidResolutionError(
            "invalidDidDocument",
            "The AgentRegistryService does not contain a valid HTTPS endpoint.",
        )

    return service


def _validate_registry(
    registry: JsonDocument,
    registry_service: JsonDocument,
    controller_did: str,
) -> None:
    if registry.get("id") != registry_service["id"]:
        raise DidResolutionError(
            "invalidDidDocument",
            "The registry identifier does not match the controller service.",
        )

    if registry.get("controller") != controller_did:
        raise DidResolutionError(
            "invalidDidDocument",
            "The registry is not associated with the expected controller.",
        )

    if registry.get("type") != "AgentRegistry":
        raise DidResolutionError(
            "invalidDidDocument",
            "The retrieved resource is not an AgentRegistry.",
        )


def _read_document_metadata(
    registry_entry: JsonDocument,
) -> JsonDocument:
    metadata: JsonDocument = {}

    for field in ("created", "updated", "versionId"):
        value = registry_entry.get(field)

        if not isinstance(value, str) or not value:
            raise DidResolutionError(
                "invalidDidDocument",
                f"The registry entry does not contain a valid '{field}' value.",
            )

        metadata[field] = value

    deactivated = registry_entry.get("deactivated")
    if not isinstance(deactivated, bool):
        raise DidResolutionError(
            "invalidDidDocument",
            "The registry entry does not contain a boolean 'deactivated' value.",
        )

    metadata["deactivated"] = deactivated
    return metadata