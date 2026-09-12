import json
import os
import tempfile
from copy import deepcopy
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from did_agent.config import (
    AppSettings,
    validate_agent_id,
)
from did_agent.credentials import (
    build_agent_capability_credential,
    build_agent_registration_credential,
    load_p256_private_key,
    load_p256_public_key,
    sign_credential_jws,
    verify_credential_jws,
)
from did_agent.provisioning import (
    ensure_paths_do_not_exist,
    validate_private_key_password,
    write_json_document,
)
from did_agent.validation import (
    validate_document_key_binding,
)


REGISTRATION_CREDENTIAL_ID = (
    "urn:uuid:5e3a0ebd-1b9a-4b4b-b0ed-7dcc61b5d0b1"
)

CAPABILITY_CREDENTIAL_ID = (
    "urn:uuid:c32a2a5f-efb2-4d15-a0bf-08a12ce6c822"
)

CAPABILITY_ID = (
    "urn:kanzo:did-agent:capability:task-planning"
)

VALID_FROM = "2026-09-12T11:30:59Z"
VALID_UNTIL = "2027-09-12T11:30:59Z"

REGISTRATION_DOCUMENT_FILENAME = (
    "agent-registration.vc.json"
)
REGISTRATION_TOKEN_FILENAME = (
    "agent-registration.vc.jwt"
)
CAPABILITY_DOCUMENT_FILENAME = (
    "agent-capability.vc.json"
)
CAPABILITY_TOKEN_FILENAME = (
    "agent-capability.vc.jwt"
)


@dataclass(frozen=True, slots=True)
class CredentialProvisioningResult:
    registration_document_path: Path
    registration_token_path: Path
    capability_document_path: Path
    capability_token_path: Path
    credential_index_path: Path


def provision_demo_credentials(
    *,
    settings: AppSettings,
    agent_id: str,
    controller_private_key_password: bytes,
    identity_repository_directory: Path = Path(
        "../did-agent-demo-identities"
    ),
    controller_document_path: Path = Path(
        "demo/controller/did.json"
    ),
    controller_public_key_path: Path = Path(
        "demo/controller/controller-public.pem"
    ),
    controller_private_key_path: Path = Path(
        "generated/private/controller/"
        "controller-private.pem"
    ),
) -> CredentialProvisioningResult:
    validate_private_key_password(
        controller_private_key_password
    )
    validated_agent_id = validate_agent_id(
        agent_id
    )

    if not identity_repository_directory.is_dir():
        raise FileNotFoundError(
            "identity repository directory does not exist: "
            f"{identity_repository_directory}"
        )

    agent_directory = (
        identity_repository_directory
        / "agents"
        / validated_agent_id
    )

    if not agent_directory.is_dir():
        raise FileNotFoundError(
            "agent identity directory does not exist: "
            f"{agent_directory}"
        )

    credential_directory = (
        agent_directory / "credentials"
    )
    service_index_path = (
        agent_directory
        / "services"
        / "credentials.json"
    )

    registration_document_path = (
        credential_directory
        / REGISTRATION_DOCUMENT_FILENAME
    )
    registration_token_path = (
        credential_directory
        / REGISTRATION_TOKEN_FILENAME
    )
    capability_document_path = (
        credential_directory
        / CAPABILITY_DOCUMENT_FILENAME
    )
    capability_token_path = (
        credential_directory
        / CAPABILITY_TOKEN_FILENAME
    )

    output_paths = (
        registration_document_path,
        registration_token_path,
        capability_document_path,
        capability_token_path,
    )

    ensure_paths_do_not_exist(output_paths)

    for required_path in (
        controller_document_path,
        controller_public_key_path,
        controller_private_key_path,
        service_index_path,
    ):
        if not required_path.is_file():
            raise FileNotFoundError(
                f"required file does not exist: "
                f"{required_path}"
            )

    controller_document = read_json_object(
        controller_document_path
    )
    credential_index = read_json_object(
        service_index_path
    )

    controller_public_key_pem = (
        controller_public_key_path.read_bytes()
    )
    controller_private_key_pem = (
        controller_private_key_path.read_bytes()
    )

    validation_result = (
        validate_document_key_binding(
            document=controller_document,
            public_key_pem=controller_public_key_pem,
            expected_did=settings.controller_did,
        )
    )

    controller_public_key = load_p256_public_key(
        controller_public_key_pem
    )
    controller_private_key = load_p256_private_key(
        private_key_pem=controller_private_key_pem,
        password=controller_private_key_password,
    )

    if (
        controller_private_key.public_key().public_numbers()
        != controller_public_key.public_numbers()
    ):
        raise ValueError(
            "controller private key does not match "
            "the published public key"
        )

    agent_did = settings.agent_did(
        validated_agent_id
    )

    registration_credential = (
        build_agent_registration_credential(
            credential_id=REGISTRATION_CREDENTIAL_ID,
            issuer_did=settings.controller_did,
            agent_did=agent_did,
            valid_from=VALID_FROM,
            valid_until=VALID_UNTIL,
            profiles=["basic"],
            registration_status="active",
        )
    )

    capability_credential = (
        build_agent_capability_credential(
            credential_id=CAPABILITY_CREDENTIAL_ID,
            issuer_did=settings.controller_did,
            agent_did=agent_did,
            valid_from=VALID_FROM,
            valid_until=VALID_UNTIL,
            capability_id=CAPABILITY_ID,
            capability_name="Task planning",
            actions=["plan"],
            service_id=f"{agent_did}#interaction",
        )
    )

    registration_token = sign_credential_jws(
        credential=registration_credential,
        private_key=controller_private_key,
        verification_method_id=(
            validation_result.verification_method_id
        ),
    )

    capability_token = sign_credential_jws(
        credential=capability_credential,
        private_key=controller_private_key,
        verification_method_id=(
            validation_result.verification_method_id
        ),
    )

    for credential, token in (
        (
            registration_credential,
            registration_token,
        ),
        (
            capability_credential,
            capability_token,
        ),
    ):
        verified_credential = verify_credential_jws(
            token=token,
            public_key=controller_public_key,
            expected_verification_method_id=(
                validation_result.verification_method_id
            ),
            expected_issuer=settings.controller_did,
            expected_subject=agent_did,
        )

        if verified_credential.credential != credential:
            raise ValueError(
                "verified credential payload does not "
                "match the generated credential"
            )

    updated_credential_index = (
        build_credential_index(
            existing_index=credential_index,
            settings=settings,
            agent_id=validated_agent_id,
            registration_credential=(
                registration_credential
            ),
            capability_credential=(
                capability_credential
            ),
        )
    )

    credential_directory.mkdir(
        parents=True,
        exist_ok=True,
    )

    created_paths: list[Path] = []

    try:
        write_json_document(
            registration_document_path,
            registration_credential,
        )
        created_paths.append(
            registration_document_path
        )

        registration_token_path.write_text(
            registration_token + "\n",
            encoding="utf-8",
        )
        created_paths.append(
            registration_token_path
        )

        write_json_document(
            capability_document_path,
            capability_credential,
        )
        created_paths.append(
            capability_document_path
        )

        capability_token_path.write_text(
            capability_token + "\n",
            encoding="utf-8",
        )
        created_paths.append(
            capability_token_path
        )

        write_json_document_atomic(
            service_index_path,
            updated_credential_index,
        )

    except Exception:
        for created_path in created_paths:
            created_path.unlink(missing_ok=True)

        raise

    return CredentialProvisioningResult(
        registration_document_path=(
            registration_document_path
        ),
        registration_token_path=(
            registration_token_path
        ),
        capability_document_path=(
            capability_document_path
        ),
        capability_token_path=(
            capability_token_path
        ),
        credential_index_path=service_index_path,
    )


def build_credential_index(
    *,
    existing_index: dict[str, Any],
    settings: AppSettings,
    agent_id: str,
    registration_credential: dict[str, Any],
    capability_credential: dict[str, Any],
) -> dict[str, Any]:
    validated_agent_id = validate_agent_id(
        agent_id
    )
    agent_did = settings.agent_did(
        validated_agent_id
    )

    expected_service_id = (
        f"{agent_did}#credentials"
    )

    if existing_index.get("id") != expected_service_id:
        raise ValueError(
            "credential index id does not match "
            "the agent credential service"
        )

    if existing_index.get("agent") != agent_did:
        raise ValueError(
            "credential index agent does not match "
            "the expected agent"
        )

    if (
        existing_index.get("type")
        != "AgentCredentialService"
    ):
        raise ValueError(
            "credential index has an unexpected type"
        )

    existing_credentials = existing_index.get(
        "credentials"
    )

    if not isinstance(existing_credentials, list):
        raise ValueError(
            "credential index must contain "
            "a credentials array"
        )

    if existing_credentials:
        raise FileExistsError(
            "refusing to replace a non-empty "
            "credential index"
        )

    registration_base_url = (
        _credential_directory_url(
            settings=settings,
            agent_id=validated_agent_id,
        )
    )

    updated_index = deepcopy(existing_index)
    updated_index["credentials"] = [
        _credential_index_entry(
            credential=registration_credential,
            document_url=(
                f"{registration_base_url}/"
                f"{REGISTRATION_DOCUMENT_FILENAME}"
            ),
            token_url=(
                f"{registration_base_url}/"
                f"{REGISTRATION_TOKEN_FILENAME}"
            ),
        ),
        _credential_index_entry(
            credential=capability_credential,
            document_url=(
                f"{registration_base_url}/"
                f"{CAPABILITY_DOCUMENT_FILENAME}"
            ),
            token_url=(
                f"{registration_base_url}/"
                f"{CAPABILITY_TOKEN_FILENAME}"
            ),
        ),
    ]

    return updated_index


def read_json_object(
    path: Path,
) -> dict[str, Any]:
    try:
        value = json.loads(
            path.read_text(encoding="utf-8")
        )
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"file does not contain valid JSON: {path}"
        ) from exc

    if not isinstance(value, dict):
        raise ValueError(
            f"JSON root must be an object: {path}"
        )

    return value


def write_json_document_atomic(
    path: Path,
    document: dict[str, Any],
) -> None:
    file_descriptor, temporary_name = (
        tempfile.mkstemp(
            prefix=f".{path.name}.",
            suffix=".tmp",
            dir=path.parent,
        )
    )
    temporary_path = Path(temporary_name)

    try:
        with os.fdopen(
            file_descriptor,
            mode="w",
            encoding="utf-8",
            newline="\n",
        ) as temporary_file:
            json.dump(
                document,
                temporary_file,
                indent=2,
                ensure_ascii=False,
            )
            temporary_file.write("\n")

        os.replace(
            temporary_path,
            path,
        )

    except Exception:
        temporary_path.unlink(missing_ok=True)
        raise


def _credential_index_entry(
    *,
    credential: dict[str, Any],
    document_url: str,
    token_url: str,
) -> dict[str, Any]:
    credential_types = credential["type"]

    return {
        "id": credential["id"],
        "type": credential_types[-1],
        "issuer": credential["issuer"],
        "format": "application/vc+jwt",
        "credentialUrl": token_url,
        "unsecuredCredentialUrl": document_url,
    }


def _credential_directory_url(
    *,
    settings: AppSettings,
    agent_id: str,
) -> str:
    agent_document_url = (
        settings.agent_document_url(agent_id)
    )
    agent_base_url = agent_document_url.rsplit(
        "/",
        maxsplit=1,
    )[0]

    return f"{agent_base_url}/credentials"