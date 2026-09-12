import json
from pathlib import Path
from typing import Any

import pytest

from did_agent.config import AppSettings
from did_agent.credential_provisioning import (
    CAPABILITY_TOKEN_FILENAME,
    REGISTRATION_DOCUMENT_FILENAME,
    REGISTRATION_TOKEN_FILENAME,
    provision_demo_credentials,
)
from did_agent.credentials import (
    load_p256_public_key,
    verify_credential_jws,
)
from did_agent.crypto import generate_p256_key_pair
from did_agent.documents import (
    build_controller_did_document,
)
from did_agent.provisioning import write_json_document


PASSWORD = b"controller-password-value"


def prepare_environment(
    tmp_path: Path,
) -> dict[str, Any]:
    settings = AppSettings()

    identity_repository = (
        tmp_path / "did-agent-demo-identities"
    )
    agent_directory = (
        identity_repository
        / "agents"
        / settings.default_agent_id
    )
    service_directory = (
        agent_directory / "services"
    )
    service_directory.mkdir(
        parents=True,
        exist_ok=True,
    )

    controller_directory = (
        tmp_path / "controller"
    )
    controller_directory.mkdir(
        parents=True,
        exist_ok=True,
    )

    private_directory = (
        tmp_path / "private"
    )
    private_directory.mkdir(
        parents=True,
        exist_ok=True,
    )

    key_pair = generate_p256_key_pair()

    controller_document_path = (
        controller_directory / "did.json"
    )
    controller_public_key_path = (
        controller_directory
        / "controller-public.pem"
    )
    controller_private_key_path = (
        private_directory
        / "controller-private.pem"
    )

    controller_document = (
        build_controller_did_document(
            settings=settings,
            public_jwk=key_pair.public_jwk,
        )
    )

    write_json_document(
        controller_document_path,
        controller_document,
    )
    controller_public_key_path.write_bytes(
        key_pair.public_key_pem()
    )
    controller_private_key_path.write_bytes(
        key_pair.private_key_pem(
            password=PASSWORD
        )
    )

    credential_index_path = (
        service_directory / "credentials.json"
    )

    write_json_document(
        credential_index_path,
        {
            "id": (
                f"{settings.agent_did(
                    settings.default_agent_id
                )}#credentials"
            ),
            "agent": settings.agent_did(
                settings.default_agent_id
            ),
            "type": "AgentCredentialService",
            "description": (
                "Temporary credential index."
            ),
            "credentials": [],
        },
    )

    return {
        "settings": settings,
        "identity_repository": (
            identity_repository
        ),
        "agent_directory": agent_directory,
        "credential_index_path": (
            credential_index_path
        ),
        "controller_document_path": (
            controller_document_path
        ),
        "controller_public_key_path": (
            controller_public_key_path
        ),
        "controller_private_key_path": (
            controller_private_key_path
        ),
        "key_pair": key_pair,
    }


def provision(
    environment: dict[str, Any],
    password: bytes = PASSWORD,
):
    return provision_demo_credentials(
        settings=environment["settings"],
        agent_id=(
            environment["settings"].default_agent_id
        ),
        controller_private_key_password=password,
        identity_repository_directory=(
            environment["identity_repository"]
        ),
        controller_document_path=(
            environment["controller_document_path"]
        ),
        controller_public_key_path=(
            environment["controller_public_key_path"]
        ),
        controller_private_key_path=(
            environment["controller_private_key_path"]
        ),
    )


def test_provision_demo_credentials(
    tmp_path: Path,
) -> None:
    environment = prepare_environment(tmp_path)

    result = provision(environment)

    assert result.registration_document_path.is_file()
    assert result.registration_token_path.is_file()
    assert result.capability_document_path.is_file()
    assert result.capability_token_path.is_file()
    assert result.credential_index_path.is_file()

    registration_credential = json.loads(
        result.registration_document_path.read_text(
            encoding="utf-8"
        )
    )

    capability_credential = json.loads(
        result.capability_document_path.read_text(
            encoding="utf-8"
        )
    )

    public_key = load_p256_public_key(
        environment[
            "controller_public_key_path"
        ].read_bytes()
    )

    verification_method_id = (
        f"{environment['settings'].controller_did}"
        "#controller-key-1"
    )

    verified_registration = verify_credential_jws(
        token=result.registration_token_path.read_text(
            encoding="utf-8"
        ).strip(),
        public_key=public_key,
        expected_verification_method_id=(
            verification_method_id
        ),
        expected_issuer=(
            environment["settings"].controller_did
        ),
        expected_subject=(
            environment["settings"].agent_did(
                environment[
                    "settings"
                ].default_agent_id
            )
        ),
    )

    verified_capability = verify_credential_jws(
        token=result.capability_token_path.read_text(
            encoding="utf-8"
        ).strip(),
        public_key=public_key,
        expected_verification_method_id=(
            verification_method_id
        ),
        expected_issuer=(
            environment["settings"].controller_did
        ),
        expected_subject=(
            environment["settings"].agent_did(
                environment[
                    "settings"
                ].default_agent_id
            )
        ),
    )

    assert (
        verified_registration.credential
        == registration_credential
    )
    assert (
        verified_capability.credential
        == capability_credential
    )

    credential_index = json.loads(
        result.credential_index_path.read_text(
            encoding="utf-8"
        )
    )

    assert len(credential_index["credentials"]) == 2
    assert credential_index["credentials"][0]["type"] == (
        "AgentRegistrationCredential"
    )
    assert credential_index["credentials"][1]["type"] == (
        "AgentCapabilityCredential"
    )

    assert credential_index["credentials"][0][
        "format"
    ] == "application/vc+jwt"

    public_files = list(
        environment[
            "identity_repository"
        ].rglob("*")
    )

    assert not any(
        "private" in path.name.lower()
        for path in public_files
    )


def test_rejects_incorrect_password(
    tmp_path: Path,
) -> None:
    environment = prepare_environment(tmp_path)

    with pytest.raises(ValueError):
        provision(
            environment,
            password=b"incorrect-password",
        )

    credential_directory = (
        environment["agent_directory"]
        / "credentials"
    )

    assert not credential_directory.exists()

    credential_index = json.loads(
        environment[
            "credential_index_path"
        ].read_text(encoding="utf-8")
    )
    assert credential_index["credentials"] == []


def test_rejects_mismatched_private_key(
    tmp_path: Path,
) -> None:
    environment = prepare_environment(tmp_path)
    different_key_pair = generate_p256_key_pair()

    environment[
        "controller_private_key_path"
    ].write_bytes(
        different_key_pair.private_key_pem(
            password=PASSWORD
        )
    )

    with pytest.raises(
        ValueError,
        match="private key does not match",
    ):
        provision(environment)

    assert not (
        environment["agent_directory"]
        / "credentials"
    ).exists()


def test_refuses_to_overwrite_credential(
    tmp_path: Path,
) -> None:
    environment = prepare_environment(tmp_path)

    credential_directory = (
        environment["agent_directory"]
        / "credentials"
    )
    credential_directory.mkdir()

    existing_path = (
        credential_directory
        / REGISTRATION_DOCUMENT_FILENAME
    )
    existing_path.write_text(
        "existing-content",
        encoding="utf-8",
    )

    with pytest.raises(
        FileExistsError,
        match="refusing to overwrite",
    ):
        provision(environment)

    assert existing_path.read_text(
        encoding="utf-8"
    ) == "existing-content"


def test_refuses_non_empty_credential_index(
    tmp_path: Path,
) -> None:
    environment = prepare_environment(tmp_path)

    credential_index = json.loads(
        environment[
            "credential_index_path"
        ].read_text(encoding="utf-8")
    )
    credential_index["credentials"] = [
        {
            "id": "existing-credential",
        }
    ]

    write_json_document(
        environment["credential_index_path"],
        credential_index,
    )

    with pytest.raises(
        FileExistsError,
        match="non-empty credential index",
    ):
        provision(environment)

    assert not (
        environment["agent_directory"]
        / "credentials"
    ).exists()


def test_rejects_wrong_credential_service_id(
    tmp_path: Path,
) -> None:
    environment = prepare_environment(tmp_path)

    credential_index = json.loads(
        environment[
            "credential_index_path"
        ].read_text(encoding="utf-8")
    )
    credential_index["id"] = "unexpected-service"

    write_json_document(
        environment["credential_index_path"],
        credential_index,
    )

    with pytest.raises(
        ValueError,
        match="credential index id",
    ):
        provision(environment)

    assert not (
        environment["agent_directory"]
        / "credentials"
    ).exists()