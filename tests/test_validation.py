import json
from pathlib import Path

import pytest

from did_agent.config import AppSettings
from did_agent.crypto import generate_p256_key_pair
from did_agent.documents import (
    build_agent_did_document,
)
from did_agent.validation import (
    validate_artifact_files,
    validate_document_key_binding,
)


settings = AppSettings()


def create_agent_artifacts():
    key_pair = generate_p256_key_pair()
    document = build_agent_did_document(
        settings=settings,
        agent_id="planner-01",
        public_jwk=key_pair.public_jwk,
    )

    return key_pair, document


def test_valid_agent_key_binding() -> None:
    key_pair, document = create_agent_artifacts()

    result = validate_document_key_binding(
        document=document,
        public_key_pem=key_pair.public_key_pem(),
        expected_did=settings.agent_did("planner-01"),
        expected_controller=settings.controller_did,
    )

    assert result.did == settings.agent_did("planner-01")


def test_key_binding_rejects_different_public_key() -> None:
    _, document = create_agent_artifacts()
    different_key_pair = generate_p256_key_pair()

    with pytest.raises(
        ValueError,
        match="does not match",
    ):
        validate_document_key_binding(
            document=document,
            public_key_pem=(
                different_key_pair.public_key_pem()
            ),
            expected_did=(
                settings.agent_did("planner-01")
            ),
            expected_controller=settings.controller_did,
        )


def test_key_binding_rejects_wrong_did() -> None:
    key_pair, document = create_agent_artifacts()

    with pytest.raises(
        ValueError,
        match="id does not match",
    ):
        validate_document_key_binding(
            document=document,
            public_key_pem=key_pair.public_key_pem(),
            expected_did="did:agent:invalid",
        )


def test_artifact_file_validation(
    tmp_path: Path,
) -> None:
    key_pair, document = create_agent_artifacts()
    document_path = tmp_path / "did.json"
    public_key_path = tmp_path / "public.pem"

    document_path.write_text(
        json.dumps(document),
        encoding="utf-8",
    )
    public_key_path.write_bytes(
        key_pair.public_key_pem()
    )

    result = validate_artifact_files(
        document_path=document_path,
        public_key_path=public_key_path,
        expected_did=settings.agent_did("planner-01"),
        expected_controller=settings.controller_did,
    )

    assert result.verification_method_id.endswith(
        "#p256-key-1"
    )