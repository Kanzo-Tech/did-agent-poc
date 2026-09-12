import json
from copy import deepcopy
from pathlib import Path
from typing import Any

import pytest

from did_agent.config import AppSettings
from did_agent.credential_verification import (
    verify_credential_file,
    verify_credential_with_controller_document,
)
from did_agent.credentials import (
    build_agent_registration_credential,
    sign_credential_jws,
)
from did_agent.crypto import generate_p256_key_pair
from did_agent.documents import (
    build_controller_did_document,
)


VALID_FROM = "2026-09-12T11:30:59Z"
VALID_UNTIL = "2027-09-12T11:30:59Z"

CREDENTIAL_ID = (
    "urn:uuid:5e3a0ebd-1b9a-4b4b-b0ed-7dcc61b5d0b1"
)


def make_signed_credential() -> dict[str, Any]:
    settings = AppSettings()
    key_pair = generate_p256_key_pair()

    agent_did = settings.agent_did(
        settings.default_agent_id
    )
    verification_method_id = (
        f"{settings.controller_did}"
        "#controller-key-1"
    )

    controller_document = (
        build_controller_did_document(
            settings=settings,
            public_jwk=key_pair.public_jwk,
        )
    )

    credential = (
        build_agent_registration_credential(
            credential_id=CREDENTIAL_ID,
            issuer_did=settings.controller_did,
            agent_did=agent_did,
            valid_from=VALID_FROM,
            valid_until=VALID_UNTIL,
            profiles=["basic"],
            registration_status="active",
        )
    )

    token = sign_credential_jws(
        credential=credential,
        private_key=key_pair.private_key,
        verification_method_id=(
            verification_method_id
        ),
    )

    return {
        "settings": settings,
        "key_pair": key_pair,
        "agent_did": agent_did,
        "verification_method_id": (
            verification_method_id
        ),
        "controller_document": (
            controller_document
        ),
        "credential": credential,
        "token": token,
    }


def test_verify_with_controller_document() -> None:
    resources = make_signed_credential()

    verified = (
        verify_credential_with_controller_document(
            token=resources["token"],
            controller_document=(
                resources["controller_document"]
            ),
            expected_issuer=(
                resources["settings"].controller_did
            ),
            expected_subject=(
                resources["agent_did"]
            ),
        )
    )

    assert verified.credential == (
        resources["credential"]
    )
    assert verified.protected_header["kid"] == (
        resources["verification_method_id"]
    )


def test_verify_credential_file(
    tmp_path: Path,
) -> None:
    resources = make_signed_credential()

    credential_path = (
        tmp_path / "credential.vc.jwt"
    )
    controller_document_path = (
        tmp_path / "controller-did.json"
    )

    credential_path.write_text(
        resources["token"] + "\n",
        encoding="utf-8",
    )
    controller_document_path.write_text(
        json.dumps(
            resources["controller_document"],
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    verified = verify_credential_file(
        credential_path=credential_path,
        controller_document_path=(
            controller_document_path
        ),
        expected_issuer=(
            resources["settings"].controller_did
        ),
        expected_subject=(
            resources["agent_did"]
        ),
    )

    assert verified.credential["id"] == (
        CREDENTIAL_ID
    )


def test_rejects_method_not_authorized_for_assertion() -> None:
    resources = make_signed_credential()

    controller_document = deepcopy(
        resources["controller_document"]
    )
    controller_document["assertionMethod"] = []

    with pytest.raises(
        ValueError,
        match="not authorized for assertionMethod",
    ):
        verify_credential_with_controller_document(
            token=resources["token"],
            controller_document=(
                controller_document
            ),
            expected_issuer=(
                resources["settings"].controller_did
            ),
            expected_subject=(
                resources["agent_did"]
            ),
        )


def test_rejects_unexpected_controller_document() -> None:
    resources = make_signed_credential()

    controller_document = deepcopy(
        resources["controller_document"]
    )
    controller_document["id"] = (
        "did:web:example.com"
    )

    with pytest.raises(
        ValueError,
        match="does not match the expected issuer",
    ):
        verify_credential_with_controller_document(
            token=resources["token"],
            controller_document=(
                controller_document
            ),
            expected_issuer=(
                resources["settings"].controller_did
            ),
            expected_subject=(
                resources["agent_did"]
            ),
        )


def test_rejects_different_public_jwk() -> None:
    resources = make_signed_credential()
    different_key_pair = generate_p256_key_pair()

    controller_document = deepcopy(
        resources["controller_document"]
    )
    controller_document["verificationMethod"][0][
        "publicKeyJwk"
    ] = different_key_pair.public_jwk

    with pytest.raises(
        ValueError,
        match="signature is not valid",
    ):
        verify_credential_with_controller_document(
            token=resources["token"],
            controller_document=(
                controller_document
            ),
            expected_issuer=(
                resources["settings"].controller_did
            ),
            expected_subject=(
                resources["agent_did"]
            ),
        )


def test_rejects_kid_outside_expected_issuer() -> None:
    resources = make_signed_credential()

    token = sign_credential_jws(
        credential=resources["credential"],
        private_key=(
            resources["key_pair"].private_key
        ),
        verification_method_id=(
            "did:web:example.com#key-1"
        ),
    )

    with pytest.raises(
        ValueError,
        match="not controlled by the expected issuer",
    ):
        verify_credential_with_controller_document(
            token=token,
            controller_document=(
                resources["controller_document"]
            ),
            expected_issuer=(
                resources["settings"].controller_did
            ),
            expected_subject=(
                resources["agent_did"]
            ),
        )