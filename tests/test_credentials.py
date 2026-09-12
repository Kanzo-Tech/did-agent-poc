import json

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from did_agent.credentials import (
    AGENT_CREDENTIAL_CONTEXT,
    VC_V2_CONTEXT,
    build_agent_capability_credential,
    build_agent_registration_credential,
    load_p256_private_key,
    load_p256_public_key,
    sign_credential_jws,
    verify_credential_jws,
)
from did_agent.crypto import (
    b64url_encode,
    generate_p256_key_pair,
)
from did_agent.validation import b64url_decode


CONTROLLER_DID = (
    "did:web:raw.githubusercontent.com:"
    "Kanzo-Tech:did-agent-poc:main:demo:controller"
)

AGENT_DID = (
    "did:agent:web:raw.githubusercontent.com:"
    "Kanzo-Tech:did-agent-poc:main:demo:controller:planner-01"
)

VERIFICATION_METHOD_ID = (
    f"{CONTROLLER_DID}#controller-key-1"
)

VALID_FROM = "2026-09-12T11:30:59Z"
VALID_UNTIL = "2027-09-12T11:30:59Z"

REGISTRATION_CREDENTIAL_ID = (
    "urn:uuid:5e3a0ebd-1b9a-4b4b-b0ed-7dcc61b5d0b1"
)

CAPABILITY_CREDENTIAL_ID = (
    "urn:uuid:c32a2a5f-efb2-4d15-a0bf-08a12ce6c822"
)


def make_registration_credential() -> dict:
    return build_agent_registration_credential(
        credential_id=REGISTRATION_CREDENTIAL_ID,
        issuer_did=CONTROLLER_DID,
        agent_did=AGENT_DID,
        valid_from=VALID_FROM,
        valid_until=VALID_UNTIL,
        profiles=["basic"],
        registration_status="active",
    )


def make_capability_credential() -> dict:
    return build_agent_capability_credential(
        credential_id=CAPABILITY_CREDENTIAL_ID,
        issuer_did=CONTROLLER_DID,
        agent_did=AGENT_DID,
        valid_from=VALID_FROM,
        valid_until=VALID_UNTIL,
        capability_id=(
            "urn:kanzo:did-agent:capability:"
            "task-planning"
        ),
        capability_name="Task planning",
        actions=["plan"],
        service_id=f"{AGENT_DID}#interaction",
    )


def test_build_agent_registration_credential() -> None:
    credential = make_registration_credential()

    assert credential["@context"] == [
        VC_V2_CONTEXT,
        AGENT_CREDENTIAL_CONTEXT,
    ]

    assert credential["id"] == REGISTRATION_CREDENTIAL_ID
    assert credential["type"] == [
        "VerifiableCredential",
        "AgentRegistrationCredential",
    ]
    assert credential["issuer"] == CONTROLLER_DID
    assert credential["validFrom"] == VALID_FROM
    assert credential["validUntil"] == VALID_UNTIL

    assert credential["credentialSubject"] == {
        "id": AGENT_DID,
        "governedBy": CONTROLLER_DID,
        "agentProfile": ["basic"],
        "registrationStatus": "active",
    }


def test_build_agent_capability_credential() -> None:
    credential = make_capability_credential()

    assert credential["type"] == [
        "VerifiableCredential",
        "AgentCapabilityCredential",
    ]

    assert credential["credentialSubject"] == {
        "id": AGENT_DID,
        "capability": [
            {
                "id": (
                    "urn:kanzo:did-agent:capability:"
                    "task-planning"
                ),
                "name": "Task planning",
                "action": ["plan"],
                "service": f"{AGENT_DID}#interaction",
            }
        ],
    }


def test_sign_and_verify_credential() -> None:
    key_pair = generate_p256_key_pair()
    credential = make_registration_credential()

    token = sign_credential_jws(
        credential=credential,
        private_key=key_pair.private_key,
        verification_method_id=VERIFICATION_METHOD_ID,
    )

    verified = verify_credential_jws(
        token=token,
        public_key=key_pair.public_key,
        expected_verification_method_id=(
            VERIFICATION_METHOD_ID
        ),
        expected_issuer=CONTROLLER_DID,
        expected_subject=AGENT_DID,
    )

    assert verified.protected_header == {
        "alg": "ES256",
        "kid": VERIFICATION_METHOD_ID,
        "typ": "vc+jwt",
        "cty": "vc",
    }
    assert verified.credential == credential


def test_jws_uses_raw_es256_signature() -> None:
    key_pair = generate_p256_key_pair()

    token = sign_credential_jws(
        credential=make_registration_credential(),
        private_key=key_pair.private_key,
        verification_method_id=VERIFICATION_METHOD_ID,
    )

    signature_segment = token.split(".")[2]
    raw_signature = b64url_decode(signature_segment)

    assert len(raw_signature) == 64


def test_rejects_modified_payload() -> None:
    key_pair = generate_p256_key_pair()

    token = sign_credential_jws(
        credential=make_registration_credential(),
        private_key=key_pair.private_key,
        verification_method_id=VERIFICATION_METHOD_ID,
    )

    header_segment, payload_segment, signature_segment = (
        token.split(".")
    )

    payload = json.loads(
        b64url_decode(payload_segment)
    )
    payload["credentialSubject"][
        "registrationStatus"
    ] = "suspended"

    modified_payload_segment = b64url_encode(
        json.dumps(
            payload,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
    )

    modified_token = (
        f"{header_segment}."
        f"{modified_payload_segment}."
        f"{signature_segment}"
    )

    with pytest.raises(
        ValueError,
        match="signature is not valid",
    ):
        verify_credential_jws(
            token=modified_token,
            public_key=key_pair.public_key,
        )


def test_rejects_different_public_key() -> None:
    signer_key_pair = generate_p256_key_pair()
    different_key_pair = generate_p256_key_pair()

    token = sign_credential_jws(
        credential=make_registration_credential(),
        private_key=signer_key_pair.private_key,
        verification_method_id=VERIFICATION_METHOD_ID,
    )

    with pytest.raises(
        ValueError,
        match="signature is not valid",
    ):
        verify_credential_jws(
            token=token,
            public_key=different_key_pair.public_key,
        )


def test_rejects_unexpected_verification_method() -> None:
    key_pair = generate_p256_key_pair()

    token = sign_credential_jws(
        credential=make_registration_credential(),
        private_key=key_pair.private_key,
        verification_method_id=VERIFICATION_METHOD_ID,
    )

    with pytest.raises(
        ValueError,
        match="kid does not match",
    ):
        verify_credential_jws(
            token=token,
            public_key=key_pair.public_key,
            expected_verification_method_id=(
                f"{CONTROLLER_DID}#different-key"
            ),
        )


def test_load_encrypted_private_key() -> None:
    key_pair = generate_p256_key_pair()
    password = b"correct-password-value"

    private_key_pem = key_pair.private_key_pem(
        password=password
    )

    loaded_private_key = load_p256_private_key(
        private_key_pem=private_key_pem,
        password=password,
    )

    assert (
        loaded_private_key.private_numbers()
        == key_pair.private_key.private_numbers()
    )


def test_rejects_incorrect_private_key_password() -> None:
    key_pair = generate_p256_key_pair()

    private_key_pem = key_pair.private_key_pem(
        password=b"correct-password-value"
    )

    with pytest.raises(ValueError):
        load_p256_private_key(
            private_key_pem=private_key_pem,
            password=b"incorrect-password",
        )


def test_load_public_key() -> None:
    key_pair = generate_p256_key_pair()

    loaded_public_key = load_p256_public_key(
        key_pair.public_key_pem()
    )

    assert (
        loaded_public_key.public_numbers()
        == key_pair.public_key.public_numbers()
    )


def test_rejects_invalid_validity_period() -> None:
    with pytest.raises(
        ValueError,
        match="validUntil must be later",
    ):
        build_agent_registration_credential(
            credential_id=REGISTRATION_CREDENTIAL_ID,
            issuer_did=CONTROLLER_DID,
            agent_did=AGENT_DID,
            valid_from=VALID_FROM,
            valid_until=VALID_FROM,
            profiles=["basic"],
            registration_status="active",
        )


def test_rejects_non_p256_signing_key() -> None:
    p384_private_key = ec.generate_private_key(
        ec.SECP384R1()
    )

    with pytest.raises(
        ValueError,
        match="P-256",
    ):
        sign_credential_jws(
            credential=make_registration_credential(),
            private_key=p384_private_key,
            verification_method_id=(
                VERIFICATION_METHOD_ID
            ),
        )