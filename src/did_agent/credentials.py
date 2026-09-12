import base64
import json
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

from did_agent.crypto import (
    P256_COORDINATE_SIZE,
    b64url_encode,
)


VC_V2_CONTEXT = "https://www.w3.org/ns/credentials/v2"

AGENT_VOCABULARY = "urn:kanzo:did-agent:v1#"

AGENT_CREDENTIAL_CONTEXT: dict[str, Any] = {
    "AgentRegistrationCredential": (
        f"{AGENT_VOCABULARY}AgentRegistrationCredential"
    ),
    "AgentCapabilityCredential": (
        f"{AGENT_VOCABULARY}AgentCapabilityCredential"
    ),
    "governedBy": {
        "@id": f"{AGENT_VOCABULARY}governedBy",
        "@type": "@id",
    },
    "agentProfile": {
        "@id": f"{AGENT_VOCABULARY}agentProfile",
        "@container": "@set",
    },
    "registrationStatus": (
        f"{AGENT_VOCABULARY}registrationStatus"
    ),
    "capability": {
        "@id": f"{AGENT_VOCABULARY}capability",
        "@container": "@set",
    },
    "action": {
        "@id": f"{AGENT_VOCABULARY}action",
        "@container": "@set",
    },
    "service": {
        "@id": f"{AGENT_VOCABULARY}service",
        "@type": "@id",
    },
}


@dataclass(frozen=True, slots=True)
class VerifiedCredential:
    protected_header: dict[str, Any]
    credential: dict[str, Any]


def build_agent_registration_credential(
    *,
    credential_id: str,
    issuer_did: str,
    agent_did: str,
    valid_from: str,
    valid_until: str,
    profiles: list[str],
    registration_status: str,
) -> dict[str, Any]:
    _require_non_empty_string(
        credential_id,
        "credential_id",
    )
    _require_non_empty_string(
        issuer_did,
        "issuer_did",
    )
    _require_non_empty_string(
        agent_did,
        "agent_did",
    )
    _require_non_empty_strings(
        profiles,
        "profiles",
    )
    _require_non_empty_string(
        registration_status,
        "registration_status",
    )

    credential = _build_base_credential(
        credential_id=credential_id,
        credential_type="AgentRegistrationCredential",
        issuer_did=issuer_did,
        valid_from=valid_from,
        valid_until=valid_until,
        credential_subject={
            "id": agent_did,
            "governedBy": issuer_did,
            "agentProfile": profiles,
            "registrationStatus": registration_status,
        },
    )

    validate_credential_structure(credential)
    return credential


def build_agent_capability_credential(
    *,
    credential_id: str,
    issuer_did: str,
    agent_did: str,
    valid_from: str,
    valid_until: str,
    capability_id: str,
    capability_name: str,
    actions: list[str],
    service_id: str,
) -> dict[str, Any]:
    _require_non_empty_string(
        credential_id,
        "credential_id",
    )
    _require_non_empty_string(
        issuer_did,
        "issuer_did",
    )
    _require_non_empty_string(
        agent_did,
        "agent_did",
    )
    _require_non_empty_string(
        capability_id,
        "capability_id",
    )
    _require_non_empty_string(
        capability_name,
        "capability_name",
    )
    _require_non_empty_strings(
        actions,
        "actions",
    )
    _require_non_empty_string(
        service_id,
        "service_id",
    )

    credential = _build_base_credential(
        credential_id=credential_id,
        credential_type="AgentCapabilityCredential",
        issuer_did=issuer_did,
        valid_from=valid_from,
        valid_until=valid_until,
        credential_subject={
            "id": agent_did,
            "capability": [
                {
                    "id": capability_id,
                    "name": capability_name,
                    "action": actions,
                    "service": service_id,
                }
            ],
        },
    )

    validate_credential_structure(credential)
    return credential


def sign_credential_jws(
    *,
    credential: dict[str, Any],
    private_key: ec.EllipticCurvePrivateKey,
    verification_method_id: str,
) -> str:
    validate_credential_structure(credential)
    _validate_p256_private_key(private_key)
    _require_non_empty_string(
        verification_method_id,
        "verification_method_id",
    )

    protected_header = {
        "alg": "ES256",
        "kid": verification_method_id,
        "typ": "vc+jwt",
        "cty": "vc",
    }

    protected_segment = _encode_json_segment(
        protected_header
    )
    payload_segment = _encode_json_segment(
        credential
    )

    signing_input = (
        f"{protected_segment}.{payload_segment}"
    ).encode("ascii")

    der_signature = private_key.sign(
        signing_input,
        ec.ECDSA(hashes.SHA256()),
    )

    r_value, s_value = decode_dss_signature(
        der_signature
    )

    raw_signature = (
        r_value.to_bytes(
            P256_COORDINATE_SIZE,
            byteorder="big",
        )
        + s_value.to_bytes(
            P256_COORDINATE_SIZE,
            byteorder="big",
        )
    )

    signature_segment = b64url_encode(raw_signature)

    return (
        f"{protected_segment}."
        f"{payload_segment}."
        f"{signature_segment}"
    )


def verify_credential_jws(
    *,
    token: str,
    public_key: ec.EllipticCurvePublicKey,
    expected_verification_method_id: str | None = None,
    expected_issuer: str | None = None,
    expected_subject: str | None = None,
) -> VerifiedCredential:
    _validate_p256_public_key(public_key)

    if not isinstance(token, str):
        raise ValueError("token must be a string")

    segments = token.split(".")
    if len(segments) != 3:
        raise ValueError(
            "credential JWS must contain exactly three segments"
        )

    protected_segment, payload_segment, signature_segment = (
        segments
    )

    protected_header = _decode_json_segment(
        protected_segment,
        "protected header",
    )

    if protected_header.get("alg") != "ES256":
        raise ValueError(
            "credential JWS must use ES256"
        )

    if protected_header.get("typ") != "vc+jwt":
        raise ValueError(
            "credential JWS must use typ 'vc+jwt'"
        )

    if protected_header.get("cty") != "vc":
        raise ValueError(
            "credential JWS must use cty 'vc'"
        )

    verification_method_id = protected_header.get("kid")
    if (
        not isinstance(verification_method_id, str)
        or not verification_method_id
    ):
        raise ValueError(
            "credential JWS must contain a valid kid"
        )

    if (
        expected_verification_method_id is not None
        and verification_method_id
        != expected_verification_method_id
    ):
        raise ValueError(
            "credential JWS kid does not match "
            "the expected verification method"
        )

    raw_signature = _b64url_decode(
        signature_segment,
        "signature",
    )

    expected_signature_size = (
        P256_COORDINATE_SIZE * 2
    )

    if len(raw_signature) != expected_signature_size:
        raise ValueError(
            "ES256 signature must contain exactly 64 bytes"
        )

    r_value = int.from_bytes(
        raw_signature[:P256_COORDINATE_SIZE],
        byteorder="big",
    )
    s_value = int.from_bytes(
        raw_signature[P256_COORDINATE_SIZE:],
        byteorder="big",
    )

    der_signature = encode_dss_signature(
        r_value,
        s_value,
    )

    signing_input = (
        f"{protected_segment}.{payload_segment}"
    ).encode("ascii")

    try:
        public_key.verify(
            der_signature,
            signing_input,
            ec.ECDSA(hashes.SHA256()),
        )
    except InvalidSignature as exc:
        raise ValueError(
            "credential JWS signature is not valid"
        ) from exc

    credential = _decode_json_segment(
        payload_segment,
        "credential payload",
    )

    validate_credential_structure(credential)

    if (
        expected_issuer is not None
        and credential.get("issuer") != expected_issuer
    ):
        raise ValueError(
            "credential issuer does not match "
            "the expected issuer"
        )

    credential_subject = credential["credentialSubject"]

    if (
        expected_subject is not None
        and credential_subject.get("id")
        != expected_subject
    ):
        raise ValueError(
            "credential subject does not match "
            "the expected subject"
        )

    return VerifiedCredential(
        protected_header=protected_header,
        credential=credential,
    )


def load_p256_private_key(
    *,
    private_key_pem: bytes,
    password: bytes | None,
) -> ec.EllipticCurvePrivateKey:
    private_key = serialization.load_pem_private_key(
        private_key_pem,
        password=password,
    )

    if not isinstance(
        private_key,
        ec.EllipticCurvePrivateKey,
    ):
        raise ValueError(
            "PEM does not contain an EC private key"
        )

    _validate_p256_private_key(private_key)
    return private_key


def load_p256_public_key(
    public_key_pem: bytes,
) -> ec.EllipticCurvePublicKey:
    public_key = serialization.load_pem_public_key(
        public_key_pem
    )

    if not isinstance(
        public_key,
        ec.EllipticCurvePublicKey,
    ):
        raise ValueError(
            "PEM does not contain an EC public key"
        )

    _validate_p256_public_key(public_key)
    return public_key


def validate_credential_structure(
    credential: dict[str, Any],
) -> None:
    if not isinstance(credential, dict):
        raise ValueError(
            "credential must be a JSON object"
        )

    contexts = credential.get("@context")
    if (
        not isinstance(contexts, list)
        or not contexts
        or contexts[0] != VC_V2_CONTEXT
    ):
        raise ValueError(
            "credential must use the VC Data Model v2 context"
        )

    credential_id = credential.get("id")
    _require_non_empty_string(
        credential_id,
        "credential id",
    )

    credential_types = credential.get("type")
    if (
        not isinstance(credential_types, list)
        or "VerifiableCredential"
        not in credential_types
        or len(credential_types) < 2
    ):
        raise ValueError(
            "credential must declare VerifiableCredential "
            "and a specific credential type"
        )

    issuer = credential.get("issuer")
    _require_non_empty_string(
        issuer,
        "credential issuer",
    )

    credential_subject = credential.get(
        "credentialSubject"
    )

    if not isinstance(credential_subject, dict):
        raise ValueError(
            "credentialSubject must be a JSON object"
        )

    _require_non_empty_string(
        credential_subject.get("id"),
        "credential subject id",
    )

    valid_from = _parse_timestamp(
        credential.get("validFrom"),
        "validFrom",
    )
    valid_until = _parse_timestamp(
        credential.get("validUntil"),
        "validUntil",
    )

    if valid_until <= valid_from:
        raise ValueError(
            "validUntil must be later than validFrom"
        )


def _build_base_credential(
    *,
    credential_id: str,
    credential_type: str,
    issuer_did: str,
    valid_from: str,
    valid_until: str,
    credential_subject: dict[str, Any],
) -> dict[str, Any]:
    return {
        "@context": [
            VC_V2_CONTEXT,
            AGENT_CREDENTIAL_CONTEXT,
        ],
        "id": credential_id,
        "type": [
            "VerifiableCredential",
            credential_type,
        ],
        "issuer": issuer_did,
        "validFrom": valid_from,
        "validUntil": valid_until,
        "credentialSubject": credential_subject,
    }


def _encode_json_segment(
    value: dict[str, Any],
) -> str:
    encoded_value = json.dumps(
        value,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")

    return b64url_encode(encoded_value)


def _decode_json_segment(
    segment: str,
    segment_name: str,
) -> dict[str, Any]:
    decoded_value = _b64url_decode(
        segment,
        segment_name,
    )

    try:
        value = json.loads(decoded_value)
    except (
        json.JSONDecodeError,
        UnicodeDecodeError,
    ) as exc:
        raise ValueError(
            f"{segment_name} is not valid JSON"
        ) from exc

    if not isinstance(value, dict):
        raise ValueError(
            f"{segment_name} must contain a JSON object"
        )

    return value


def _b64url_decode(
    value: str,
    value_name: str,
) -> bytes:
    if not isinstance(value, str) or not value:
        raise ValueError(
            f"{value_name} must be a non-empty string"
        )

    padding = "=" * (-len(value) % 4)

    try:
        return base64.urlsafe_b64decode(
            (value + padding).encode("ascii")
        )
    except (ValueError, UnicodeEncodeError) as exc:
        raise ValueError(
            f"{value_name} is not valid base64url"
        ) from exc


def _parse_timestamp(
    value: Any,
    field_name: str,
) -> datetime:
    _require_non_empty_string(
        value,
        field_name,
    )

    normalized_value = value.replace(
        "Z",
        "+00:00",
    )

    try:
        timestamp = datetime.fromisoformat(
            normalized_value
        )
    except ValueError as exc:
        raise ValueError(
            f"{field_name} must be an ISO 8601 timestamp"
        ) from exc

    if timestamp.tzinfo is None:
        raise ValueError(
            f"{field_name} must include a timezone"
        )

    return timestamp


def _validate_p256_private_key(
    private_key: ec.EllipticCurvePrivateKey,
) -> None:
    if not isinstance(
        private_key.curve,
        ec.SECP256R1,
    ):
        raise ValueError(
            "private key must use the P-256 curve"
        )


def _validate_p256_public_key(
    public_key: ec.EllipticCurvePublicKey,
) -> None:
    if not isinstance(
        public_key.curve,
        ec.SECP256R1,
    ):
        raise ValueError(
            "public key must use the P-256 curve"
        )


def _require_non_empty_string(
    value: Any,
    field_name: str,
) -> None:
    if not isinstance(value, str) or not value:
        raise ValueError(
            f"{field_name} must be a non-empty string"
        )


def _require_non_empty_strings(
    values: Any,
    field_name: str,
) -> None:
    if (
        not isinstance(values, list)
        or not values
        or any(
            not isinstance(value, str) or not value
            for value in values
        )
    ):
        raise ValueError(
            f"{field_name} must be a non-empty "
            "list of strings"
        )