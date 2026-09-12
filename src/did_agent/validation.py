import base64
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from did_agent.crypto import P256_COORDINATE_SIZE
from did_agent.documents import validate_p256_public_jwk


@dataclass(frozen=True, slots=True)
class ArtifactValidationResult:
    did: str
    verification_method_id: str


def b64url_decode(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)

    return base64.urlsafe_b64decode(value + padding)


def validate_document_key_binding(
    document: dict[str, Any],
    public_key_pem: bytes,
    expected_did: str,
    expected_controller: str | None = None,
) -> ArtifactValidationResult:
    if document.get("id") != expected_did:
        raise ValueError(
            "DID Document id does not match expected DID"
        )

    if (
        expected_controller is not None
        and document.get("controller") != expected_controller
    ):
        raise ValueError(
            "DID Document controller does not match "
            "expected controller"
        )

    verification_methods = document.get(
        "verificationMethod"
    )

    if (
        not isinstance(verification_methods, list)
        or len(verification_methods) != 1
    ):
        raise ValueError(
            "exactly one verification method is required "
            "by the Q3 profile"
        )

    verification_method = verification_methods[0]
    public_jwk = verification_method.get("publicKeyJwk")

    if not isinstance(public_jwk, dict):
        raise ValueError(
            "verification method must contain publicKeyJwk"
        )

    validate_p256_public_jwk(public_jwk)

    x_bytes = b64url_decode(public_jwk["x"])
    y_bytes = b64url_decode(public_jwk["y"])

    if (
        len(x_bytes) != P256_COORDINATE_SIZE
        or len(y_bytes) != P256_COORDINATE_SIZE
    ):
        raise ValueError(
            "P-256 coordinates must contain exactly 32 bytes"
        )

    pem_public_key = serialization.load_pem_public_key(
        public_key_pem
    )

    if not isinstance(
        pem_public_key,
        ec.EllipticCurvePublicKey,
    ):
        raise ValueError("PEM key is not an EC public key")

    if not isinstance(
        pem_public_key.curve,
        ec.SECP256R1,
    ):
        raise ValueError("PEM key does not use P-256")

    jwk_public_numbers = ec.EllipticCurvePublicNumbers(
        x=int.from_bytes(x_bytes, byteorder="big"),
        y=int.from_bytes(y_bytes, byteorder="big"),
        curve=ec.SECP256R1(),
    )

    if (
        jwk_public_numbers
        != pem_public_key.public_numbers()
    ):
        raise ValueError(
            "public JWK does not match the PEM public key"
        )

    verification_method_id = verification_method.get("id")

    if not isinstance(verification_method_id, str):
        raise ValueError(
            "verification method must contain an id"
        )

    for relationship in (
        "authentication",
        "assertionMethod",
    ):
        references = document.get(relationship)

        if (
            not isinstance(references, list)
            or verification_method_id not in references
        ):
            raise ValueError(
                f"{relationship} does not reference "
                "the verification method"
            )

    return ArtifactValidationResult(
        did=expected_did,
        verification_method_id=verification_method_id,
    )


def validate_artifact_files(
    document_path: Path,
    public_key_path: Path,
    expected_did: str,
    expected_controller: str | None = None,
) -> ArtifactValidationResult:
    document = json.loads(
        document_path.read_text(encoding="utf-8")
    )
    public_key_pem = public_key_path.read_bytes()

    return validate_document_key_binding(
        document=document,
        public_key_pem=public_key_pem,
        expected_did=expected_did,
        expected_controller=expected_controller,
    )