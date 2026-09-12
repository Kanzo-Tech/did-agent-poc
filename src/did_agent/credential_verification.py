import json
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ec

from did_agent.credentials import (
    VerifiedCredential,
    verify_credential_jws,
)
from did_agent.documents import (
    validate_p256_public_jwk,
)
from did_agent.validation import b64url_decode


def verify_credential_with_controller_document(
    *,
    token: str,
    controller_document: dict[str, Any],
    expected_issuer: str,
    expected_subject: str,
) -> VerifiedCredential:
    protected_header = read_jws_protected_header(
        token
    )

    verification_method_id = protected_header.get(
        "kid"
    )

    if (
        not isinstance(verification_method_id, str)
        or not verification_method_id
    ):
        raise ValueError(
            "credential JWS must contain a valid kid"
        )

    if not verification_method_id.startswith(
        f"{expected_issuer}#"
    ):
        raise ValueError(
            "credential JWS kid is not controlled "
            "by the expected issuer"
        )

    public_key = public_key_from_controller_document(
        controller_document=controller_document,
        expected_controller=expected_issuer,
        verification_method_id=(
            verification_method_id
        ),
    )

    return verify_credential_jws(
        token=token,
        public_key=public_key,
        expected_verification_method_id=(
            verification_method_id
        ),
        expected_issuer=expected_issuer,
        expected_subject=expected_subject,
    )


def verify_credential_file(
    *,
    credential_path: Path,
    controller_document_path: Path,
    expected_issuer: str,
    expected_subject: str,
) -> VerifiedCredential:
    if not credential_path.is_file():
        raise FileNotFoundError(
            f"credential file does not exist: "
            f"{credential_path}"
        )

    if not controller_document_path.is_file():
        raise FileNotFoundError(
            "controller DID Document does not exist: "
            f"{controller_document_path}"
        )

    token = credential_path.read_text(
        encoding="utf-8"
    ).strip()

    controller_document = read_json_object(
        controller_document_path
    )

    return verify_credential_with_controller_document(
        token=token,
        controller_document=controller_document,
        expected_issuer=expected_issuer,
        expected_subject=expected_subject,
    )


def public_key_from_controller_document(
    *,
    controller_document: dict[str, Any],
    expected_controller: str,
    verification_method_id: str,
) -> ec.EllipticCurvePublicKey:
    if controller_document.get("id") != (
        expected_controller
    ):
        raise ValueError(
            "controller DID Document id does not "
            "match the expected issuer"
        )

    assertion_methods = controller_document.get(
        "assertionMethod"
    )

    if not isinstance(assertion_methods, list):
        raise ValueError(
            "controller DID Document must contain "
            "an assertionMethod array"
        )

    if verification_method_id not in assertion_methods:
        raise ValueError(
            "credential verification method is not "
            "authorized for assertionMethod"
        )

    verification_methods = controller_document.get(
        "verificationMethod"
    )

    if not isinstance(verification_methods, list):
        raise ValueError(
            "controller DID Document must contain "
            "a verificationMethod array"
        )

    matching_methods = [
        method
        for method in verification_methods
        if isinstance(method, dict)
        and method.get("id")
        == verification_method_id
    ]

    if len(matching_methods) != 1:
        raise ValueError(
            "controller DID Document must contain "
            "exactly one matching verification method"
        )

    verification_method = matching_methods[0]

    if verification_method.get("controller") != (
        expected_controller
    ):
        raise ValueError(
            "verification method is not controlled "
            "by the expected issuer"
        )

    if (
        verification_method.get("type")
        != "JsonWebKey2020"
    ):
        raise ValueError(
            "verification method must use "
            "JsonWebKey2020"
        )

    public_jwk = verification_method.get(
        "publicKeyJwk"
    )

    if not isinstance(public_jwk, dict):
        raise ValueError(
            "verification method must contain "
            "publicKeyJwk"
        )

    validate_p256_public_jwk(public_jwk)

    x_coordinate = int.from_bytes(
        b64url_decode(public_jwk["x"]),
        byteorder="big",
    )
    y_coordinate = int.from_bytes(
        b64url_decode(public_jwk["y"]),
        byteorder="big",
    )

    try:
        public_numbers = (
            ec.EllipticCurvePublicNumbers(
                x=x_coordinate,
                y=y_coordinate,
                curve=ec.SECP256R1(),
            )
        )

        return public_numbers.public_key()

    except ValueError as exc:
        raise ValueError(
            "publicKeyJwk does not represent "
            "a valid P-256 public key"
        ) from exc


def read_jws_protected_header(
    token: str,
) -> dict[str, Any]:
    if not isinstance(token, str):
        raise ValueError(
            "credential token must be a string"
        )

    segments = token.split(".")
    if len(segments) != 3:
        raise ValueError(
            "credential JWS must contain "
            "exactly three segments"
        )

    try:
        protected_header = json.loads(
            b64url_decode(segments[0])
        )
    except (
        json.JSONDecodeError,
        UnicodeDecodeError,
        ValueError,
    ) as exc:
        raise ValueError(
            "credential JWS protected header "
            "is not valid JSON"
        ) from exc

    if not isinstance(protected_header, dict):
        raise ValueError(
            "credential JWS protected header "
            "must be a JSON object"
        )

    return protected_header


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