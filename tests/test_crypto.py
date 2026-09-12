import base64

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from did_agent.crypto import (
    P256_COORDINATE_SIZE,
    generate_p256_key_pair,
    int_to_fixed_b64url,
)


def b64url_decode(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value + padding)


def test_fixed_length_encoding_preserves_leading_zeroes() -> None:
    encoded_value = int_to_fixed_b64url(1, P256_COORDINATE_SIZE)
    decoded_value = b64url_decode(encoded_value)

    assert len(decoded_value) == P256_COORDINATE_SIZE
    assert decoded_value[-1] == 1
    assert decoded_value[:-1] == bytes(P256_COORDINATE_SIZE - 1)


def test_generated_public_jwk_is_valid_p256() -> None:
    key_pair = generate_p256_key_pair()
    jwk = key_pair.public_jwk

    assert jwk["kty"] == "EC"
    assert jwk["crv"] == "P-256"
    assert jwk["alg"] == "ES256"
    assert jwk["use"] == "sig"
    assert len(b64url_decode(jwk["x"])) == P256_COORDINATE_SIZE
    assert len(b64url_decode(jwk["y"])) == P256_COORDINATE_SIZE


def test_pem_material_matches_generated_key_pair() -> None:
    key_pair = generate_p256_key_pair()

    loaded_private_key = serialization.load_pem_private_key(
        key_pair.private_key_pem(),
        password=None,
    )
    loaded_public_key = serialization.load_pem_public_key(
        key_pair.public_key_pem()
    )

    assert (
        loaded_private_key.private_numbers()
        == key_pair.private_key.private_numbers()
    )
    assert (
        loaded_public_key.public_numbers()
        == key_pair.public_key.public_numbers()
    )


def test_generated_key_pair_can_sign_and_verify() -> None:
    key_pair = generate_p256_key_pair()
    payload = b"did:agent cryptographic validation"

    signature = key_pair.private_key.sign(
        payload,
        ec.ECDSA(hashes.SHA256()),
    )

    key_pair.public_key.verify(
        signature,
        payload,
        ec.ECDSA(hashes.SHA256()),
    )