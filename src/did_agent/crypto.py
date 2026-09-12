import base64
from dataclasses import dataclass

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec


P256_COORDINATE_SIZE = 32


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def int_to_fixed_b64url(value: int, length: int) -> str:
    if value < 0:
        raise ValueError("value must be non-negative")

    if length <= 0:
        raise ValueError("length must be greater than zero")

    try:
        encoded_value = value.to_bytes(
            length,
            byteorder="big",
        )
    except OverflowError as exc:
        raise ValueError(
            "value does not fit in the requested length"
        ) from exc

    return b64url_encode(encoded_value)


@dataclass(frozen=True, slots=True)
class P256KeyPair:
    private_key: ec.EllipticCurvePrivateKey

    @property
    def public_key(self) -> ec.EllipticCurvePublicKey:
        return self.private_key.public_key()

    @property
    def public_jwk(self) -> dict[str, str]:
        public_numbers = self.public_key.public_numbers()

        return {
            "kty": "EC",
            "crv": "P-256",
            "x": int_to_fixed_b64url(
                public_numbers.x,
                P256_COORDINATE_SIZE,
            ),
            "y": int_to_fixed_b64url(
                public_numbers.y,
                P256_COORDINATE_SIZE,
            ),
            "alg": "ES256",
            "use": "sig",
        }

    def private_key_pem(
        self,
        password: bytes | None = None,
    ) -> bytes:
        if password is None:
            encryption_algorithm = serialization.NoEncryption()
        else:
            if not password:
                raise ValueError("password must not be empty")

            encryption_algorithm = (
                serialization.BestAvailableEncryption(password)
            )

        return self.private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=encryption_algorithm,
        )

    def public_key_pem(self) -> bytes:
        return self.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )


def generate_p256_key_pair() -> P256KeyPair:
    return P256KeyPair(
        private_key=ec.generate_private_key(ec.SECP256R1())
    )