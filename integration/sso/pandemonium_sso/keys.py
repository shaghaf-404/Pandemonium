"""RS256 key material.

The gateway generates a fresh RSA keypair at startup unless the operator
supplies one through the environment.  Only the public half is published in
the JWKS document; private keys are never logged or serialized by the service.
"""
from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass, field

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _int_b64url(value: int) -> str:
    length = (value.bit_length() + 7) // 8
    return b64url(value.to_bytes(length, "big"))


@dataclass(frozen=True)
class SigningKey:
    private_key: rsa.RSAPrivateKey = field(repr=False)
    public_key: rsa.RSAPublicKey
    kid: str

    @classmethod
    def generate(cls, key_size: int = 2048) -> "SigningKey":
        if key_size not in (2048, 3072, 4096):
            raise ValueError("key_size must be 2048, 3072 or 4096")
        private = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
        return cls.from_private(private)

    @classmethod
    def from_private(cls, private_key: rsa.RSAPrivateKey) -> "SigningKey":
        public = private_key.public_key()
        der = public.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return cls(private_key=private_key, public_key=public,
                   kid=b64url(hashlib.sha256(der).digest()[:16]))

    @classmethod
    def from_pem(cls, private_pem: str | bytes,
                 public_pem: str | bytes | None = None) -> "SigningKey":
        private = serialization.load_pem_private_key(
            private_pem.encode() if isinstance(private_pem, str) else private_pem,
            password=None,
        )
        if not isinstance(private, rsa.RSAPrivateKey):
            raise ValueError("PANDEMONIUM_SSO_PRIVATE_KEY must be an RSA private key")
        key = cls.from_private(private)
        if public_pem:
            supplied = serialization.load_pem_public_key(
                public_pem.encode() if isinstance(public_pem, str) else public_pem)
            if not isinstance(supplied, rsa.RSAPublicKey) or \
                    supplied.public_numbers() != key.public_key.public_numbers():
                raise ValueError("the configured public key does not match the private key")
        return key

    def private_pem(self) -> bytes:
        return self.private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )

    def public_pem(self) -> bytes:
        return self.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    def public_jwk(self) -> dict:
        numbers = self.public_key.public_numbers()
        return {
            "kty": "RSA",
            "use": "sig",
            "alg": "RS256",
            "kid": self.kid,
            "n": _int_b64url(numbers.n),
            "e": _int_b64url(numbers.e),
        }
