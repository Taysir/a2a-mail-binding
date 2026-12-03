"""Signatures and sealing for the mail binding.

- Ed25519 signatures are the access control: only blocks signed by a
  registered peer's key are treated as A2A tasks.
- X25519 sealed boxes optionally encrypt the payload so mail relays and
  mailboxes only ever hold ciphertext.
Keys are base64 strings; private keys never leave the owner's store.
"""
import base64
from nacl.signing import SigningKey, VerifyKey
from nacl.public import PrivateKey, PublicKey, SealedBox
from nacl.exceptions import BadSignatureError, CryptoError


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _raw(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"))


def generate_signing_key() -> tuple[str, str]:
    """Returns (private_b64, verify_b64)."""
    sk = SigningKey.generate()
    return _b64(bytes(sk)), _b64(bytes(sk.verify_key))


def sign(private_b64: str, data: bytes) -> str:
    sk = SigningKey(_raw(private_b64))
    return _b64(sk.sign(data).signature)


def verify(verify_b64: str, data: bytes, signature_b64: str) -> bool:
    """True only for a valid signature. Any malformed key or signature
    material (bad base64, wrong length, ...) is simply 'not verified':
    verification must never raise into the receive pipeline."""
    try:
        vk = VerifyKey(_raw(verify_b64))
        vk.verify(data, _raw(signature_b64))
        return True
    except Exception:
        return False


def generate_box_key() -> tuple[str, str]:
    """Returns (private_b64, public_b64) for sealed boxes."""
    pk = PrivateKey.generate()
    return _b64(bytes(pk)), _b64(bytes(pk.public_key))


def seal(public_b64: str, data: bytes) -> str:
    box = SealedBox(PublicKey(_raw(public_b64)))
    return _b64(box.encrypt(data))


def unseal(private_b64: str, sealed_b64: str) -> bytes:
    box = SealedBox(PrivateKey(_raw(private_b64)))
    try:
        return box.decrypt(_raw(sealed_b64))
    except CryptoError as e:
        raise ValueError("sealed payload could not be opened") from e
