import os
import hashlib
from werkzeug.security import generate_password_hash, check_password_hash
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import constant_time
from cryptography.hazmat.backends import default_backend
import secrets


def hash_password(password: str) -> str:
    return generate_password_hash(password, method="pbkdf2:sha256", salt_length=16)


def verify_password(pw_hash: str, password: str) -> bool:
    return check_password_hash(pw_hash, password)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def derive_content_key(plaintext_bytes: bytes) -> bytes:
    content_hash = hashlib.sha256(plaintext_bytes).digest()
    # Expand to 32-byte AES key via HKDF for domain separation
    hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=b"dedup-enc", info=b"convergent", backend=default_backend())
    return hkdf.derive(content_hash)


def encrypt_convergent(plaintext_bytes: bytes) -> tuple[bytes, bytes, bytes]:
    key = derive_content_key(plaintext_bytes)
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, plaintext_bytes, associated_data=None)
    return key, nonce, ciphertext


def decrypt_convergent(key: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, associated_data=None)


def make_pow_challenge(content_hash_hex: str, nonce: str) -> str:
    # proof = sha256(nonce || content_hash)
    raw = (nonce + content_hash_hex).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def safe_compare(a: str, b: str) -> bool:
    return constant_time.bytes_eq(a.encode(), b.encode())


def random_token(nbytes: int = 24) -> str:
    return secrets.token_urlsafe(nbytes)


