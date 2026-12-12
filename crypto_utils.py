"""Cryptography helpers (adapted from my crypto_outils.py of Lab 5).
Author: Abderahmen Brinis

  - RSA-2048 key pair per actor. The private key stays in keys/<actor>/ and is only loaded by that actor's node.
    Public keys are copied to pki/ (the public-key directory shared by the network).
  - Signatures: RSA-PSS / SHA-256 over canonical JSON.
  - Hybrid encryption ("digital envelope"): data encrypted with a fresh AES key (Fernet = AES-128-CBC + HMAC-SHA256),
    the AES key is then encrypted with the RSA-OAEP public key of every authorized reader.
"""
import base64
import json
import os
from functools import lru_cache
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

BASE = Path(__file__).resolve().parent
PKI_DIR = BASE / "pki"
KEYS_DIR = BASE / "keys"

_OAEP = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
_PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)


def canonical(obj) -> bytes:
    if isinstance(obj, bytes):
        return obj
    if isinstance(obj, str):
        return obj.encode()
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()


# ------------------------------------------------------------------ keys
def generate_keypair(actor, overwrite=False):
    priv_path = KEYS_DIR / actor / "private.pem"
    pub_path = PKI_DIR / f"{actor}.pem"
    if priv_path.exists() and pub_path.exists() and not overwrite:
        return False
    priv_path.parent.mkdir(parents=True, exist_ok=True)
    PKI_DIR.mkdir(parents=True, exist_ok=True)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                            serialization.NoEncryption()))
    pub_path.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,
                                                       serialization.PublicFormat.SubjectPublicKeyInfo))
    return True


SEALED_DIR = BASE / "keys_sealed"     # cloud: private keys encrypted with KEY_PASSPHRASE (AES-256, PKCS#8)


def load_private_key(actor):
    passphrase = os.environ.get("KEY_PASSPHRASE")
    if passphrase and (SEALED_DIR / f"{actor}.pem").exists():
        return serialization.load_pem_private_key((SEALED_DIR / f"{actor}.pem").read_bytes(), password=passphrase.encode())
    return serialization.load_pem_private_key((KEYS_DIR / actor / "private.pem").read_bytes(), password=None)


def seal_private_key(actor, passphrase):
    """Writes keys_sealed/<actor>.pem: the private key encrypted with the passphrase (used for the cloud deployment)."""
    key = serialization.load_pem_private_key((KEYS_DIR / actor / "private.pem").read_bytes(), password=None)
    SEALED_DIR.mkdir(exist_ok=True)
    (SEALED_DIR / f"{actor}.pem").write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(passphrase.encode())))


@lru_cache(maxsize=None)
def load_public_key(actor):
    path = PKI_DIR / f"{actor}.pem"
    if not path.exists():
        return None
    return serialization.load_pem_public_key(path.read_bytes())


# ------------------------------------------------------------------ signatures
def sign(private_key, obj) -> str:
    return base64.b64encode(private_key.sign(canonical(obj), _PSS, hashes.SHA256())).decode()


def verify(public_key, obj, signature) -> bool:
    if public_key is None or not signature:
        return False
    try:
        public_key.verify(base64.b64decode(signature), canonical(obj), _PSS, hashes.SHA256())
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


# ------------------------------------------------------------------ hybrid encryption
def seal(obj, readers) -> dict:
    """Encrypts obj for the given actors. Returns {"ciphertext": ..., "keys": {actor: wrapped AES key}}."""
    aes_key = Fernet.generate_key()
    return {"ciphertext": Fernet(aes_key).encrypt(canonical(obj)).decode(),
            "keys": {a: base64.b64encode(load_public_key(a).encrypt(aes_key, _OAEP)).decode() for a in readers}}


def open_envelope(envelope, actor, private_key):
    """Raises PermissionError if `actor` has no wrapped key in the envelope (not an authorized reader)."""
    if actor not in envelope.get("keys", {}):
        raise PermissionError("no key for this actor")
    aes_key = private_key.decrypt(base64.b64decode(envelope["keys"][actor]), _OAEP)
    return json.loads(Fernet(aes_key).decrypt(envelope["ciphertext"].encode()))
