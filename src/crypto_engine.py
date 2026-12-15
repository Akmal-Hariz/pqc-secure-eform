import base64
import json
import os
import oqs
from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

KEM_ALG = "ML-KEM-768"
SIG_ALG = "ML-DSA-65"
PROTOCOL_VERSION = "pqc-eform-v1"


def _derive_passphrase_key(passphrase: str, salt: bytes) -> bytes:
    """Derives a 256-bit key from an admin passphrase using Argon2id (RFC 9106)."""
    return hash_secret_raw(
        secret=passphrase.encode("utf-8"),
        salt=salt,
        time_cost=3,
        memory_cost=65536,  # 64 MiB
        parallelism=4,
        hash_len=32,
        type=Type.ID,
    )


def protect_private_key(sk_bytes: bytes, passphrase: str) -> dict:
    """Encrypts the ML-KEM private key at rest using Argon2id + AES-256-GCM."""
    salt = os.urandom(16)
    nonce = os.urandom(12)
    kek = _derive_passphrase_key(passphrase, salt)
    ct = AESGCM(kek).encrypt(nonce, sk_bytes, b"admin-sk-kem-v1")
    return {
        "alg": KEM_ALG,
        "kdf": "Argon2id",
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ct).decode("ascii"),
    }


def unlock_private_key(key_bundle: dict, passphrase: str) -> bytes:
    """Decrypts the administrator's ML-KEM private key using their passphrase."""
    salt = base64.b64decode(key_bundle["salt"])
    nonce = base64.b64decode(key_bundle["nonce"])
    ct = base64.b64decode(key_bundle["ciphertext"])
    kek = _derive_passphrase_key(passphrase, salt)
    return AESGCM(kek).decrypt(nonce, ct, b"admin-sk-kem-v1")


def generate_all_keypairs() -> dict:
    """Generates fresh ML-KEM-768 and ML-DSA-65 key pairs."""
    with oqs.KeyEncapsulation(KEM_ALG) as kem:
        pk_kem = kem.generate_keypair()
        sk_kem = kem.export_secret_key()

    with oqs.Signature(SIG_ALG) as sig:
        pk_sig = sig.generate_keypair()
        sk_sig = sig.export_secret_key()

    return {
        "pk_kem": pk_kem,
        "sk_kem": sk_kem,
        "pk_sig": pk_sig,
        "sk_sig": sk_sig,
    }


def _derive_record_key(shared_secret: bytes, form_id: str, submission_id: str) -> bytes:
    """Derives a per-record 256-bit AES key bound to form_id and submission_id."""
    info = f"{PROTOCOL_VERSION}|{form_id}|{submission_id}".encode("utf-8")
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=info,
    ).derive(shared_secret)


def _build_aad(version: str, alg: str, form_id: str, submission_id: str, timestamp: str) -> bytes:
    """Builds deterministic Associated Authenticated Data (AAD) for AES-GCM."""
    return f"{version}|{alg}|{form_id}|{submission_id}|{timestamp}".encode("utf-8")


def _canonical_sign_payload(
    version: str,
    alg: str,
    form_id: str,
    submission_id: str,
    timestamp: str,
    kem_ct: bytes,
    nonce: bytes,
    ciphertext: bytes,
) -> bytes:
    """Builds canonical byte stream covered by the ML-DSA-65 signature."""
    header = _build_aad(version, alg, form_id, submission_id, timestamp)
    return header + b"|" + kem_ct + b"|" + nonce + b"|" + ciphertext


def encrypt_and_sign_submission(
    payload_dict: dict,
    form_id: str,
    submission_id: str,
    timestamp: str,
    pk_kem: bytes,
    sk_sig: bytes | None = None,
) -> dict:
    """Encapsulates a fresh key with ML-KEM-768, encrypts PII with AES-256-GCM, and signs."""
    plaintext = json.dumps(payload_dict, ensure_ascii=False).encode("utf-8")

    # 1. Post-Quantum Key Encapsulation
    with oqs.KeyEncapsulation(KEM_ALG) as kem:
        kem_ct, shared_secret = kem.encap_secret(pk_kem)

    # 2. Context-Bound Key Derivation & Authenticated Encryption
    data_key = _derive_record_key(shared_secret, form_id, submission_id)
    nonce = os.urandom(12)
    aad = _build_aad(PROTOCOL_VERSION, KEM_ALG, form_id, submission_id, timestamp)
    ciphertext = AESGCM(data_key).encrypt(nonce, plaintext, aad)

    # 3. Optional ML-DSA-65 Signature
    signature = b""
    if sk_sig is not None:
        to_sign = _canonical_sign_payload(
            PROTOCOL_VERSION, KEM_ALG, form_id, submission_id, timestamp, kem_ct, nonce, ciphertext
        )
        with oqs.Signature(SIG_ALG, secret_key=sk_sig) as signer:
            signature = signer.sign(to_sign)

    return {
        "version": PROTOCOL_VERSION,
        "alg": KEM_ALG,
        "form_id": form_id,
        "submission_id": submission_id,
        "timestamp": timestamp,
        "kem_ct": kem_ct,
        "nonce": nonce,
        "ciphertext": ciphertext,
        "signature": signature,
    }


def verify_and_decrypt_submission(
    record: dict,
    sk_kem: bytes,
    pk_sig: bytes | None = None,
) -> dict:
    """Verifies ML-DSA-65 signature, decapsulates shared secret, and decrypts PII."""
    # 1. Verify ML-DSA-65 signature first
    if pk_sig is not None:
        if not record.get("signature"):
            raise ValueError("Missing ML-DSA-65 signature on record.")
        to_verify = _canonical_sign_payload(
            record["version"],
            record["alg"],
            record["form_id"],
            record["submission_id"],
            record["timestamp"],
            record["kem_ct"],
            record["nonce"],
            record["ciphertext"],
        )
        with oqs.Signature(SIG_ALG) as verifier:
            if not verifier.verify(to_verify, record["signature"], pk_sig):
                raise ValueError("ML-DSA-65 signature verification failed (forged or tampered record).")

    # 2. Post-Quantum Key Decapsulation
    with oqs.KeyEncapsulation(KEM_ALG, secret_key=sk_kem) as kem:
        shared_secret = kem.decap_secret(record["kem_ct"])

    # 3. Re-derive Key & Decrypt AES-256-GCM
    data_key = _derive_record_key(shared_secret, record["form_id"], record["submission_id"])
    aad = _build_aad(
        record["version"], record["alg"], record["form_id"], record["submission_id"], record["timestamp"]
    )
    plaintext = AESGCM(data_key).decrypt(record["nonce"], record["ciphertext"], aad)
    return json.loads(plaintext.decode("utf-8"))