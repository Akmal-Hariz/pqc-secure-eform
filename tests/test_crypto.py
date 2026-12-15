import pytest
from src.crypto_engine import (
    encrypt_and_sign_submission,
    generate_all_keypairs,
    protect_private_key,
    unlock_private_key,
    verify_and_decrypt_submission,
)


def test_round_trip_encryption_and_signing():
    keys = generate_all_keypairs()
    bundle = protect_private_key(keys["sk_kem"], "StrongTestPass123!")
    unlocked_sk = unlock_private_key(bundle, "StrongTestPass123!")

    sample = {"full_name": "Ali Bin Abu", "id_number": "228850", "phone": "012-3456789", "address": "UPM Serdang"}
    rec = encrypt_and_sign_submission(
        sample, "CLUB-REG-2026", "sub-001", "2026-12-15T09:00:00Z", keys["pk_kem"], keys["sk_sig"]
    )
    recovered = verify_and_decrypt_submission(rec, unlocked_sk, keys["pk_sig"])
    assert recovered == sample


def test_tampered_ciphertext_fails():
    keys = generate_all_keypairs()
    sample = {"full_name": "Siti Aminah", "id_number": "226975", "phone": "019-8765432", "address": "Bangi"}
    rec = encrypt_and_sign_submission(
        sample, "CLUB-REG-2026", "sub-002", "2026-12-15T09:05:00Z", keys["pk_kem"], keys["sk_sig"]
    )

    # Flip 1 bit in ciphertext
    tampered = bytearray(rec["ciphertext"])
    tampered[0] ^= 0x01
    rec["ciphertext"] = bytes(tampered)

    with pytest.raises(Exception):
        verify_and_decrypt_submission(rec, keys["sk_kem"], keys["pk_sig"])


def test_forged_record_without_signing_key_rejected():
    keys = generate_all_keypairs()
    attacker_keys = generate_all_keypairs()
    forged_payload = {"full_name": "Attacker Inject", "id_number": "999999", "phone": "000", "address": "Fake"}

    # Attacker has pk_kem (public) but signs with their own rogue sk_sig
    forged_rec = encrypt_and_sign_submission(
        forged_payload, "CLUB-REG-2026", "sub-666", "2026-12-15T09:10:00Z", keys["pk_kem"], attacker_keys["sk_sig"]
    )

    with pytest.raises(ValueError, match="signature verification failed"):
        verify_and_decrypt_submission(forged_rec, keys["sk_kem"], keys["pk_sig"])