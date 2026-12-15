import getpass
import json
from pathlib import Path
from src.crypto_engine import generate_all_keypairs, protect_private_key

SERVER_DIR = Path("keys/server")
ADMIN_DIR = Path("keys/admin")


def run_keygen(passphrase: str) -> None:
    SERVER_DIR.mkdir(parents=True, exist_ok=True)
    ADMIN_DIR.mkdir(parents=True, exist_ok=True)

    keys = generate_all_keypairs()

    # Public-zone deployment (server can encrypt & sign, NEVER decrypt)
    (SERVER_DIR / "pk_kem.bin").write_bytes(keys["pk_kem"])
    (SERVER_DIR / "sk_sig.bin").write_bytes(keys["sk_sig"])

    # Admin-zone custody (kept offline; encrypted under Argon2id passphrase)
    encrypted_sk_kem = protect_private_key(keys["sk_kem"], passphrase)
    (ADMIN_DIR / "sk_kem.enc.json").write_text(json.dumps(encrypted_sk_kem, indent=2), encoding="utf-8")
    (ADMIN_DIR / "pk_sig.bin").write_bytes(keys["pk_sig"])

    print("[OK] Key generation complete:")
    print(f"  - Server Public KEM Key : {SERVER_DIR / 'pk_kem.bin'} ({len(keys['pk_kem'])} bytes)")
    print(f"  - Server Signing Key    : {SERVER_DIR / 'sk_sig.bin'} ({len(keys['sk_sig'])} bytes)")
    print(f"  - Admin Private KEM Key : {ADMIN_DIR / 'sk_kem.enc.json'} (Argon2id + AES-256-GCM locked)")
    print(f"  - Admin Verify Key      : {ADMIN_DIR / 'pk_sig.bin'} ({len(keys['pk_sig'])} bytes)")


if __name__ == "__main__":
    pw = getpass.getpass("Enter a strong passphrase to protect the Admin ML-KEM private key: ")
    pw_confirm = getpass.getpass("Confirm passphrase: ")
    if not pw or pw != pw_confirm:
        raise SystemExit("Error: Passphrases did not match or were empty.")
    run_keygen(pw)