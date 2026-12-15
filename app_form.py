import uuid
from datetime import datetime, timezone
from pathlib import Path
import streamlit as st
from src.crypto_engine import encrypt_and_sign_submission
from src.database import init_db, insert_submission

PK_KEM_PATH = Path("keys/server/pk_kem.bin")
SK_SIG_PATH = Path("keys/server/sk_sig.bin")

st.set_page_config(page_title="PQC-Secure E-Form (Public)", page_icon="🔒", layout="centered")
init_db()

st.title("🔒 PQC-Secure E-Form")
st.caption("Protected at rest using NIST FIPS 203 (ML-KEM-768) + AES-256-GCM + NIST FIPS 204 (ML-DSA-65)")

if not PK_KEM_PATH.exists():
    st.error("Server public key not found. Run `python -m src.keygen` first.")
    st.stop()

pk_kem = PK_KEM_PATH.read_bytes()
sk_sig = SK_SIG_PATH.read_bytes() if SK_SIG_PATH.exists() else None

with st.form("pii_submission_form", clear_on_submit=True):
    st.subheader("Student / Member Registration Form")
    form_id = st.selectbox("Form Category", ["CLUB-REG-2026", "EVENT-CHECKIN-2026", "SMALLBIZ-INTAKE-2026"])
    full_name = st.text_input("Full Name *")
    id_number = st.text_input("Matric / National ID Number *")
    phone = st.text_input("Phone Number *")
    address = st.text_area("Residential Address *")
    enable_sig = st.checkbox("Sign record with ML-DSA-65 (Tamper Protection)", value=True)

    submitted = st.form_submit_button("Encrypt & Submit Securely")

if submitted:
    if not (full_name.strip() and id_number.strip() and phone.strip() and address.strip()):
        st.warning("Please complete all required fields.")
    else:
        submission_id = str(uuid.uuid4())
        timestamp = datetime.now(timezone.utc).isoformat()
        payload = {
            "full_name": full_name.strip(),
            "id_number": id_number.strip(),
            "phone": phone.strip(),
            "address": address.strip(),
        }

        encrypted_record = encrypt_and_sign_submission(
            payload_dict=payload,
            form_id=form_id,
            submission_id=submission_id,
            timestamp=timestamp,
            pk_kem=pk_kem,
            sk_sig=sk_sig if enable_sig else None,
        )
        insert_submission(encrypted_record)

        st.success(f"Submission encrypted and saved! Reference ID: `{submission_id}`")
        with st.expander("View Cryptographic Metadata Stored in SQLite (Zero Plaintext)"):
            st.json(
                {
                    "version": encrypted_record["version"],
                    "alg": encrypted_record["alg"],
                    "form_id": encrypted_record["form_id"],
                    "submission_id": encrypted_record["submission_id"],
                    "kem_ct_bytes": len(encrypted_record["kem_ct"]),
                    "ciphertext_bytes": len(encrypted_record["ciphertext"]),
                    "signature_bytes": len(encrypted_record["signature"]),
                    "ciphertext_preview_hex": encrypted_record["ciphertext"][:32].hex() + "...",
                }
            )