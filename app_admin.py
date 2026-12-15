import csv
import io
import json
from pathlib import Path
import streamlit as st
from src.crypto_engine import unlock_private_key, verify_and_decrypt_submission
from src.database import fetch_all_submissions

SK_KEM_ENC_PATH = Path("keys/admin/sk_kem.enc.json")
PK_SIG_PATH = Path("keys/admin/pk_sig.bin")

st.set_page_config(page_title="PQC-Secure Admin Console", page_icon="🛡️", layout="wide")
st.title("🛡️ Offline Admin Decryption & Verification Console")
st.caption("Admin Trust Zone — Requires Passphrase-Protected ML-KEM-768 Private Key")

if not SK_KEM_ENC_PATH.exists():
    st.error("Admin key bundle not found. Run `python -m src.keygen` first.")
    st.stop()

with st.sidebar:
    st.header("Admin Key Custody")
    passphrase = st.text_input("Enter Private Key Passphrase", type="password")
    verify_signatures = st.checkbox("Enforce ML-DSA-65 Signature Check", value=True)
    unlock_btn = st.button("Unlock & Decrypt Records")

records = fetch_all_submissions()
st.info(f"Total encrypted records in SQLite database: **{len(records)}**")

if unlock_btn:
    if not passphrase:
        st.warning("Please enter your administrator passphrase.")
    else:
        try:
            key_bundle = json.loads(SK_KEM_ENC_PATH.read_text(encoding="utf-8"))
            sk_kem = unlock_private_key(key_bundle, passphrase)
            pk_sig = PK_SIG_PATH.read_bytes() if (verify_signatures and PK_SIG_PATH.exists()) else None
        except Exception:
            st.error("Failed to unlock private key. Incorrect passphrase or corrupted key file.")
            st.stop()

        decrypted_rows = []
        rejected_rows = []

        for rec in records:
            try:
                pii = verify_and_decrypt_submission(rec, sk_kem=sk_kem, pk_sig=pk_sig)
                decrypted_rows.append(
                    {
                        "DB ID": rec["id"],
                        "Form ID": rec["form_id"],
                        "Submission ID": rec["submission_id"],
                        "Timestamp (UTC)": rec["timestamp"],
                        "Full Name": pii["full_name"],
                        "ID Number": pii["id_number"],
                        "Phone": pii["phone"],
                        "Address": pii["address"],
                        "Status": "✅ Verified & Decrypted",
                    }
                )
            except Exception as err:
                rejected_rows.append(
                    {
                        "DB ID": rec["id"],
                        "Submission ID": rec["submission_id"],
                        "Reason": str(err) or "AES-GCM authentication tag mismatch",
                    }
                )

        if rejected_rows:
            st.error(f"🚨 Security Alert: {len(rejected_rows)} record(s) rejected due to tampering or forgery!")
            st.table(rejected_rows)

        if decrypted_rows:
            st.success(f"Successfully verified and decrypted {len(decrypted_rows)} valid record(s).")
            st.dataframe(decrypted_rows, use_container_width=True)

            csv_buffer = io.StringIO()
            writer = csv.DictWriter(csv_buffer, fieldnames=list(decrypted_rows[0].keys()))
            writer.writeheader()
            writer.writerows(decrypted_rows)
            st.download_button(
                label="Export Decrypted Records to CSV",
                data=csv_buffer.getvalue(),
                file_name="decrypted_eform_records.csv",
                mime="text/csv",
            )