# Project Progress Log — PQC-Secure E-Form Prototype (Group 7)

**Current Milestone:** Phase 1 Completion (Week 9)  
**Target Environment:** WSL2 / Ubuntu 24.04, Python 3.12, `liboqs-python`, Streamlit, SQLite  
**Repository Status:** Core cryptographic engine, trust-zone applications, and automated security tests verified

---

## 1. Group Members & Contributions (Week 9)

| Name        | Matric ID | Role / Module | Week 9 Deliverables Completed |
|:------------|:----------| :--- | :--- |
| Iman        | 228850    | Cryptographic Engine (`src/crypto_engine.py`, `src/keygen.py`) | Implemented ML-KEM-768, HKDF-SHA256, AES-256-GCM, ML-DSA-65, and Argon2id key custody |
| Shi Yuntian | 226975    | Public E-Form & Storage (`app_form.py`, `src/database.py`) | Built Streamlit public submission UI and parameterized SQLite `BLOB` schema |
| Mirzan      | 227365    | Offline Admin Console (`app_admin.py`) | Built passphrase unlock workflow, signature verification gate, tamper alerts, and CSV export |
| Akmal       | 228087    | Testing & Documentation (`tests/test_crypto.py`, `PROGRESS.md`) | Executed `pytest` validation suite, SQLite tamper/SQLi testing, and captured proof screenshots |

---

## 2. Architecture & Security Controls Implemented

* **Post-Quantum Key Encapsulation (NIST FIPS 203):** Uses **ML-KEM-768** (`1,184-byte` public key, `1,088-byte` ciphertext) to establish a fresh shared secret per form submission.
* **Context-Bound Authenticated Encryption:** Derives per-record 256-bit keys via **HKDF-SHA256** (`version | form_id | submission_id`) and encrypts PII payloads using **AES-256-GCM** with deterministic Associated Authenticated Data (AAD).
* **Post-Quantum Authenticity & Tamper Detection (NIST FIPS 204):** Signs canonical submission metadata and ciphertexts using **ML-DSA-65** (`3,309-byte` signature) so unauthorized database modifications are rejected before decryption.
* **Offline Private Key Custody:** Protects the administrator's ML-KEM-768 private key at rest (`keys/admin/sk_kem.enc.json`) using **Argon2id** (`64 MiB` memory cost, `3` iterations) + **AES-256-GCM**.
* **Two-Tier Trust-Zone Separation:**
  * **Public Zone (`app_form.py`, Port `8501`):** Holds only `pk_kem.bin` and `sk_sig.bin`; has zero capability to decrypt stored submissions.
  * **Offline Admin Zone (`app_admin.py`, Port `8502`):** Holds `sk_kem.enc.json` and `pk_sig.bin`; operates offline to verify and decrypt records.

---

## 3. Week 9 Verification & Security Testing Results

| Test Case | Verification Method | Expected Outcome | Status |
| :--- | :--- | :--- | :--- |
| **Unit & Cryptographic Suite** | `python -m pytest -v` (`tests/test_crypto.py`) | All 3 tests (`round_trip`, `tampered_ciphertext`, `forged_signature`) pass | ✅ Passed (`3 passed`) |
| **Confidentiality at Rest** | Inspected `data/eform.db` in DB Browser for SQLite | `kem_ct`, `nonce`, `ciphertext`, and `signature` stored strictly as opaque `BLOB`s; zero plaintext PII | ✅ Verified |
| **End-to-End Decryption & Export** | Submitted records on port `8501` and unlocked on port `8502` | Passphrase unlocks `sk_kem`, verifies ML-DSA-65 signatures, restores plaintext, and exports clean CSV | ✅ Verified |
| **Database Tamper Detection** | Altered `ciphertext` `BLOB` in SQLite and re-ran Admin Console | Admin Console blocks tampered row and raises red **Security Alert** (`ML-DSA-65 signature verification failed`) | ✅ Verified |
| **SQL Injection Resilience** | Submitted `'; DROP TABLE submissions; --` in form input | Parameterized SQLite queries + binary encryption neutralize payload without affecting database schema | ✅ Verified |

---

## 4. Proof-of-Work Screenshots

Save your captured screenshots inside `docs/screenshots/` using the filenames below:

1. **Automated Security Tests (`python -m pytest -v`):**  
   `![Pytest Results](docs/screenshots/01_pytest_passed.png)`
2. **Public E-Form Submission & Cryptographic Metadata (`http://localhost:8501`):**  
   `![Public Form Submission](docs/screenshots/02_form_submission.png)`
3. **SQLite Database `BLOB` Inspection (`data/eform.db` in DB Browser):**  
   `![SQLite BLOB Inspection](docs/screenshots/03_sqlite_blob_inspection.png)`
4. **Offline Admin Console Decrypted Records (`http://localhost:8502`):**  
   `![Admin Decrypted Table](docs/screenshots/04_admin_decrypted_csv.png)`
5. **Offline Admin Console Tamper Detection Security Alert:**  
   `![Admin Tamper Alert](docs/screenshots/05_admin_tamper_alert.png)`

---

## 5. Next Steps — Phase 2 Plan (Week 10)

* Build an automated benchmarking script (`tests/benchmark_pqc.py`) to measure key generation, encapsulation/decapsulation, signing/verification latency, and ciphertext storage overhead.
* Compare **ML-KEM-768 + ML-DSA-65** performance and payload sizes against classical baselines (**RSA-2048** and **ECDSA P-256**).
* Compile benchmark charts and security evaluation findings into the final project report.
