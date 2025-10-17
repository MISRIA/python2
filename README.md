Secure, Deduplicated Cloud File Storage and Sync (Flask)

Quick start

1) Create venv and install deps
   - Windows PowerShell
     python -m venv .venv
     .venv\\Scripts\\Activate.ps1
     pip install -r requirements.txt

2) Run server
     set FLASK_APP=app
     set FLASK_ENV=development
     flask db_init
     flask run

3) Open http://localhost:5000

Features
- Convergent encryption with client-side key from file content; server stores only encrypted chunks and deduplicates by SHA-256 of plaintext (proof-of-ownership prevents disclosure).
- Proof-of-ownership (PoW) challenge before grant: server challenges for random byte ranges of the encrypted blob keyed by content key; client proves possession using derived key.
- Password-protected share links with expiry.
- RBAC: roles user/admin with per-file ownership and share ACLs.
- Backup to local folder and optional AWS S3 if configured.
- Simple sync client script to watch a folder and sync via REST.

Environment variables (optional)
- S3_BUCKET, AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_REGION


