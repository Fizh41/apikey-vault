# APIKey Vault 🔐

Encrypted API key manager dengan automatic rotation dan secure storage.

## Features

- **AES-256-GCM Encryption** — Secret terenkripsi di rest
- **Auto Rotation** — Rotate keys secara otomatis sesuai jadwal
- **Environment Injection** — Load keys ke environment tanpa plaintext
- **Audit Log** — Track siapa yang akses keys dan kapan
- **Zero Plaintext** — Tidak pernah simpan key dalam bentuk plain

## Install

```bash
pip install apikey-vault
```

## Usage

```bash
apikey-vault init
apikey-vault set OPENAI sk-xxxxx --provider openai
apikey-vault get OPENAI
apikey-vault list
apikey-vault export > .env
```

## Security

- PBKDF2 key derivation (600,000 iterations)
- HMAC-SHA256 integrity verification
- Vault file chmod 600
- All access logged with timestamps

## License

MIT
