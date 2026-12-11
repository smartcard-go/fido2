# smartcard-go/fido2

General-purpose, vendor-neutral pure-Go (`CGO_ENABLED=0`) CLI and reusable
Cobra command package (`github.com/smartcard-go/fido2/fidocmd`) for inspecting
and managing **any** FIDO / CTAP security key (YubiKey, SoloKey, Nitrokey,
Feitian, Token2, Titan, etc.) over **USB HID** or **ISO/IEC 7816-4 NFC/CCID**.

Built strictly on official FIDO Alliance, W3C WebAuthn, and IETF standards via
[`smartcard-go/ctap`](https://github.com/smartcard-go/ctap),
[`smartcard-go/hid`](https://github.com/smartcard-go/hid),
[`smartcard-go/pcsc`](https://github.com/smartcard-go/pcsc), and
[`smartcard-go/clikit`](https://github.com/smartcard-go/clikit).

## Highlights

- **All CTAP versions**: CTAP 1.0 (U2F), CTAP 2.0, CTAP 2.1-PRE, CTAP 2.1, and CTAP 2.3
- **Post-Quantum Cryptography (PQC)**: RFC 9964 `ML-DSA-44` (`-48`), `ML-DSA-65` (`-49`), `ML-DSA-87` (`-50`) with COSE `AKP` (`kty=7`), PKIX PEM export, RFC 9864 fully-specified algorithms (`ESP256`/`ESP384`/`ESP512`/`Ed25519`), and WebAuthn Level 3 `"compound"` attestation
- **Both USB HID and NFC/CCID**: unified `fido2 list`, `-d`/`--device`, `-t`/`--transport auto|hid|nfc`, and `--trace` (with ClientPIN redaction)
- **Full spec management suite** (also exported via `fidocmd.Commands` for embedding in other CLIs):
  - `fido2 list`, `fido2 info [--ppuat]`, `fido2 wink [--selection]`
  - `fido2 access retries|uv-retries|verify-pin|set-pin|change-pin|set-min-length [--rp-id] [--complexity]|toggle-always-uv|enable-enterprise-attestation|enable-long-touch-reset|ppuat [--uv-builtin]` (aliases: `pin`, `authenticator`)
  - `fido2 credentials info|list [--rp] [--ppuat]|show <PREFIX> [--pem|--ssh] [--ppuat]|update-user <PREFIX>|delete <PREFIX>` (plus live PPUAT shell completions)
  - `fido2 fingerprints info|list|add|rename|delete` (aliases: `bio`, `biometrics`)
  - `fido2 blobs read|write|get|set|delete` (raw array + AES-256-GCM/DEFLATE per-credential blobs)
  - `fido2 u2f version|register|authenticate [--check-only]`
  - `fido2 register [--algorithm] [--attestation-format] [--cred-protect] [--large-blob-key] [--cred-blob] [--min-pin-length] [--verify] [--attestation-cert] [--hmac-secret] [--salt/--salt2] [--third-party-payment] [--pin-complexity] [--uv-builtin]`
  - `fido2 assert [--allow] [--get-cred-blob] [--verify key.pem] [--salt/--salt2] [--uv-builtin]`, `fido2 reset`
  - `fido2 config show` (non-global Viper config rejecting secrets)
