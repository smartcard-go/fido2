# smartcard-go/fido2

General-purpose pure-Go (`CGO_ENABLED=0`) CLI for inspecting and managing **any**
FIDO / CTAP security key (YubiKey, SoloKey, Nitrokey, Feitian, Token2, Titan,
etc.) over **USB HID** or **ISO/IEC 7816-4 NFC**.

Built on [`smartcard-go/ctap`](https://github.com/smartcard-go/ctap),
[`smartcard-go/hid`](https://github.com/smartcard-go/hid),
[`smartcard-go/pcsc`](https://github.com/smartcard-go/pcsc), and
[`smartcard-go/clikit`](https://github.com/smartcard-go/clikit).

## Highlights

- **All CTAP versions**: CTAP 1.0 (U2F), CTAP 2.0, CTAP 2.1-PRE, CTAP 2.1, and CTAP 2.3
- **Both USB HID and NFC/CCID**: unified `fido2 list`, `-d`/`--device`, and `-t`/`--transport auto|hid|nfc`
- **Full management suite**:
  - `fido2 list`, `fido2 info [--ppuat]`, `fido2 wink`
  - `fido2 pin retries|uv-retries|set|change|set-min-length [--complexity]|ppuat`
  - `fido2 credentials info|list [--ppuat]|delete|update-user`
  - `fido2 bio info|list|enroll|rename|delete`
  - `fido2 blobs read|write`
  - `fido2 authenticator toggle-always-uv|enable-enterprise-attestation|enable-long-touch-reset`
  - `fido2 u2f version|register|authenticate`
  - `fido2 register [--attestation-format] [--hmac-secret] [--salt/--salt2] [--third-party-payment] [--pin-complexity]`
  - `fido2 assert [--salt/--salt2]`, `fido2 reset`
  - `fido2 config show` (non-global Viper config rejecting secrets)
