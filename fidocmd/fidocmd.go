// Package fidocmd provides vendor-neutral Cobra subcommands for any FIDO/CTAP
// authenticator implementing the official FIDO Alliance CTAP 1.0 (U2F),
// CTAP 2.0, CTAP 2.1-PRE, CTAP 2.1, and CTAP 2.3 specifications, including
// RFC 9864 fully-specified COSE algorithms, RFC 9964 post-quantum ML-DSA keys,
// and WebAuthn Level 3 compound attestation.
//
// Both the standalone fido2 CLI and vendor-specific CLIs (such as yubikey fido)
// mount [Commands] with their own transport discovery and secret-prompting
// [Hooks].
package fidocmd

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/clikit/cobrax"
	"github.com/smartcard-go/clikit/sheet"
	"github.com/smartcard-go/ctap"
	"github.com/spf13/cobra"
)

// Hooks wires transport discovery, prompting, and presentation into [Commands].
type Hooks struct {
	// DeviceLabel is used in human-facing output (defaults to "authenticator").
	DeviceLabel string

	// Environment variable names consulted before prompting for secrets.
	PinEnvVar    string // defaults to "FIDO2_PIN"
	NewPinEnvVar string // defaults to "FIDO2_NEW_PIN"
	PPUATEnvVar  string // defaults to "FIDO2_PPUAT"

	Secret    func(envVar, prompt string) ([]byte, error)
	NewSecret func(envVar, prompt string) ([]byte, error)
	Confirm   func(force bool, prompt string) error

	IsTerminal func(io.Writer) bool
	Verbose    func() bool
	ErrWriter  func() io.Writer

	// WithClient opens the selected FIDO/CTAP authenticator and invokes fn.
	WithClient func(ctx context.Context, fn func(*ctap.Client) error) error

	// ResetReinsert optionally handles the USB HID remove/re-insert recovery flow
	// when authenticatorReset returns CTAP2_ERR_NOT_ALLOWED (0x30) after the
	// post-power-up window elapses.
	ResetReinsert func(ctx context.Context) (handled bool, err error)
}

func (h Hooks) normalize() Hooks {
	if h.DeviceLabel == "" {
		h.DeviceLabel = "authenticator"
	}
	if h.PinEnvVar == "" {
		h.PinEnvVar = "FIDO2_PIN"
	}
	if h.NewPinEnvVar == "" {
		h.NewPinEnvVar = "FIDO2_NEW_PIN"
	}
	if h.PPUATEnvVar == "" {
		h.PPUATEnvVar = "FIDO2_PPUAT"
	}
	if h.Verbose == nil {
		h.Verbose = func() bool { return false }
	}
	if h.ErrWriter == nil {
		h.ErrWriter = func() io.Writer { return nil }
	}
	if h.IsTerminal == nil {
		h.IsTerminal = func(io.Writer) bool { return false }
	}
	return h
}

func (h Hooks) verbose() bool        { return h.Verbose() }
func (h Hooks) errWriter() io.Writer { return h.ErrWriter() }

func (h Hooks) titledLabel() string {
	if h.DeviceLabel == "" {
		return "Authenticator"
	}
	return strings.ToUpper(h.DeviceLabel[:1]) + h.DeviceLabel[1:]
}

// Commands returns the complete set of vendor-neutral FIDO/CTAP subcommands.
func Commands(h Hooks) []*cobra.Command {
	h = h.normalize()
	return []*cobra.Command{
		infoCmd(h),
		winkCmd(h),
		registerCmd(h),
		assertCmd(h),
		accessCmd(h),
		credentialsCmd(h),
		fingerprintsCmd(h),
		blobsCmd(h),
		u2fCmd(h),
		resetCmd(h),
	}
}

// Examples returns CLI usage examples keyed by subcommand path relative to
// prefix (for example prefix="" for standalone fido2 or prefix="fido" under yubikey).
// The binary invocation prefix is bin (for example "fido2" or "yubikey fido").
func Examples(keyPrefix, bin string) map[string]string {
	k := func(sub string) string {
		if keyPrefix == "" {
			return sub
		}
		return keyPrefix + " " + sub
	}
	return map[string]string{
		k("info"):                                 bin + " info\n" + bin + " info --ppuat <HEX>\n" + bin + " info -v",
		k("wink"):                                 bin + " wink\n" + bin + " wink --selection",
		k("register"):                             bin + " register --rp example.com --user alice --algorithm eddsa --verify\n" + bin + " register --rp example.com --user alice --algorithm mldsa65 --attestation-format compound,packed\n" + bin + " register --rp example.com --user alice --cred-protect 3 --large-blob-key --salt <64-HEX>",
		k("assert"):                               bin + " assert --rp example.com\n" + bin + " assert --rp example.com --verify key.pem --salt <64-HEX>",
		k("access retries"):                       bin + " access retries",
		k("access uv-retries"):                    bin + " access uv-retries",
		k("access verify-pin"):                    bin + " access verify-pin",
		k("access set-pin"):                       bin + " access set-pin",
		k("access change-pin"):                    bin + " access change-pin",
		k("access set-min-length"):                bin + " access set-min-length 6 --rp-id example.com\n" + bin + " access set-min-length 8 --rp-id corp.example --complexity",
		k("access toggle-always-uv"):              bin + " access toggle-always-uv",
		k("access enable-enterprise-attestation"): bin + " access enable-enterprise-attestation",
		k("access enable-long-touch-reset"):       bin + " access enable-long-touch-reset",
		k("access ppuat"):                         bin + " access ppuat",
		k("credentials info"):                     bin + " credentials info\n" + bin + " credentials info --ppuat <HEX>",
		k("credentials list"):                     bin + " credentials list\n" + bin + " credentials list --rp github.com --ppuat <HEX>",
		k("credentials show"):                     bin + " credentials show 9224b3f2\n" + bin + " credentials show 9224b3f2 --pem\n" + bin + " credentials show 9224b3f2 --ssh",
		k("credentials update-user"):              bin + " credentials update-user <CRED-ID-PREFIX> --name alice --display-name \"Alice Smith\"",
		k("credentials delete"):                   bin + " credentials delete <CRED-ID-PREFIX>",
		k("fingerprints info"):                    bin + " fingerprints info",
		k("fingerprints list"):                    bin + " fingerprints list",
		k("fingerprints add"):                     bin + " fingerprints add --name \"Right Index\"",
		k("fingerprints rename"):                  bin + " fingerprints rename <TEMPLATE-ID-HEX> \"Left Thumb\"",
		k("fingerprints delete"):                  bin + " fingerprints delete <TEMPLATE-ID-HEX>",
		k("blobs read"):                           bin + " blobs read --out blobs.cbor",
		k("blobs write"):                          bin + " blobs write blobs.cbor",
		k("blobs get"):                            bin + " blobs get --cred <CRED-ID-PREFIX> -o secret.txt",
		k("blobs set"):                            bin + " blobs set secret.txt --cred <CRED-ID-PREFIX>",
		k("blobs delete"):                         bin + " blobs delete --cred <CRED-ID-PREFIX>",
		k("u2f version"):                          bin + " u2f version",
		k("u2f register"):                         bin + " u2f register --app https://example.com",
		k("u2f authenticate"):                     bin + " u2f authenticate --app https://example.com --key-handle <KEY-HANDLE-HEX>",
		k("reset"):                                bin + " reset",
	}
}

// TraceTransport wraps inner to log CTAP1/CTAP2/WINK exchanges to w,
// redacting ClientPIN requests and responses so PINs and tokens never leak.
func TraceTransport(inner ctap.Transport, w io.Writer) ctap.Transport {
	if w == nil {
		return inner
	}
	return ctapTracer{inner: inner, w: w}
}

type ctapTracer struct {
	inner ctap.Transport
	w     io.Writer
}

func (t ctapTracer) SendCBOR(ctx context.Context, cmd byte, payload []byte) ([]byte, error) {
	if cmd == ctap.CmdClientPIN {
		_, _ = fmt.Fprintf(t.w, "> CTAP2 %02X [redacted]\n", cmd)
	} else if len(payload) > 0 {
		_, _ = fmt.Fprintf(t.w, "> CTAP2 %02X %X\n", cmd, payload)
	} else {
		_, _ = fmt.Fprintf(t.w, "> CTAP2 %02X\n", cmd)
	}
	resp, err := t.inner.SendCBOR(ctx, cmd, payload)
	if err != nil {
		_, _ = fmt.Fprintf(t.w, "< ERR %v\n", err)
		return nil, err
	}
	if cmd == ctap.CmdClientPIN && len(resp) > 0 {
		_, _ = fmt.Fprintf(t.w, "< CTAP2 %02X [redacted]\n", resp[0])
	} else {
		_, _ = fmt.Fprintf(t.w, "< CTAP2 %X\n", resp)
	}
	return resp, nil
}

func (t ctapTracer) SendAPDU(ctx context.Context, apdu []byte) ([]byte, uint16, error) {
	_, _ = fmt.Fprintf(t.w, "> CTAP1 %X\n", apdu)
	data, sw, err := t.inner.SendAPDU(ctx, apdu)
	if err != nil {
		_, _ = fmt.Fprintf(t.w, "< ERR %v\n", err)
		return nil, sw, err
	}
	_, _ = fmt.Fprintf(t.w, "< CTAP1 %X %04X\n", data, sw)
	return data, sw, nil
}

func (t ctapTracer) Wink(ctx context.Context) error {
	_, _ = fmt.Fprintln(t.w, "> CTAPHID WINK (0x88)")
	err := t.inner.Wink(ctx)
	if err != nil {
		_, _ = fmt.Fprintf(t.w, "< ERR %v\n", err)
		return err
	}
	_, _ = fmt.Fprintln(t.w, "< CTAPHID WINK OK")
	return nil
}

func (t ctapTracer) Close() error { return t.inner.Close() }

func infoCmd(h Hooks) *cobra.Command {
	var ppuatHex string
	cmd := &cobra.Command{
		Use:   "info",
		Short: "show FIDO2/CTAP authenticator info across CTAP 1.0, 2.0, 2.1, and 2.3",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ppuat, hasPPUAT, err := parsePPUATFlag(h.PPUATEnvVar, ppuatHex)
			if err != nil {
				return err
			}
			if hasPPUAT {
				defer ppuat.Clear()
			}
			return h.WithClient(cmd.Context(), func(c *ctap.Client) error {
				info, err := c.GetInfo(cmd.Context())
				if err != nil {
					return err
				}
				s := sheet.New(cmd.OutOrStdout())
				s.Row("AAGUID", info.AAGUIDString())
				s.Row("Versions", strings.Join(info.Versions, ", "))
				if len(info.Extensions) > 0 {
					s.Row("Extensions", strings.Join(info.Extensions, ", "))
				}
				if len(info.Transports) > 0 {
					s.Row("Transports", strings.Join(info.Transports, ", "))
				}
				if len(info.Algorithms) > 0 {
					algs := make([]string, len(info.Algorithms))
					for i, alg := range info.Algorithms {
						algs[i] = formatCOSEAlg(alg.Alg)
					}
					s.Row("Algorithms", strings.Join(algs, ", "))
				}
				if len(info.PinUvAuthProtocols) > 0 {
					protos := make([]string, len(info.PinUvAuthProtocols))
					for i, p := range info.PinUvAuthProtocols {
						protos[i] = strconv.FormatUint(uint64(p), 10)
					}
					s.Row("PIN/UV protocols", strings.Join(protos, ", "))
				}
				pinState := "not set"
				if info.Options["clientPin"] {
					pinState = "set"
				}
				s.Row("PIN", pinState)
				if info.MinPINLength > 0 {
					rangeStr := strconv.FormatUint(uint64(info.MinPINLength), 10)
					if info.MaxPINLength > 0 {
						rangeStr += ".." + strconv.FormatUint(uint64(info.MaxPINLength), 10)
					}
					s.Row("PIN length", rangeStr)
				}
				if info.ForcePINChange {
					s.Row("Force PIN change", "true")
				}
				if info.PINComplexityPolicy != nil {
					s.Row("PIN complexity", strconv.FormatBool(*info.PINComplexityPolicy))
				}
				if u := info.PINComplexityPolicyURLString(); u != "" {
					s.Row("PIN complexity URL", u)
				}
				if info.Options["alwaysUv"] {
					s.Row("Always UV", "enabled")
				}
				if info.UVModality != 0 {
					s.Row("UV modality", fmt.Sprintf("0x%x", info.UVModality))
				}
				if info.UVCountSinceLastPinEntry != nil {
					s.Row("UV count since PIN", strconv.FormatUint(uint64(*info.UVCountSinceLastPinEntry), 10))
				}
				if info.SupportsPersistentAuthToken() {
					s.Row("Persistent auth token", "supported")
				}
				if info.RemainingDiscoverableCreds != nil {
					s.Row("Remaining passkeys", strconv.FormatUint(uint64(*info.RemainingDiscoverableCreds), 10))
				}
				if info.MaxSerializedLargeBlobArray > 0 {
					s.Row("Large blobs max", fmt.Sprintf("%d bytes", info.MaxSerializedLargeBlobArray))
				}
				if info.MaxMsgSize > 0 {
					s.Row("Max message size", fmt.Sprintf("%d bytes", info.MaxMsgSize))
				}
				if info.MaxCredentialCountInList > 0 {
					s.Row("Max creds in list", strconv.FormatUint(uint64(info.MaxCredentialCountInList), 10))
				}
				if info.MaxCredentialIDLength > 0 {
					s.Row("Max cred ID length", fmt.Sprintf("%d bytes", info.MaxCredentialIDLength))
				}
				if len(info.AttestationFormats) > 0 {
					s.Row("Attestation formats", strings.Join(info.AttestationFormats, ", "))
				}
				if info.LongTouchForReset {
					s.Row("Long touch for reset", "true (5s)")
				}
				if len(info.TransportsForReset) > 0 {
					s.Row("Reset transports", strings.Join(info.TransportsForReset, ", "))
				}
				if len(info.EncIdentifier) > 0 {
					if hasPPUAT {
						id, err := ppuat.DecryptIdentifier(info.EncIdentifier)
						if err != nil {
							return fmt.Errorf("decrypt encIdentifier: %w", err)
						}
						s.Row("Device identifier", hex.EncodeToString(id))
					} else {
						s.Row("Device identifier", fmt.Sprintf("encrypted (%d bytes; pass --ppuat to decrypt)", len(info.EncIdentifier)))
					}
				}
				if len(info.EncCredStoreState) > 0 {
					if hasPPUAT {
						st, err := ppuat.DecryptCredStoreState(info.EncCredStoreState)
						if err != nil {
							return fmt.Errorf("decrypt encCredStoreState: %w", err)
						}
						s.Row("Cred store state", hex.EncodeToString(st))
					} else {
						s.Row("Cred store state", fmt.Sprintf("encrypted (%d bytes; pass --ppuat to decrypt)", len(info.EncCredStoreState)))
					}
				}
				if len(info.AuthenticatorConfigCommands) > 0 {
					cmds := make([]string, len(info.AuthenticatorConfigCommands))
					for i, cid := range info.AuthenticatorConfigCommands {
						cmds[i] = formatConfigCommand(cid)
					}
					s.Row("Config commands", strings.Join(cmds, ", "))
				}
				if len(info.Certifications) > 0 {
					certs := make([]string, 0, len(info.Certifications))
					for _, k := range slices.Sorted(maps.Keys(info.Certifications)) {
						certs = append(certs, fmt.Sprintf("%s=%d", k, info.Certifications[k]))
					}
					s.Row("Certifications", strings.Join(certs, ", "))
				}
				if info.FirmwareVersion != 0 {
					fw := fmt.Sprintf("0x%06x", info.FirmwareVersion)
					if major, minor, patch := (info.FirmwareVersion>>16)&0xFF, (info.FirmwareVersion>>8)&0xFF, info.FirmwareVersion&0xFF; major > 0 && info.FirmwareVersion <= 0xFFFFFF {
						fw = fmt.Sprintf("%d.%d.%d (0x%06x)", major, minor, patch, info.FirmwareVersion)
					}
					s.Row("Firmware version", fw)
				}
				if h.verbose() && len(info.Options) > 0 {
					opts := make([]string, 0, len(info.Options))
					for _, k := range slices.Sorted(maps.Keys(info.Options)) {
						opts = append(opts, fmt.Sprintf("%s=%v", k, info.Options[k]))
					}
					s.Row("Options", strings.Join(opts, ", "))
				}
				return s.Flush()
			})
		},
	}
	cmd.Flags().StringVar(&ppuatHex, "ppuat", "", fmt.Sprintf("hex-encoded CTAP 2.3 Persistent PIN/UV Auth Token to decrypt encIdentifier and encCredStoreState (or %s)", h.PPUATEnvVar))
	return cmd
}

func winkCmd(h Hooks) *cobra.Command {
	var selection bool
	cmd := &cobra.Command{
		Use:     "wink",
		Aliases: []string{"select"},
		Short:   fmt.Sprintf("blink the %s LED (CTAPHID_WINK) or prompt touch (CTAP 2.1 Selection)", h.DeviceLabel),
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return h.WithClient(cmd.Context(), func(c *ctap.Client) error {
				if selection {
					if err := c.Selection(cmd.Context()); err != nil {
						return err
					}
					_, err := fmt.Fprintf(cmd.OutOrStdout(), "%s selected\n", h.titledLabel())
					return err
				}
				if err := c.Wink(cmd.Context()); err != nil {
					return err
				}
				_, err := fmt.Fprintf(cmd.OutOrStdout(), "%s signaled\n", h.titledLabel())
				return err
			})
		},
	}
	cmd.Flags().BoolVar(&selection, "selection", false, "use CTAP 2.1 authenticatorSelection (requires physical touch)")
	return cmd
}

func registerCmd(h Hooks) *cobra.Command {
	var (
		rpID              string
		rpName            string
		userName          string
		displayName       string
		userIDHex         string
		algName           string
		resident          bool
		uv                bool
		uvBuiltin         bool
		excludeHex        []string
		entAtt            uint
		attFormats        []string
		credProtect       uint
		largeBlobKey      bool
		credBlobStr       string
		minPINLengthExt   bool
		verifyAtt         bool
		attCertOut        string
		hmacSecret        bool
		salt1Hex          string
		salt2Hex          string
		thirdPartyPayment bool
		pinComplexity     bool
		chalHex           string
	)
	cmd := &cobra.Command{
		Use:   "register",
		Short: "create a WebAuthn/CTAP2 credential (authenticatorMakeCredential)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if rpID == "" || userName == "" {
				return clierr.Usage("--rp and --user are required")
			}
			cdh, err := parseOrRandom32(chalHex, "--challenge")
			if err != nil {
				return err
			}
			uid, err := parseOrRandomBytes(userIDHex, 16, "--user-id")
			if err != nil {
				return err
			}
			hmacIn, err := parseHMACSecretFlags(salt1Hex, salt2Hex)
			if err != nil {
				return err
			}
			var params []ctap.PubKeyCredParam
			if algName != "" {
				coseAlg, err := parseCOSEAlg(algName)
				if err != nil {
					return err
				}
				params = []ctap.PubKeyCredParam{{Type: "public-key", Alg: coseAlg}}
			}
			var exclude []ctap.CredentialDescriptor
			for _, hexID := range excludeHex {
				id, err := hex.DecodeString(strings.TrimSpace(hexID))
				if err != nil || len(id) == 0 {
					return clierr.Usage("invalid --exclude hex credential ID %q", hexID)
				}
				exclude = append(exclude, ctap.CredentialDescriptor{Type: "public-key", ID: id})
			}
			if rpName == "" {
				rpName = rpID
			}

			exts := map[string]any{}
			if hmacSecret || hmacIn != nil {
				exts["hmac-secret"] = true
			}
			if credProtect != 0 {
				if credProtect < 1 || credProtect > 3 {
					return clierr.Usage("--cred-protect must be 1, 2, or 3")
				}
				exts["credProtect"] = credProtect
			}
			if largeBlobKey {
				exts["largeBlobKey"] = true
			}
			if credBlobStr != "" {
				blob, err := parseTextOrHex(credBlobStr, "--cred-blob")
				if err != nil {
					return err
				}
				exts["credBlob"] = blob
			}
			if minPINLengthExt {
				exts["minPinLength"] = true
			}
			if thirdPartyPayment {
				exts["thirdPartyPayment"] = true
			}
			if pinComplexity {
				exts["pinComplexityPolicy"] = true
			}

			return h.WithClient(cmd.Context(), func(c *ctap.Client) error {
				opts := map[string]bool{"rk": resident}
				req := ctap.MakeCredentialRequest{
					ClientDataHash:               cdh,
					RP:                           ctap.RelyingParty{ID: rpID, Name: rpName},
					User:                         ctap.UserEntity{ID: uid, Name: userName, DisplayName: displayName},
					PubKeyCredParams:             params,
					ExcludeList:                  exclude,
					Extensions:                   exts,
					Options:                      opts,
					EnterpriseAttestation:        entAtt,
					AttestationFormatsPreference: attFormats,
					HMACSecret:                   hmacIn,
				}

				needAuth := uv || uvBuiltin
				if !needAuth {
					if info, ierr := c.GetInfo(cmd.Context()); ierr == nil &&
						((info.Options["clientPin"] && (resident || info.Options["alwaysUv"])) ||
							(info.Options["uv"] && info.Options["alwaysUv"])) {
						needAuth = true
					}
				}
				if needAuth {
					tok, err := acquireAuthToken(cmd.Context(), h, c, ctap.PermMakeCredential, rpID, uvBuiltin)
					if err != nil {
						return err
					}
					defer tok.Clear()
					req.PinToken = tok
				}

				resp, err := c.MakeCredential(cmd.Context(), req)
				if err != nil {
					return err
				}
				if resp.HMACSecret != nil {
					defer resp.HMACSecret.Clear()
				}
				var attRes *ctap.AttestationResult
				if verifyAtt {
					attRes, err = ctap.VerifyAttestation(resp, cdh)
					if err != nil {
						return err
					}
				}
				if attCertOut != "" {
					certs, err := ctap.ExtractAttestationCerts(resp)
					if err != nil {
						return err
					}
					if len(certs) == 0 {
						return clierr.Usage("authenticator returned no x5c attestation certificates (format %q)", resp.Format)
					}
					var pemBuf []byte
					for _, cert := range certs {
						pemBuf = append(pemBuf, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})...)
					}
					if err := os.WriteFile(attCertOut, pemBuf, 0o644); err != nil {
						return err
					}
				}
				ad, _ := ctap.ParseAuthData(resp.AuthData)
				s := sheet.New(cmd.OutOrStdout())
				s.Row("RP", rpID)
				s.Row("User", userName)
				s.Row("User ID", hex.EncodeToString(uid))
				if ad != nil && len(ad.CredentialID) > 0 {
					s.Row("Credential ID", hex.EncodeToString(ad.CredentialID))
				}
				if ad != nil && ad.CredentialPublicKey != nil {
					s.Row("Algorithm", formatCOSEAlg(ad.CredentialPublicKey.Algorithm))
					s.Row("Key type", ad.CredentialPublicKey.KeyTypeName())
				}
				s.Row("Format", resp.Format)
				if attRes != nil {
					s.Row("Attestation", fmt.Sprintf("verified (%s)", attRes.Type))
				}
				if len(resp.CompoundAttStmt) > 0 {
					fmts := make([]string, len(resp.CompoundAttStmt))
					for i, sub := range resp.CompoundAttStmt {
						fmts[i] = sub.Format
					}
					s.Row("Attestation statements", fmt.Sprintf("%d (%s)", len(resp.CompoundAttStmt), strings.Join(fmts, ", ")))
				}
				if ad != nil {
					s.Row("Flags", formatAuthFlags(ad.Flags))
					s.Row("Sign count", strconv.FormatUint(uint64(ad.SignCount), 10))
				}
				s.Row("AuthData", fmt.Sprintf("%d bytes", len(resp.AuthData)))
				if len(resp.LargeBlobKey) > 0 {
					s.Row("LargeBlobKey", hex.EncodeToString(resp.LargeBlobKey))
				}
				if resp.HMACSecret != nil {
					s.Row("HMAC secret 1", hex.EncodeToString(resp.HMACSecret.Output1))
					if len(resp.HMACSecret.Output2) > 0 {
						s.Row("HMAC secret 2", hex.EncodeToString(resp.HMACSecret.Output2))
					}
				}
				if ad != nil && ad.Extensions != nil {
					if v := asUintVal(ad.Extensions["credProtect"]); v > 0 {
						s.Row("CredProtect", formatCredProtect(v))
					}
					if v, ok := ad.Extensions["credBlob"].(bool); ok {
						s.Row("CredBlob stored", strconv.FormatBool(v))
					}
					if v := asUintVal(ad.Extensions["minPinLength"]); v > 0 {
						s.Row("Min PIN length", strconv.FormatUint(uint64(v), 10))
					}
					if v, ok := ad.Extensions["thirdPartyPayment"].(bool); ok {
						s.Row("Third-party payment", strconv.FormatBool(v))
					}
					if v, ok := ad.Extensions["pinComplexityPolicy"].(bool); ok {
						s.Row("PIN complexity", strconv.FormatBool(v))
					}
				}
				return s.Flush()
			})
		},
	}
	cmd.Flags().StringVar(&rpID, "rp", "", "Relying Party ID (e.g. example.com)")
	cmd.Flags().StringVar(&rpName, "rp-name", "", "Relying Party display name (defaults to --rp)")
	cmd.Flags().StringVar(&userName, "user", "", "user account name")
	cmd.Flags().StringVar(&displayName, "display-name", "", "user display name")
	cmd.Flags().StringVar(&userIDHex, "user-id", "", "hex-encoded user ID (default: random 16 bytes)")
	cmd.Flags().StringVar(&algName, "algorithm", "", "COSE key algorithm (es256, eddsa, rs256, es384, es512, esp256, ed25519, mldsa44, mldsa65, mldsa87, or integer COSE ID)")
	cmd.Flags().BoolVar(&resident, "resident", true, "create a discoverable credential (passkey)")
	cmd.Flags().BoolVar(&uv, "uv", false, "require user verification (FIDO2 PIN or built-in UV)")
	cmd.Flags().BoolVar(&uvBuiltin, "uv-builtin", false, "use built-in user verification (fingerprint/biometric) instead of prompting for PIN")
	cmd.Flags().StringSliceVar(&excludeHex, "exclude", nil, "hex credential ID(s) to exclude")
	cmd.Flags().UintVar(&entAtt, "enterprise-attestation", 0, "enterprise attestation preference (1=vendor, 2=platform)")
	cmd.Flags().StringSliceVar(&attFormats, "attestation-format", nil, "preferred CTAP 2.3 attestation format(s) in priority order (packed, fido-u2f, compound, none)")
	cmd.Flags().UintVar(&credProtect, "cred-protect", 0, "CTAP 2.1 credProtect policy level (1=optional, 2=optional-with-id-list, 3=required)")
	cmd.Flags().BoolVar(&largeBlobKey, "large-blob-key", false, "generate and return a per-credential CTAP 2.1 largeBlobKey")
	cmd.Flags().StringVar(&credBlobStr, "cred-blob", "", "store CTAP 2.1 credBlob string (or hex:<HEX>) on the credential")
	cmd.Flags().BoolVar(&minPINLengthExt, "min-pin-length", false, "request current minimum PIN length via minPinLength extension")
	cmd.Flags().BoolVar(&verifyAtt, "verify", false, "cryptographically verify the returned WebAuthn/CTAP2 attestation statement")
	cmd.Flags().StringVar(&attCertOut, "attestation-cert", "", "write PEM-encoded x5c attestation certificate(s) to file")
	cmd.Flags().BoolVar(&hmacSecret, "hmac-secret", false, "enable the hmac-secret PRF extension on the credential")
	cmd.Flags().StringVar(&salt1Hex, "salt", "", "hex-encoded 32-byte salt1 for CTAP 2.3 hmac-secret-mc PRF evaluation during registration")
	cmd.Flags().StringVar(&salt2Hex, "salt2", "", "optional second hex-encoded 32-byte salt2 for hmac-secret-mc (requires --salt)")
	cmd.Flags().BoolVar(&thirdPartyPayment, "third-party-payment", false, "request CTAP 2.3 thirdPartyPayment (Secure Payment Confirmation) extension")
	cmd.Flags().BoolVar(&pinComplexity, "pin-complexity", false, "request CTAP 2.3 pinComplexityPolicy extension output")
	cmd.Flags().StringVar(&chalHex, "challenge", "", "hex-encoded 32-byte clientDataHash (default: random)")
	cobrax.RegisterFlagCompletions(cmd, map[string]cobra.CompletionFunc{
		"algorithm":              CompleteCOSEAlgs,
		"attestation-format":     CompleteAttestationFormats,
		"attestation-cert":       cobrax.CompleteFileExts("pem", "crt"),
		"cred-protect":           CompleteCredProtectLevels,
		"enterprise-attestation": cobrax.CompleteStatic("1\tvendor-facilitated", "2\tplatform-managed"),
	})
	return cmd
}

func assertCmd(h Hooks) *cobra.Command {
	var (
		rpID        string
		allowHex    []string
		uv          bool
		uvBuiltin   bool
		up          bool
		getCredBlob bool
		verifyPEM   string
		salt1Hex    string
		salt2Hex    string
		chalHex     string
	)
	cmd := &cobra.Command{
		Use:   "assert",
		Short: "request WebAuthn/CTAP2 assertion(s) (authenticatorGetAssertion)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if rpID == "" {
				return clierr.Usage("--rp is required")
			}
			cdh, err := parseOrRandom32(chalHex, "--challenge")
			if err != nil {
				return err
			}
			hmacIn, err := parseHMACSecretFlags(salt1Hex, salt2Hex)
			if err != nil {
				return err
			}
			var verifyPub crypto.PublicKey
			if verifyPEM != "" {
				verifyPub, err = readPublicKeyPEM(verifyPEM)
				if err != nil {
					return err
				}
			}
			var allow []ctap.CredentialDescriptor
			for _, hexID := range allowHex {
				id, err := hex.DecodeString(strings.TrimSpace(hexID))
				if err != nil || len(id) == 0 {
					return clierr.Usage("invalid --allow hex credential ID %q", hexID)
				}
				allow = append(allow, ctap.CredentialDescriptor{Type: "public-key", ID: id})
			}

			var exts map[string]any
			if getCredBlob {
				exts = map[string]any{"credBlob": true}
			}

			return h.WithClient(cmd.Context(), func(c *ctap.Client) error {
				opts := map[string]bool{}
				if !up {
					opts["up"] = false
				}
				req := ctap.GetAssertionRequest{
					RPID:           rpID,
					ClientDataHash: cdh,
					AllowList:      allow,
					Extensions:     exts,
					Options:        opts,
					HMACSecret:     hmacIn,
				}
				needAuth := uv || uvBuiltin
				if !needAuth {
					if info, ierr := c.GetInfo(cmd.Context()); ierr == nil && info.Options["alwaysUv"] && (info.Options["clientPin"] || info.Options["uv"]) {
						needAuth = true
					}
				}
				if needAuth {
					tok, err := acquireAuthToken(cmd.Context(), h, c, ctap.PermGetAssertion, rpID, uvBuiltin)
					if err != nil {
						return err
					}
					defer tok.Clear()
					req.PinToken = tok
				}

				asserts, err := c.GetAssertion(cmd.Context(), req)
				if err != nil {
					return err
				}
				defer func() {
					for i := range asserts {
						if asserts[i].HMACSecret != nil {
							asserts[i].HMACSecret.Clear()
						}
					}
				}()

				if verifyPub != nil {
					for i := range asserts {
						if err := ctap.VerifyAssertionWithPublicKey(&asserts[i], 0, verifyPub, rpID, cdh); err != nil {
							return fmt.Errorf("assertion %d verification failed: %w", i, err)
						}
					}
				}

				hasHMAC1, hasHMAC2, hasCredBlob := false, false, false
				parsedAD := make([]*ctap.AuthData, len(asserts))
				for i, as := range asserts {
					ad, _ := ctap.ParseAuthData(as.AuthData)
					parsedAD[i] = ad
					if ad != nil {
						if _, ok := ad.Extensions["credBlob"].([]byte); ok {
							hasCredBlob = true
						}
					}
					if as.HMACSecret != nil {
						hasHMAC1 = true
						if len(as.HMACSecret.Output2) > 0 {
							hasHMAC2 = true
						}
					}
				}
				s := sheet.New(cmd.OutOrStdout())
				hdr := []string{"#", "credential id", "user", "sign count"}
				if h.verbose() {
					hdr = append(hdr, "signature")
				} else {
					hdr = append(hdr, "sig bytes")
				}
				if verifyPub != nil {
					hdr = append(hdr, "verified")
				}
				if hasCredBlob {
					hdr = append(hdr, "credBlob")
				}
				if hasHMAC1 {
					hdr = append(hdr, "hmac secret 1")
				}
				if hasHMAC2 {
					hdr = append(hdr, "hmac secret 2")
				}
				s.Header(hdr...)
				for i, as := range asserts {
					credStr := "-"
					if as.Credential != nil && len(as.Credential.ID) > 0 {
						credStr = hex.EncodeToString(as.Credential.ID)
					}
					userStr := "-"
					if as.User != nil && as.User.Name != "" {
						userStr = as.User.Name
					}
					var count uint32
					if parsedAD[i] != nil {
						count = parsedAD[i].SignCount
					}
					sigStr := strconv.Itoa(len(as.Signature))
					if h.verbose() {
						sigStr = hex.EncodeToString(as.Signature)
					}
					row := []string{strconv.Itoa(i), credStr, userStr, strconv.FormatUint(uint64(count), 10), sigStr}
					if verifyPub != nil {
						row = append(row, "ok")
					}
					if hasCredBlob {
						cb := "-"
						if parsedAD[i] != nil {
							if b, ok := parsedAD[i].Extensions["credBlob"].([]byte); ok {
								cb = hex.EncodeToString(b)
							}
						}
						row = append(row, cb)
					}
					if hasHMAC1 {
						hs1 := "-"
						if as.HMACSecret != nil && len(as.HMACSecret.Output1) > 0 {
							hs1 = hex.EncodeToString(as.HMACSecret.Output1)
						}
						row = append(row, hs1)
					}
					if hasHMAC2 {
						hs2 := "-"
						if as.HMACSecret != nil && len(as.HMACSecret.Output2) > 0 {
							hs2 = hex.EncodeToString(as.HMACSecret.Output2)
						}
						row = append(row, hs2)
					}
					s.Row(row...)
				}
				return s.Flush()
			})
		},
	}
	cmd.Flags().StringVar(&rpID, "rp", "", "Relying Party ID (e.g. example.com)")
	cmd.Flags().StringSliceVar(&allowHex, "allow", nil, "hex credential ID(s) to allow")
	cmd.Flags().BoolVar(&uv, "uv", false, "require user verification (FIDO2 PIN or built-in UV)")
	cmd.Flags().BoolVar(&uvBuiltin, "uv-builtin", false, "use built-in user verification (fingerprint/biometric) instead of prompting for PIN")
	cmd.Flags().BoolVar(&up, "up", true, "require user presence (physical touch)")
	cmd.Flags().BoolVar(&getCredBlob, "get-cred-blob", false, "request stored CTAP 2.1 credBlob extension bytes")
	cmd.Flags().StringVar(&verifyPEM, "verify", "", "verify assertion signature against a PKIX PEM public key (or certificate) file")
	cmd.Flags().StringVar(&salt1Hex, "salt", "", "hex-encoded 32-byte salt1 for hmac-secret PRF evaluation")
	cmd.Flags().StringVar(&salt2Hex, "salt2", "", "optional second hex-encoded 32-byte salt2 for hmac-secret (requires --salt)")
	cmd.Flags().StringVar(&chalHex, "challenge", "", "hex-encoded 32-byte clientDataHash (default: random)")
	cobrax.RegisterFlagCompletions(cmd, map[string]cobra.CompletionFunc{
		"verify": cobrax.CompleteFileExts("pem", "pub", "crt"),
	})
	return cmd
}

func accessCmd(h Hooks) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "access",
		Aliases: []string{"pin", "authenticator"},
		Short:   "manage FIDO2 PIN, UV retries, min length, complexity, AlwaysUV, enterprise attestation, and PPUAT",
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "retries",
		Short: "show remaining FIDO2 PIN retry attempts",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return h.WithClient(cmd.Context(), func(c *ctap.Client) error {
				retries, powerCycle, err := c.GetPINRetries(cmd.Context())
				if err != nil {
					return err
				}
				if powerCycle {
					_, err = fmt.Fprintf(cmd.OutOrStdout(), "FIDO2 PIN retries remaining: %d (power cycle required)\n", retries)
					return err
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "FIDO2 PIN retries remaining: %d\n", retries)
				return err
			})
		},
	})
	cmd.AddCommand(&cobra.Command{
		Use:   "uv-retries",
		Short: "show remaining built-in user verification (biometric) retries",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return h.WithClient(cmd.Context(), func(c *ctap.Client) error {
				retries, err := c.GetUVRetries(cmd.Context())
				if err != nil {
					return err
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "FIDO2 UV retries remaining: %d\n", retries)
				return err
			})
		},
	})
	cmd.AddCommand(&cobra.Command{
		Use:   "verify-pin",
		Short: "verify the FIDO2 PIN against the authenticator",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			pin, err := h.Secret(h.PinEnvVar, "FIDO2 PIN: ")
			if err != nil {
				return err
			}
			defer clear(pin)
			return h.WithClient(cmd.Context(), func(c *ctap.Client) error {
				tok, err := c.GetPINToken(cmd.Context(), pin, ctap.PermGetAssertion, "verify.local")
				if err != nil {
					return err
				}
				tok.Clear()
				_, err = fmt.Fprintln(cmd.OutOrStdout(), "FIDO2 PIN verified")
				return err
			})
		},
	})
	cmd.AddCommand(&cobra.Command{
		Use:     "set-pin",
		Aliases: []string{"set"},
		Short:   "set an initial FIDO2 PIN",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			next, err := h.NewSecret(h.NewPinEnvVar, "New FIDO2 PIN: ")
			if err != nil {
				return err
			}
			defer clear(next)
			return h.WithClient(cmd.Context(), func(c *ctap.Client) error {
				if err := c.SetPIN(cmd.Context(), next); err != nil {
					return err
				}
				_, err = fmt.Fprintln(cmd.OutOrStdout(), "FIDO2 PIN set")
				return err
			})
		},
	})
	cmd.AddCommand(&cobra.Command{
		Use:     "change-pin",
		Aliases: []string{"change"},
		Short:   "set or change the FIDO2 PIN",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return h.WithClient(cmd.Context(), func(c *ctap.Client) error {
				info, err := c.GetInfo(cmd.Context())
				if err != nil {
					return err
				}
				if !info.Options["clientPin"] {
					next, err := h.NewSecret(h.NewPinEnvVar, "New FIDO2 PIN: ")
					if err != nil {
						return err
					}
					defer clear(next)
					if err := c.SetPIN(cmd.Context(), next); err != nil {
						return err
					}
				} else {
					cur, err := h.Secret(h.PinEnvVar, "Current FIDO2 PIN: ")
					if err != nil {
						return err
					}
					defer clear(cur)
					next, err := h.NewSecret(h.NewPinEnvVar, "New FIDO2 PIN: ")
					if err != nil {
						return err
					}
					defer clear(next)
					if err := c.ChangePIN(cmd.Context(), cur, next); err != nil {
						return err
					}
				}
				_, err = fmt.Fprintln(cmd.OutOrStdout(), "FIDO2 PIN updated")
				return err
			})
		},
	})

	var (
		rpIDs       []string
		forceChange bool
		complexity  bool
	)
	minLenCmd := &cobra.Command{
		Use:   "set-min-length <LENGTH>",
		Short: "set minimum FIDO2 PIN length (CTAP 2.1) and optional CTAP 2.3 complexity policy",
		Args:  cobra.ExactArgs(1),
		ValidArgsFunction: cobrax.CompleteArgs(func() ([]string, cobra.ShellCompDirective) {
			return []string{
				"4\tdefault minimum (4)",
				"6\t6 characters",
				"8\t8 characters",
			}, cobra.ShellCompDirectiveNoFileComp | cobra.ShellCompDirectiveKeepOrder
		}),
		RunE: func(cmd *cobra.Command, args []string) error {
			n, err := strconv.ParseUint(args[0], 10, 8)
			if err != nil || n < 4 || n > 63 {
				return clierr.Usage("minimum PIN length must be between 4 and 63")
			}
			pin, err := h.Secret(h.PinEnvVar, "FIDO2 PIN: ")
			if err != nil {
				return err
			}
			defer clear(pin)
			return h.WithClient(cmd.Context(), func(c *ctap.Client) error {
				tok, err := c.GetPINToken(cmd.Context(), pin, ctap.PermAuthenticatorConfig, "")
				if err != nil {
					return err
				}
				defer tok.Clear()
				var complexityPtr *bool
				if cmd.Flags().Changed("complexity") {
					complexityPtr = &complexity
				}
				if err := c.ConfigureMinPINLength(cmd.Context(), tok, ctap.MinPINLengthConfig{
					MinPINLength:      uint(n),
					RPIDs:             rpIDs,
					ForceChange:       forceChange,
					EnforceComplexity: complexityPtr,
				}); err != nil {
					return err
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "minimum FIDO2 PIN length set to %d\n", n)
				return err
			})
		},
	}
	minLenCmd.Flags().StringSliceVar(&rpIDs, "rp-id", nil, "RP ID(s) permitted to query minimum PIN length")
	minLenCmd.Flags().BoolVar(&forceChange, "force-change", false, "require a PIN change before next use")
	minLenCmd.Flags().BoolVar(&complexity, "complexity", false, "enable CTAP 2.3 PIN complexity policy")
	cmd.AddCommand(minLenCmd)

	cmd.AddCommand(&cobra.Command{
		Use:   "toggle-always-uv",
		Short: "toggle CTAP 2.1 Always Require User Verification (alwaysUv)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			pin, err := h.Secret(h.PinEnvVar, "FIDO2 PIN: ")
			if err != nil {
				return err
			}
			defer clear(pin)
			return h.WithClient(cmd.Context(), func(c *ctap.Client) error {
				tok, err := c.GetPINToken(cmd.Context(), pin, ctap.PermAuthenticatorConfig, "")
				if err != nil {
					return err
				}
				defer tok.Clear()
				if err := c.ToggleAlwaysUV(cmd.Context(), tok); err != nil {
					return err
				}
				var enabled bool
				if info, err := c.GetInfo(cmd.Context()); err == nil {
					enabled = info.Options["alwaysUv"]
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "FIDO2 alwaysUv is now %v\n", enabled)
				return err
			})
		},
	})
	cmd.AddCommand(&cobra.Command{
		Use:   "enable-enterprise-attestation",
		Short: "enable CTAP 2.1 Enterprise Attestation",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			pin, err := h.Secret(h.PinEnvVar, "FIDO2 PIN: ")
			if err != nil {
				return err
			}
			defer clear(pin)
			return h.WithClient(cmd.Context(), func(c *ctap.Client) error {
				tok, err := c.GetPINToken(cmd.Context(), pin, ctap.PermAuthenticatorConfig, "")
				if err != nil {
					return err
				}
				defer tok.Clear()
				if err := c.EnableEnterpriseAttestation(cmd.Context(), tok); err != nil {
					return err
				}
				_, err = fmt.Fprintln(cmd.OutOrStdout(), "FIDO2 enterprise attestation enabled")
				return err
			})
		},
	})
	cmd.AddCommand(&cobra.Command{
		Use:   "enable-long-touch-reset",
		Short: "require a CTAP 2.3 5-second long touch to confirm factory reset",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			pin, err := h.Secret(h.PinEnvVar, "FIDO2 PIN: ")
			if err != nil {
				return err
			}
			defer clear(pin)
			return h.WithClient(cmd.Context(), func(c *ctap.Client) error {
				tok, err := c.GetPINToken(cmd.Context(), pin, ctap.PermAuthenticatorConfig, "")
				if err != nil {
					return err
				}
				defer tok.Clear()
				if err := c.EnableLongTouchForReset(cmd.Context(), tok); err != nil {
					return err
				}
				_, err = fmt.Fprintln(cmd.OutOrStdout(), "FIDO2 long touch for reset enabled")
				return err
			})
		},
	})
	var ppuatUVBuiltin bool
	ppuatCmd := &cobra.Command{
		Use:   "ppuat",
		Short: "obtain a CTAP 2.3 Persistent PIN/UV Auth Token (read-only credential management & identifier decryption)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return h.WithClient(cmd.Context(), func(c *ctap.Client) error {
				tok, err := acquirePersistentToken(cmd.Context(), h, c, ppuatUVBuiltin)
				if err != nil {
					return err
				}
				defer tok.Clear()
				s := sheet.New(cmd.OutOrStdout())
				s.Row("PPUAT", hex.EncodeToString(tok.Token))
				s.Row("Protocol", strconv.FormatUint(uint64(tok.Protocol), 10))
				s.Row("Permissions", "pcmr (0x40)")
				if info, ierr := c.GetInfo(cmd.Context()); ierr == nil {
					if len(info.EncIdentifier) > 0 {
						if id, derr := tok.DecryptIdentifier(info.EncIdentifier); derr == nil {
							s.Row("Device identifier", hex.EncodeToString(id))
						}
					}
					if len(info.EncCredStoreState) > 0 {
						if st, derr := tok.DecryptCredStoreState(info.EncCredStoreState); derr == nil {
							s.Row("Cred store state", hex.EncodeToString(st))
						}
					}
				}
				return s.Flush()
			})
		},
	}
	ppuatCmd.Flags().BoolVar(&ppuatUVBuiltin, "uv-builtin", false, "use built-in user verification (fingerprint/biometric) instead of prompting for PIN")
	cmd.AddCommand(ppuatCmd)
	return cmd
}

func resetCmd(h Hooks) *cobra.Command {
	var force bool
	cmd := &cobra.Command{
		Use:   "reset",
		Short: "factory-reset the FIDO2 authenticator, erasing all passkeys and PIN",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := h.Confirm(force, fmt.Sprintf("Reset FIDO2 %s and erase ALL passkeys and FIDO2 PIN?", h.DeviceLabel)); err != nil {
				return err
			}
			err := h.WithClient(cmd.Context(), func(c *ctap.Client) error {
				if info, ierr := c.GetInfo(cmd.Context()); ierr == nil && info.LongTouchForReset && h.errWriter() != nil {
					_, _ = fmt.Fprintln(h.errWriter(), "Note: this authenticator requires a 5-second long touch to confirm reset.")
				}
				return c.Reset(cmd.Context())
			})
			if err == nil {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), "FIDO2 reset complete")
				return err
			}
			// CTAP2 §6.6 requires authenticatorReset within 5 seconds of power-up;
			// authenticators return 0x30 (NOT_ALLOWED) after that window elapses.
			var se ctap.StatusError
			if !errors.As(err, &se) || byte(se) != ctap.StatusNotAllowed {
				return err
			}
			if h.ResetReinsert != nil {
				handled, rerr := h.ResetReinsert(cmd.Context())
				if rerr != nil {
					return rerr
				}
				if handled {
					_, err = fmt.Fprintln(cmd.OutOrStdout(), "FIDO2 reset complete")
					return err
				}
			}
			return fmt.Errorf("%w: remove the %s and re-insert/re-tap within 5 seconds", err, h.DeviceLabel)
		},
	}
	cmd.Flags().BoolVarP(&force, "force", "f", false, "skip confirmation prompt")
	return cmd
}

// CompleteCOSEAlgs provides shell completions for COSE signature algorithms
// (classical RFC 9053, fully-specified RFC 9864, and post-quantum RFC 9964 ML-DSA).
var CompleteCOSEAlgs = cobrax.CompleteStatic(
	"es256\tECDSA P-256 with SHA-256 (COSE -7)",
	"eddsa\tEd25519 (COSE -8)",
	"es384\tECDSA P-384 with SHA-384 (COSE -35)",
	"es512\tECDSA P-521 with SHA-512 (COSE -36)",
	"rs256\tRSASSA-PKCS1-v1_5 with SHA-256 (COSE -257)",
	"esp256\tFully-specified ECDSA P-256 / SHA-256 (RFC 9864, COSE -9)",
	"ed25519\tFully-specified Ed25519 (RFC 9864, COSE -19)",
	"esp384\tFully-specified ECDSA P-384 / SHA-384 (RFC 9864, COSE -51)",
	"esp512\tFully-specified ECDSA P-521 / SHA-512 (RFC 9864, COSE -52)",
	"mldsa44\tPost-quantum FIPS 204 ML-DSA-44 (RFC 9964, COSE -48)",
	"mldsa65\tPost-quantum FIPS 204 ML-DSA-65 (RFC 9964, COSE -49)",
	"mldsa87\tPost-quantum FIPS 204 ML-DSA-87 (RFC 9964, COSE -50)",
)

// CompleteAttestationFormats provides shell completions for CTAP 2.3 / WebAuthn L3
// attestation statement format preferences.
var CompleteAttestationFormats = cobrax.CompleteStatic(
	"packed\tWebAuthn packed attestation",
	"fido-u2f\tlegacy FIDO U2F attestation",
	"compound\tWebAuthn Level 3 compound attestation (e.g. classical + PQC)",
	"none\tno attestation statement",
)

// CompleteCredProtectLevels provides shell completions for CTAP 2.1 credProtect levels.
var CompleteCredProtectLevels = cobrax.CompleteStatic(
	"1\tuserVerificationOptional",
	"2\tuserVerificationOptionalWithCredentialIDList",
	"3\tuserVerificationRequired",
)

func acquireAuthToken(ctx context.Context, h Hooks, c *ctap.Client, perm uint8, rpID string, useUV bool) (*ctap.PINToken, error) {
	if useUV {
		if w := h.errWriter(); w != nil {
			_, _ = fmt.Fprintf(w, "Verify user on your %s...\n", h.DeviceLabel)
		}
		return c.GetUVToken(ctx, perm, rpID)
	}
	pinEnv := ""
	if h.PinEnvVar != "" {
		pinEnv = strings.TrimSpace(os.Getenv(h.PinEnvVar))
	}
	if pinEnv == "" {
		if info, err := c.GetInfo(ctx); err == nil && info.Options["uv"] {
			if w := h.errWriter(); w != nil {
				_, _ = fmt.Fprintf(w, "Verify user on your %s...\n", h.DeviceLabel)
			}
			tok, err := c.GetUVToken(ctx, perm, rpID)
			if err == nil {
				return tok, nil
			}
			if !isUVUnsupported(err) {
				return nil, err
			}
		}
	}
	pin, err := h.Secret(h.PinEnvVar, "FIDO2 PIN: ")
	if err != nil {
		return nil, err
	}
	defer clear(pin)
	return c.GetPINToken(ctx, pin, perm, rpID)
}

func acquirePersistentToken(ctx context.Context, h Hooks, c *ctap.Client, useUV bool) (*ctap.PINToken, error) {
	if useUV {
		if w := h.errWriter(); w != nil {
			_, _ = fmt.Fprintf(w, "Verify user on your %s...\n", h.DeviceLabel)
		}
		return c.GetPersistentUVToken(ctx)
	}
	pinEnv := ""
	if h.PinEnvVar != "" {
		pinEnv = strings.TrimSpace(os.Getenv(h.PinEnvVar))
	}
	if pinEnv == "" {
		if info, err := c.GetInfo(ctx); err == nil && info.Options["uv"] {
			if w := h.errWriter(); w != nil {
				_, _ = fmt.Fprintf(w, "Verify user on your %s...\n", h.DeviceLabel)
			}
			tok, err := c.GetPersistentUVToken(ctx)
			if err == nil {
				return tok, nil
			}
			if !isUVUnsupported(err) {
				return nil, err
			}
		}
	}
	pin, err := h.Secret(h.PinEnvVar, "FIDO2 PIN: ")
	if err != nil {
		return nil, err
	}
	defer clear(pin)
	return c.GetPersistentPINToken(ctx, pin)
}

func isUVUnsupported(err error) bool {
	if errors.Is(err, ctap.ErrUnsupported) {
		return true
	}
	var se ctap.StatusError
	if errors.As(err, &se) {
		switch byte(se) {
		case ctap.StatusUnsupportedOption, ctap.StatusInvalidSubcommand, ctap.StatusNotAllowed:
			return true
		}
	}
	return false
}

func parseTextOrHex(val, flagName string) ([]byte, error) {
	if strings.HasPrefix(val, "hex:") || strings.HasPrefix(val, "HEX:") {
		b, err := hex.DecodeString(strings.TrimSpace(val[4:]))
		if err != nil || len(b) == 0 {
			return nil, clierr.Usage("invalid hex value for %s", flagName)
		}
		return b, nil
	}
	return []byte(val), nil
}

func readPublicKeyPEM(path string) (crypto.PublicKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	for len(raw) > 0 {
		var blk *pem.Block
		blk, raw = pem.Decode(raw)
		if blk == nil {
			break
		}
		switch blk.Type {
		case "PUBLIC KEY":
			return x509.ParsePKIXPublicKey(blk.Bytes)
		case "CERTIFICATE":
			cert, err := x509.ParseCertificate(blk.Bytes)
			if err != nil {
				return nil, err
			}
			return cert.PublicKey, nil
		}
	}
	return nil, clierr.Usage("%s contains no PEM PUBLIC KEY or CERTIFICATE block", path)
}

func asUintVal(v any) uint {
	switch x := v.(type) {
	case uint:
		return x
	case uint64:
		return uint(x)
	case int:
		if x > 0 {
			return uint(x)
		}
	case int64:
		if x > 0 {
			return uint(x)
		}
	}
	return 0
}

func parseCOSEAlg(name string) (int, error) {
	alg, err := ctap.ParseCOSEAlg(name)
	if err != nil {
		return 0, clierr.Usage("%v", err)
	}
	return alg, nil
}

func formatCOSEAlg(alg int) string {
	name := ctap.COSEAlgName(alg)
	if name == strconv.Itoa(alg) {
		return name
	}
	return fmt.Sprintf("%s (%d)", name, alg)
}

func formatConfigCommand(id uint) string {
	switch id {
	case ctap.ConfigCmdEnableEnterpriseAttestation:
		return "enableEnterpriseAttestation (1)"
	case ctap.ConfigCmdToggleAlwaysUV:
		return "toggleAlwaysUv (2)"
	case ctap.ConfigCmdSetMinPINLength:
		return "setMinPINLength (3)"
	case ctap.ConfigCmdEnableLongTouchForReset:
		return "enableLongTouchForReset (4)"
	case ctap.ConfigCmdVendorPrototype:
		return "vendorPrototype (255)"
	default:
		return strconv.FormatUint(uint64(id), 10)
	}
}

func parseHMACSecretFlags(salt1Hex, salt2Hex string) (*ctap.HMACSecretInput, error) {
	s1Hex := strings.TrimSpace(salt1Hex)
	s2Hex := strings.TrimSpace(salt2Hex)
	if s1Hex == "" && s2Hex == "" {
		return nil, nil
	}
	if s1Hex == "" {
		return nil, clierr.Usage("--salt2 requires --salt")
	}
	s1, err := hex.DecodeString(s1Hex)
	if err != nil || len(s1) != 32 {
		return nil, clierr.Usage("--salt must be 32 bytes (64 hex chars)")
	}
	var s2 []byte
	if s2Hex != "" {
		s2, err = hex.DecodeString(s2Hex)
		if err != nil || len(s2) != 32 {
			return nil, clierr.Usage("--salt2 must be 32 bytes (64 hex chars)")
		}
	}
	return &ctap.HMACSecretInput{Salt1: s1, Salt2: s2}, nil
}

func parseOrRandom32(hexStr, flagName string) ([]byte, error) {
	if strings.TrimSpace(hexStr) == "" {
		b := make([]byte, 32)
		_, _ = rand.Read(b)
		return b, nil
	}
	b, err := hex.DecodeString(strings.TrimSpace(hexStr))
	if err != nil || len(b) != 32 {
		return nil, clierr.Usage("%s must be 32 bytes (64 hex chars)", flagName)
	}
	return b, nil
}

func parseOrRandomBytes(hexStr string, defaultLen int, flagName string) ([]byte, error) {
	if strings.TrimSpace(hexStr) == "" {
		b := make([]byte, defaultLen)
		_, _ = rand.Read(b)
		return b, nil
	}
	b, err := hex.DecodeString(strings.TrimSpace(hexStr))
	if err != nil || len(b) == 0 {
		return nil, clierr.Usage("%s must be non-empty hex", flagName)
	}
	return b, nil
}

func formatAuthFlags(flags byte) string {
	var parts []string
	if flags&ctap.FlagUP != 0 {
		parts = append(parts, "UP")
	}
	if flags&ctap.FlagUV != 0 {
		parts = append(parts, "UV")
	}
	if flags&ctap.FlagBE != 0 {
		parts = append(parts, "BE")
	}
	if flags&ctap.FlagBS != 0 {
		parts = append(parts, "BS")
	}
	if flags&ctap.FlagAT != 0 {
		parts = append(parts, "AT")
	}
	if flags&ctap.FlagED != 0 {
		parts = append(parts, "ED")
	}
	if len(parts) == 0 {
		return fmt.Sprintf("0x%02x", flags)
	}
	return fmt.Sprintf("0x%02x (%s)", flags, strings.Join(parts, "|"))
}
