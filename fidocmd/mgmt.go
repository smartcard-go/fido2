package fidocmd

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/clikit/cobrax"
	"github.com/smartcard-go/clikit/sheet"
	"github.com/smartcard-go/clikit/termio"
	"github.com/smartcard-go/ctap"
	"github.com/spf13/cobra"
)

func credMgmtToken(ctx context.Context, h Hooks, c *ctap.Client, ppuatHex string, readOnly bool) (*ctap.PINToken, error) {
	if readOnly {
		tok, ok, err := parsePPUATFlag(h.PPUATEnvVar, ppuatHex)
		if err != nil {
			return nil, err
		}
		if ok {
			return tok, nil
		}
	}
	pin, err := h.Secret(h.PinEnvVar, "FIDO2 PIN: ")
	if err != nil {
		return nil, err
	}
	defer clear(pin)
	return c.GetPINToken(ctx, pin, ctap.PermCredentialManagement, "")
}

func parsePPUATFlag(envVar, flagVal string) (*ctap.PINToken, bool, error) {
	hexStr := strings.TrimSpace(flagVal)
	if hexStr == "" && envVar != "" {
		hexStr = strings.TrimSpace(os.Getenv(envVar))
	}
	if hexStr == "" {
		return nil, false, nil
	}
	raw, err := hex.DecodeString(hexStr)
	if err != nil || (len(raw) != 16 && len(raw) != 32) {
		clear(raw)
		return nil, false, clierr.Usage("invalid --ppuat hex token (expected 32 bytes / 64 hex chars)")
	}
	defer clear(raw)
	return ctap.NewPersistentPINToken(raw), true, nil
}

func credentialsCmd(h Hooks) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "credentials",
		Aliases: []string{"creds", "passkeys"},
		Short:   "inspect, list, show, update, and delete CTAP 2.1/2.3 discoverable credentials (passkeys)",
	}

	var infoPPUAT string
	infoCmd := &cobra.Command{
		Use:   "info",
		Short: "show discoverable credential storage counts",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return h.WithClient(cmd.Context(), func(c *ctap.Client) error {
				tok, err := credMgmtToken(cmd.Context(), h, c, infoPPUAT, true)
				if err != nil {
					return err
				}
				defer tok.Clear()
				meta, err := c.CredentialMetadata(cmd.Context(), tok)
				if err != nil {
					return err
				}
				s := sheet.New(cmd.OutOrStdout())
				s.Row("Existing passkeys", strconv.FormatUint(uint64(meta.ExistingResidentCredentials), 10))
				s.Row("Remaining slots", strconv.FormatUint(uint64(meta.MaxPossibleRemainingCreds), 10))
				return s.Flush()
			})
		},
	}
	infoCmd.Flags().StringVar(&infoPPUAT, "ppuat", "", fmt.Sprintf("hex-encoded CTAP 2.3 Persistent PIN/UV Auth Token (or %s)", h.PPUATEnvVar))
	cmd.AddCommand(infoCmd)

	var (
		rpFilter  string
		listPPUAT string
	)
	listCmd := &cobra.Command{
		Use:     "list",
		Aliases: []string{"ls"},
		Short:   "list stored FIDO2 discoverable credentials",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return h.WithClient(cmd.Context(), func(c *ctap.Client) error {
				tok, err := credMgmtToken(cmd.Context(), h, c, listPPUAT, true)
				if err != nil {
					return err
				}
				defer tok.Clear()
				creds, err := c.ListCredentials(cmd.Context(), tok)
				if err != nil {
					return err
				}
				var filtered []ctap.DiscoverableCredential
				for _, cr := range creds {
					if rpFilter != "" && !strings.EqualFold(cr.RP.ID, rpFilter) {
						continue
					}
					filtered = append(filtered, cr)
				}
				if len(filtered) == 0 {
					_, err := fmt.Fprintln(cmd.OutOrStdout(), "no discoverable credentials stored")
					return err
				}
				s := sheet.New(cmd.OutOrStdout())
				if h.verbose() {
					s.Header("rp", "user", "user id", "algorithm", "credProtect", "large blob", "payment", "credential id")
				} else {
					s.Header("rp", "user", "algorithm", "credential id")
				}
				for _, cr := range filtered {
					u := cr.User.Name
					if cr.User.DisplayName != "" && cr.User.DisplayName != u {
						u += " (" + cr.User.DisplayName + ")"
					}
					alg := "-"
					if cr.PublicKey != nil {
						alg = cr.PublicKey.AlgorithmName()
					}
					if h.verbose() {
						lb := "no"
						if len(cr.LargeBlobKey) > 0 {
							lb = "yes"
						}
						pay := "no"
						if cr.ThirdPartyPayment {
							pay = "yes"
						}
						s.Row(cr.RP.ID, u, hex.EncodeToString(cr.User.ID), alg, formatCredProtectShort(cr.CredProtect), lb, pay, hex.EncodeToString(cr.CredentialID.ID))
					} else {
						s.Row(cr.RP.ID, u, alg, hex.EncodeToString(cr.CredentialID.ID))
					}
				}
				return s.Flush()
			})
		},
	}
	listCmd.Flags().StringVar(&rpFilter, "rp", "", "filter credentials by Relying Party ID")
	listCmd.Flags().StringVar(&listPPUAT, "ppuat", "", fmt.Sprintf("hex-encoded CTAP 2.3 Persistent PIN/UV Auth Token (or %s)", h.PPUATEnvVar))
	cmd.AddCommand(listCmd)

	var (
		pemOnly   bool
		showPPUAT string
	)
	showCmd := &cobra.Command{
		Use:   "show <CREDENTIAL-ID-PREFIX>",
		Short: "show full details and public key for a discoverable credential",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(args[0]) == "" {
				return clierr.Usage("credential ID or prefix is required")
			}
			return h.WithClient(cmd.Context(), func(c *ctap.Client) error {
				tok, err := credMgmtToken(cmd.Context(), h, c, showPPUAT, true)
				if err != nil {
					return err
				}
				defer tok.Clear()
				cr, err := findCredentialByPrefix(cmd.Context(), c, tok, args[0])
				if err != nil {
					return err
				}

				var pubPEM []byte
				if cr.PublicKey != nil {
					if pub, err := cr.PublicKey.CryptoPublicKey(); err == nil {
						if der, err := x509.MarshalPKIXPublicKey(pub); err == nil {
							pubPEM = pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
						}
					}
				}
				if pemOnly {
					if len(pubPEM) == 0 {
						return fmt.Errorf("credential %s has no exportable public key", hex.EncodeToString(cr.CredentialID.ID))
					}
					_, err := cmd.OutOrStdout().Write(pubPEM)
					return err
				}

				s := sheet.New(cmd.OutOrStdout())
				s.Row("RP ID", cr.RP.ID)
				if cr.RP.Name != "" {
					s.Row("RP name", cr.RP.Name)
				}
				if len(cr.RP.RPIDHash) > 0 {
					s.Row("RP ID hash", hex.EncodeToString(cr.RP.RPIDHash))
				}
				s.Row("User", cr.User.Name)
				if cr.User.DisplayName != "" {
					s.Row("Display name", cr.User.DisplayName)
				}
				s.Row("User ID", hex.EncodeToString(cr.User.ID))
				s.Row("Credential ID", hex.EncodeToString(cr.CredentialID.ID))
				if cr.CredentialID.Type != "" {
					s.Row("Type", cr.CredentialID.Type)
				}
				if cr.PublicKey != nil {
					s.Row("Algorithm", fmt.Sprintf("%s (%d)", cr.PublicKey.AlgorithmName(), cr.PublicKey.Algorithm))
					s.Row("Key type", cr.PublicKey.KeyTypeName())
					if h.verbose() && len(cr.PublicKey.Raw) > 0 {
						s.Row("COSE public key", hex.EncodeToString(cr.PublicKey.Raw))
					}
				}
				if cr.CredProtect != 0 {
					s.Row("CredProtect", formatCredProtect(cr.CredProtect))
				}
				if len(cr.LargeBlobKey) > 0 {
					s.Row("LargeBlobKey", hex.EncodeToString(cr.LargeBlobKey))
				}
				if cr.ThirdPartyPayment {
					s.Row("Third-party payment", "true")
				}
				if err := s.Flush(); err != nil {
					return err
				}
				if len(pubPEM) > 0 {
					_, err = fmt.Fprintf(cmd.OutOrStdout(), "\n%s", pubPEM)
					return err
				}
				return nil
			})
		},
	}
	showCmd.Flags().BoolVar(&pemOnly, "pem", false, "output only the PKIX PEM public key")
	showCmd.Flags().StringVar(&showPPUAT, "ppuat", "", fmt.Sprintf("hex-encoded CTAP 2.3 Persistent PIN/UV Auth Token (or %s)", h.PPUATEnvVar))
	cmd.AddCommand(showCmd)

	var (
		userName    string
		displayName string
		userIDHex   string
	)
	updCmd := &cobra.Command{
		Use:   "update-user <CREDENTIAL-ID-PREFIX>",
		Short: "update user name / display name on a discoverable credential (CTAP 2.1)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(args[0]) == "" {
				return clierr.Usage("credential ID or prefix is required")
			}
			if userName == "" && displayName == "" && userIDHex == "" {
				return clierr.Usage("specify at least one of --name, --display-name, or --user-id")
			}
			var explicitUID []byte
			if userIDHex != "" {
				var err error
				explicitUID, err = hex.DecodeString(strings.TrimSpace(userIDHex))
				if err != nil || len(explicitUID) == 0 {
					return clierr.Usage("invalid --user-id hex %q", userIDHex)
				}
			}
			return h.WithClient(cmd.Context(), func(c *ctap.Client) error {
				tok, err := credMgmtToken(cmd.Context(), h, c, "", false)
				if err != nil {
					return err
				}
				defer tok.Clear()

				cr, err := findCredentialByPrefix(cmd.Context(), c, tok, args[0])
				if err != nil {
					return err
				}
				user := ctap.UserEntity{
					ID:          explicitUID,
					Name:        userName,
					DisplayName: displayName,
				}
				if len(user.ID) == 0 {
					user.ID = cr.User.ID
				}
				if user.Name == "" {
					user.Name = cr.User.Name
				}
				if user.DisplayName == "" {
					user.DisplayName = cr.User.DisplayName
				}
				if err := c.UpdateUserInformation(cmd.Context(), tok, cr.CredentialID.ID, user); err != nil {
					return err
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "updated user info on credential %s\n", hex.EncodeToString(cr.CredentialID.ID))
				return err
			})
		},
	}
	updCmd.Flags().StringVar(&userName, "name", "", "new user.name")
	updCmd.Flags().StringVar(&displayName, "display-name", "", "new user.displayName")
	updCmd.Flags().StringVar(&userIDHex, "user-id", "", "hex-encoded user.id (default: preserve existing)")
	cmd.AddCommand(updCmd)

	var force bool
	delCmd := &cobra.Command{
		Use:     "delete <CREDENTIAL-ID-PREFIX>",
		Aliases: []string{"rm"},
		Short:   "delete a discoverable credential by hex credential ID or unique prefix",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(args[0]) == "" {
				return clierr.Usage("credential ID or prefix is required")
			}
			return h.WithClient(cmd.Context(), func(c *ctap.Client) error {
				tok, err := credMgmtToken(cmd.Context(), h, c, "", false)
				if err != nil {
					return err
				}
				defer tok.Clear()
				cr, err := findCredentialByPrefix(cmd.Context(), c, tok, args[0])
				if err != nil {
					return err
				}
				idHex := hex.EncodeToString(cr.CredentialID.ID)
				if err := h.Confirm(force, fmt.Sprintf("Delete FIDO2 credential %s / %s (%s)?", cr.RP.ID, cr.User.Name, idHex)); err != nil {
					return err
				}
				if err := c.DeleteCredential(cmd.Context(), tok, cr.CredentialID.ID); err != nil {
					return err
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "deleted FIDO2 credential %s\n", idHex)
				return err
			})
		},
	}
	delCmd.Flags().BoolVarP(&force, "force", "f", false, "skip confirmation prompt")
	cmd.AddCommand(delCmd)
	return cmd
}

func findCredentialByPrefix(ctx context.Context, c *ctap.Client, tok *ctap.PINToken, query string) (ctap.DiscoverableCredential, error) {
	q := strings.ToLower(strings.TrimSpace(query))
	creds, err := c.ListCredentials(ctx, tok)
	if err != nil {
		return ctap.DiscoverableCredential{}, err
	}
	var matches []ctap.DiscoverableCredential
	for _, cr := range creds {
		idHex := hex.EncodeToString(cr.CredentialID.ID)
		if idHex == q || strings.HasPrefix(idHex, q) {
			matches = append(matches, cr)
		}
	}
	switch len(matches) {
	case 0:
		return ctap.DiscoverableCredential{}, clierr.Usage("no credential matches %q", query)
	case 1:
		return matches[0], nil
	default:
		return ctap.DiscoverableCredential{}, clierr.Usage("%q matches %d credentials; provide a longer hex prefix", query, len(matches))
	}
}

func fingerprintsCmd(h Hooks) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "fingerprints",
		Aliases: []string{"bio", "biometrics"},
		Short:   "manage FIDO2 biometric fingerprint enrollments (CTAP 2.1)",
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "info",
		Short: "show biometric fingerprint sensor capabilities",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return h.WithClient(cmd.Context(), func(c *ctap.Client) error {
				info, err := c.GetFingerprintSensorInfo(cmd.Context())
				if err != nil {
					return err
				}
				s := sheet.New(cmd.OutOrStdout())
				s.Row("Modality", formatBioModality(info.Modality))
				if info.FingerprintKind != 0 {
					s.Row("Sensor kind", formatFingerprintKind(info.FingerprintKind))
				}
				s.Row("Samples required", strconv.FormatUint(uint64(info.MaxCaptureSamplesRequired), 10))
				if info.MaxTemplateFriendlyNameBytes > 0 {
					s.Row("Max name bytes", strconv.FormatUint(uint64(info.MaxTemplateFriendlyNameBytes), 10))
				}
				return s.Flush()
			})
		},
	})
	cmd.AddCommand(&cobra.Command{
		Use:     "list",
		Aliases: []string{"ls"},
		Short:   "list enrolled fingerprint templates",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			pin, err := h.Secret(h.PinEnvVar, "FIDO2 PIN: ")
			if err != nil {
				return err
			}
			defer clear(pin)
			return h.WithClient(cmd.Context(), func(c *ctap.Client) error {
				tok, err := c.GetPINToken(cmd.Context(), pin, ctap.PermBioEnrollment, "")
				if err != nil {
					return err
				}
				defer tok.Clear()
				tmpls, err := c.EnumerateEnrollments(cmd.Context(), tok)
				if err != nil {
					return err
				}
				if len(tmpls) == 0 {
					_, err := fmt.Fprintln(cmd.OutOrStdout(), "no fingerprints enrolled")
					return err
				}
				s := sheet.New(cmd.OutOrStdout())
				s.Header("id", "name")
				for _, t := range tmpls {
					s.Row(hex.EncodeToString(t.ID), t.FriendlyName)
				}
				return s.Flush()
			})
		},
	})

	var (
		enrollName    string
		enrollTimeout uint
	)
	addCmd := &cobra.Command{
		Use:     "add",
		Aliases: []string{"enroll"},
		Short:   "enroll a new fingerprint template",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			pin, err := h.Secret(h.PinEnvVar, "FIDO2 PIN: ")
			if err != nil {
				return err
			}
			defer clear(pin)
			return h.WithClient(cmd.Context(), func(c *ctap.Client) error {
				tok, err := c.GetPINToken(cmd.Context(), pin, ctap.PermBioEnrollment, "")
				if err != nil {
					return err
				}
				defer tok.Clear()

				if w := h.errWriter(); w != nil {
					_, _ = fmt.Fprintln(w, "Place your finger on the sensor...")
				}
				res, err := c.EnrollBegin(cmd.Context(), tok, enrollTimeout)
				if err != nil {
					return err
				}
				tid := res.TemplateID
				for res.RemainingSamples > 0 {
					if w := h.errWriter(); w != nil {
						_, _ = fmt.Fprintf(w, "Lift and touch sensor again (%d samples remaining)...\n", res.RemainingSamples)
					}
					res, err = c.EnrollCaptureNextSample(cmd.Context(), tok, tid, enrollTimeout)
					if err != nil {
						if errors.Is(err, context.Canceled) {
							_ = c.CancelEnrollment(context.Background())
						}
						return err
					}
				}
				if enrollName != "" {
					if err := c.SetBioFriendlyName(cmd.Context(), tok, tid, enrollName); err != nil {
						return err
					}
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "enrolled fingerprint %s\n", hex.EncodeToString(tid))
				return err
			})
		},
	}
	addCmd.Flags().StringVar(&enrollName, "name", "", "friendly name for the enrolled fingerprint")
	addCmd.Flags().UintVar(&enrollTimeout, "timeout", 15000, "per-sample capture timeout in milliseconds")
	cmd.AddCommand(addCmd)

	cmd.AddCommand(&cobra.Command{
		Use:   "rename <TEMPLATE-ID-HEX> <NAME>",
		Short: "set a friendly name on an enrolled fingerprint",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			tid, err := hex.DecodeString(strings.TrimSpace(args[0]))
			if err != nil || len(tid) == 0 {
				return clierr.Usage("invalid hex template ID %q", args[0])
			}
			pin, err := h.Secret(h.PinEnvVar, "FIDO2 PIN: ")
			if err != nil {
				return err
			}
			defer clear(pin)
			return h.WithClient(cmd.Context(), func(c *ctap.Client) error {
				tok, err := c.GetPINToken(cmd.Context(), pin, ctap.PermBioEnrollment, "")
				if err != nil {
					return err
				}
				defer tok.Clear()
				if err := c.SetBioFriendlyName(cmd.Context(), tok, tid, args[1]); err != nil {
					return err
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "renamed fingerprint %s to %q\n", args[0], args[1])
				return err
			})
		},
	})

	var force bool
	delCmd := &cobra.Command{
		Use:     "delete <TEMPLATE-ID-HEX>",
		Aliases: []string{"rm"},
		Short:   "remove an enrolled fingerprint template",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			tid, err := hex.DecodeString(strings.TrimSpace(args[0]))
			if err != nil || len(tid) == 0 {
				return clierr.Usage("invalid hex template ID %q", args[0])
			}
			if err := h.Confirm(force, fmt.Sprintf("Delete fingerprint template %s?", args[0])); err != nil {
				return err
			}
			pin, err := h.Secret(h.PinEnvVar, "FIDO2 PIN: ")
			if err != nil {
				return err
			}
			defer clear(pin)
			return h.WithClient(cmd.Context(), func(c *ctap.Client) error {
				tok, err := c.GetPINToken(cmd.Context(), pin, ctap.PermBioEnrollment, "")
				if err != nil {
					return err
				}
				defer tok.Clear()
				if err := c.RemoveEnrollment(cmd.Context(), tok, tid); err != nil {
					return err
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "deleted fingerprint %s\n", args[0])
				return err
			})
		},
	}
	delCmd.Flags().BoolVarP(&force, "force", "f", false, "skip confirmation prompt")
	cmd.AddCommand(delCmd)
	return cmd
}

func blobsCmd(h Hooks) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "blobs",
		Aliases: []string{"largeblobs", "large-blobs"},
		Short:   "read and write CTAP 2.1 Large Blobs storage",
	}
	var outPath string
	readCmd := &cobra.Command{
		Use:   "read",
		Short: "read and SHA-256 verify the authenticator's large-blob array",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return h.WithClient(cmd.Context(), func(c *ctap.Client) error {
				blob, err := c.GetLargeBlobs(cmd.Context())
				if err != nil {
					return err
				}
				return termio.OutputBinary(cmd.OutOrStdout(), h.IsTerminal, outPath, blob)
			})
		},
	}
	readCmd.Flags().StringVarP(&outPath, "out", "o", "", "write raw large-blob bytes to file")
	cobrax.RegisterFlagCompletions(readCmd, map[string]cobra.CompletionFunc{
		"out": cobrax.CompleteFileExts(),
	})
	cmd.AddCommand(readCmd)

	writeCmd := &cobra.Command{
		Use:               "write [FILE]",
		Short:             "write a serialized large-blob array from FILE or stdin",
		Args:              cobra.MaximumNArgs(1),
		ValidArgsFunction: cobrax.CompleteArgs(cobrax.CompleteFiles),
		RunE: func(cmd *cobra.Command, args []string) error {
			inPath := "-"
			if len(args) == 1 {
				inPath = args[0]
			}
			data, err := termio.Input(cmd.InOrStdin(), cmd.CommandPath(), inPath)
			if err != nil {
				return err
			}
			pin, err := h.Secret(h.PinEnvVar, "FIDO2 PIN: ")
			if err != nil {
				return err
			}
			defer clear(pin)
			return h.WithClient(cmd.Context(), func(c *ctap.Client) error {
				tok, err := c.GetPINToken(cmd.Context(), pin, ctap.PermLargeBlobWrite, "")
				if err != nil {
					return err
				}
				defer tok.Clear()
				if err := c.SetLargeBlobs(cmd.Context(), tok, data); err != nil {
					return err
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "wrote %d bytes to large-blob storage\n", len(data))
				return err
			})
		},
	}
	cmd.AddCommand(writeCmd)
	return cmd
}

func u2fCmd(h Hooks) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "u2f",
		Short: "CTAP 1.0 / FIDO U2F version, registration, and authentication commands",
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "version",
		Short: "query CTAP1/U2F protocol version string",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return h.WithClient(cmd.Context(), func(c *ctap.Client) error {
				ver, err := c.U2FVersion(cmd.Context())
				if err != nil {
					return err
				}
				_, err = fmt.Fprintln(cmd.OutOrStdout(), ver)
				return err
			})
		},
	})

	var (
		regAppID   string
		regChalHex string
	)
	regCmd := &cobra.Command{
		Use:   "register",
		Short: "perform a CTAP1/U2F registration",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if regAppID == "" {
				regAppID = "https://example.com"
			}
			chalSlice, err := parseOrRandom32(regChalHex, "--challenge")
			if err != nil {
				return err
			}
			var chal [32]byte
			copy(chal[:], chalSlice)
			appHash := sha256.Sum256([]byte(regAppID))
			return h.WithClient(cmd.Context(), func(c *ctap.Client) error {
				resp, err := pollU2FOp(cmd.Context(), h, func() (*ctap.U2FRegisterResponse, error) {
					return c.U2FRegister(cmd.Context(), chal, appHash)
				})
				if err != nil {
					return err
				}
				s := sheet.New(cmd.OutOrStdout())
				s.Row("App ID", regAppID)
				s.Row("Key handle", hex.EncodeToString(resp.KeyHandle))
				s.Row("Public key", hex.EncodeToString(resp.PublicKey))
				if resp.AttestationCert != nil {
					s.Row("Attestation subject", resp.AttestationCert.Subject.String())
				}
				s.Row("Signature", hex.EncodeToString(resp.Signature))
				return s.Flush()
			})
		},
	}
	regCmd.Flags().StringVar(&regAppID, "app", "https://example.com", "U2F Application ID URL")
	regCmd.Flags().StringVar(&regChalHex, "challenge", "", "hex-encoded 32-byte challenge parameter (default: random)")
	cmd.AddCommand(regCmd)

	var (
		authAppID   string
		khHex       string
		checkOnly   bool
		authChalHex string
	)
	authCmd := &cobra.Command{
		Use:     "authenticate",
		Aliases: []string{"auth"},
		Short:   "perform a CTAP1/U2F authentication with a key handle",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			kh, err := hex.DecodeString(strings.TrimSpace(khHex))
			if err != nil || len(kh) == 0 {
				return clierr.Usage("--key-handle (hex) is required")
			}
			chalSlice, err := parseOrRandom32(authChalHex, "--challenge")
			if err != nil {
				return err
			}
			var chal [32]byte
			copy(chal[:], chalSlice)
			appHash := sha256.Sum256([]byte(authAppID))
			ctrl := ctap.U2FControlEnforceUP
			if checkOnly {
				ctrl = ctap.U2FControlCheckOnly
			}
			return h.WithClient(cmd.Context(), func(c *ctap.Client) error {
				if checkOnly {
					_, err := c.U2FAuthenticate(cmd.Context(), ctrl, chal, appHash, kh)
					if errors.Is(err, ctap.ErrU2FUserPresenceRequired) {
						_, err = fmt.Fprintf(cmd.OutOrStdout(), "key handle recognized by this %s\n", h.DeviceLabel)
						return err
					}
					return err
				}
				resp, err := pollU2FOp(cmd.Context(), h, func() (*ctap.U2FAuthResponse, error) {
					return c.U2FAuthenticate(cmd.Context(), ctrl, chal, appHash, kh)
				})
				if err != nil {
					return err
				}
				s := sheet.New(cmd.OutOrStdout())
				s.Row("App ID", authAppID)
				s.Row("User presence", strconv.FormatUint(uint64(resp.UserPresence), 10))
				s.Row("Counter", strconv.FormatUint(uint64(resp.Counter), 10))
				s.Row("Signature", hex.EncodeToString(resp.Signature))
				return s.Flush()
			})
		},
	}
	authCmd.Flags().StringVar(&authAppID, "app", "https://example.com", "U2F Application ID URL")
	authCmd.Flags().StringVar(&khHex, "key-handle", "", "hex-encoded U2F key handle")
	authCmd.Flags().BoolVar(&checkOnly, "check-only", false, "verify whether the key handle belongs to this authenticator without requiring touch")
	authCmd.Flags().StringVar(&authChalHex, "challenge", "", "hex-encoded 32-byte challenge parameter (default: random)")
	cmd.AddCommand(authCmd)
	return cmd
}

func pollU2FOp[T any](ctx context.Context, h Hooks, fn func() (T, error)) (T, error) {
	var zero T
	prompted := false
	for {
		res, err := fn()
		if !errors.Is(err, ctap.ErrU2FUserPresenceRequired) {
			return res, err
		}
		if !prompted {
			if w := h.errWriter(); w != nil {
				_, _ = fmt.Fprintf(w, "Touch your %s...\n", h.DeviceLabel)
			}
			prompted = true
		}
		select {
		case <-ctx.Done():
			return zero, ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
}

func formatBioModality(m uint) string {
	if m == ctap.BioModalityFingerprint {
		return "fingerprint (1)"
	}
	return strconv.FormatUint(uint64(m), 10)
}

func formatFingerprintKind(k uint) string {
	switch k {
	case 1:
		return "touch (1)"
	case 2:
		return "swipe (2)"
	default:
		return strconv.FormatUint(uint64(k), 10)
	}
}

func formatCredProtect(level uint) string {
	switch level {
	case 1:
		return "1 (userVerificationOptional)"
	case 2:
		return "2 (userVerificationOptionalWithCredentialIDList)"
	case 3:
		return "3 (userVerificationRequired)"
	default:
		return strconv.FormatUint(uint64(level), 10)
	}
}

func formatCredProtectShort(level uint) string {
	switch level {
	case 0:
		return "-"
	case 1:
		return "optional (1)"
	case 2:
		return "optional-list (2)"
	case 3:
		return "required (3)"
	default:
		return strconv.FormatUint(uint64(level), 10)
	}
}
