package cli

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/clikit/sheet"
	"github.com/smartcard-go/clikit/termio"
	"github.com/smartcard-go/ctap"
	"github.com/spf13/cobra"
)

func (a *App) listCmd() *cobra.Command {
	return &cobra.Command{
		Use:     "list",
		Aliases: []string{"ls", "devices"},
		Short:   "list attached FIDO/CTAP authenticators over USB HID and NFC",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			kind, err := a.transportKind()
			if err != nil {
				return err
			}
			devs, err := ctap.Discover(cmd.Context(), ctap.DiscoverOptions{Transport: kind})
			if err != nil {
				return err
			}
			return a.report(devs, func(w io.Writer) error {
				if len(devs) == 0 {
					_, err := fmt.Fprintln(w, "no FIDO authenticators found")
					return err
				}
				s := sheet.New(w)
				s.Header("#", "transport", "id", "name", "path")
				for _, d := range devs {
					id := "-"
					if d.VendorID != 0 || d.ProductID != 0 {
						id = fmt.Sprintf("%04x:%04x", d.VendorID, d.ProductID)
					}
					s.Row(strconv.Itoa(d.Index), string(d.Transport), id, d.Name, d.Path)
				}
				return s.Flush()
			})
		},
	}
}

func (a *App) infoCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "info",
		Short: "show authenticator info across CTAP 1.0, 2.0, 2.1, and 2.2",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var out struct {
				Device ctap.DeviceDescriptor  `json:"device"`
				Info   *ctap.AuthenticatorInfo `json:"info"`
			}
			if err := a.withClient(cmd.Context(), func(desc ctap.DeviceDescriptor, c *ctap.Client) error {
				info, err := c.GetInfo(cmd.Context())
				if err != nil {
					return err
				}
				out.Device = desc
				out.Info = info
				return nil
			}); err != nil {
				return err
			}
			return a.report(&out, func(w io.Writer) error {
				i := out.Info
				s := sheet.New(w)
				s.Row("Device", fmt.Sprintf("%s (%s)", out.Device.Name, out.Device.Transport))
				s.Row("AAGUID", i.AAGUIDString())
				s.Row("Versions", strings.Join(i.Versions, ", "))
				if len(i.Extensions) > 0 {
					s.Row("Extensions", strings.Join(i.Extensions, ", "))
				}
				if len(i.Transports) > 0 {
					s.Row("Transports", strings.Join(i.Transports, ", "))
				}
				pinStatus := "not set"
				if i.Options["clientPin"] {
					pinStatus = "set"
				}
				s.Row("PIN", pinStatus)
				if i.MinPINLength > 0 {
					rangeStr := strconv.FormatUint(uint64(i.MinPINLength), 10)
					if i.MaxPINLength > 0 {
						rangeStr += ".." + strconv.FormatUint(uint64(i.MaxPINLength), 10)
					}
					s.Row("PIN length", rangeStr)
				}
				if i.PINComplexityPolicy != nil {
					s.Row("PIN complexity (CTAP 2.2)", strconv.FormatBool(*i.PINComplexityPolicy))
				}
				if i.Options["alwaysUv"] {
					s.Row("Always UV", "enabled")
				}
				if i.RemainingDiscoverableCreds != nil {
					s.Row("Remaining passkeys", strconv.FormatUint(uint64(*i.RemainingDiscoverableCreds), 10))
				}
				if i.MaxSerializedLargeBlobArray > 0 {
					s.Row("Large blobs max", fmt.Sprintf("%d bytes", i.MaxSerializedLargeBlobArray))
				}
				if len(i.AttestationFormats) > 0 {
					s.Row("Attestation formats", strings.Join(i.AttestationFormats, ", "))
				}
				return s.Flush()
			})
		},
	}
}

func (a *App) winkCmd() *cobra.Command {
	return &cobra.Command{
		Use:     "wink",
		Aliases: []string{"select"},
		Short:   "blink (CTAPHID_WINK) or prompt touch (CTAP 2.1 Selection) to identify a token",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var name string
			if err := a.withClient(cmd.Context(), func(desc ctap.DeviceDescriptor, c *ctap.Client) error {
				name = desc.Name
				return c.Wink(cmd.Context())
			}); err != nil {
				return err
			}
			return a.Report(map[string]string{"winked": name}, func(w io.Writer) error {
				_, err := fmt.Fprintf(w, "signaled %s\n", name)
				return err
			})
		},
	}
}

func (a *App) Report(v any, text func(io.Writer) error) error { return a.report(v, text) }

func (a *App) pinCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "pin",
		Short: "manage FIDO2 PIN, retries, minimum length, and CTAP 2.2 complexity policy",
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "retries",
		Short: "show remaining PIN retry attempts",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var retries int
			var powerCycle bool
			if err := a.withClient(cmd.Context(), func(_ ctap.DeviceDescriptor, c *ctap.Client) error {
				var err error
				retries, powerCycle, err = c.GetPINRetries(cmd.Context())
				return err
			}); err != nil {
				return err
			}
			return a.report(map[string]any{"retries": retries, "power_cycle_required": powerCycle}, func(w io.Writer) error {
				_, err := fmt.Fprintf(w, "PIN retries remaining: %d\n", retries)
				return err
			})
		},
	})
	cmd.AddCommand(&cobra.Command{
		Use:   "uv-retries",
		Short: "show remaining built-in user verification (biometric) retries",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var retries int
			if err := a.withClient(cmd.Context(), func(_ ctap.DeviceDescriptor, c *ctap.Client) error {
				var err error
				retries, err = c.GetUVRetries(cmd.Context())
				return err
			}); err != nil {
				return err
			}
			return a.report(map[string]int{"uv_retries": retries}, func(w io.Writer) error {
				_, err := fmt.Fprintf(w, "UV retries remaining: %d\n", retries)
				return err
			})
		},
	})
	cmd.AddCommand(&cobra.Command{
		Use:   "set",
		Short: "set an initial FIDO2 PIN",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			next, err := a.askPIN("FIDO2_NEW_PIN", "New FIDO2 PIN: ")
			if err != nil {
				return err
			}
			defer clear(next)
			if err := a.withClient(cmd.Context(), func(_ ctap.DeviceDescriptor, c *ctap.Client) error {
				return c.SetPIN(cmd.Context(), next)
			}); err != nil {
				return err
			}
			return a.report(map[string]bool{"pin_set": true}, func(w io.Writer) error {
				_, err := fmt.Fprintln(w, "FIDO2 PIN set")
				return err
			})
		},
	})
	cmd.AddCommand(&cobra.Command{
		Use:   "change",
		Short: "change an existing FIDO2 PIN",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cur, err := a.askPIN("FIDO2_PIN", "Current FIDO2 PIN: ")
			if err != nil {
				return err
			}
			defer clear(cur)
			next, err := a.askPIN("FIDO2_NEW_PIN", "New FIDO2 PIN: ")
			if err != nil {
				return err
			}
			defer clear(next)
			if err := a.withClient(cmd.Context(), func(_ ctap.DeviceDescriptor, c *ctap.Client) error {
				return c.ChangePIN(cmd.Context(), cur, next)
			}); err != nil {
				return err
			}
			return a.report(map[string]bool{"pin_changed": true}, func(w io.Writer) error {
				_, err := fmt.Fprintln(w, "FIDO2 PIN changed")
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
		Short: "set minimum PIN length (CTAP 2.1) and optional CTAP 2.2 complexity policy",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			n, err := strconv.ParseUint(args[0], 10, 8)
			if err != nil || n < 4 || n > 63 {
				return clierr.Usage("minimum PIN length must be 4..63")
			}
			pin, err := a.askPIN("FIDO2_PIN", "FIDO2 PIN: ")
			if err != nil {
				return err
			}
			defer clear(pin)
			if err := a.withClient(cmd.Context(), func(_ ctap.DeviceDescriptor, c *ctap.Client) error {
				tok, err := c.GetPINToken(cmd.Context(), pin, ctap.PermAuthenticatorConfig, "")
				if err != nil {
					return err
				}
				defer tok.Clear()
				if complexity {
					return c.SetPINComplexityPolicy(cmd.Context(), tok, uint(n), true, forceChange)
				}
				return c.SetMinPINLength(cmd.Context(), tok, uint(n), rpIDs, forceChange)
			}); err != nil {
				return err
			}
			return a.report(map[string]any{"min_pin_length": n, "complexity": complexity, "force_change": forceChange}, func(w io.Writer) error {
				_, err := fmt.Fprintf(w, "minimum PIN length set to %d\n", n)
				return err
			})
		},
	}
	minLenCmd.Flags().StringSliceVar(&rpIDs, "rp-id", nil, "RP ID(s) allowed to query minPINLength")
	minLenCmd.Flags().BoolVar(&forceChange, "force-change", false, "require PIN change before next use")
	minLenCmd.Flags().BoolVar(&complexity, "complexity", false, "enable CTAP 2.2 PIN complexity policy")
	cmd.AddCommand(minLenCmd)
	return cmd
}

func (a *App) credentialsCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "credentials",
		Aliases: []string{"creds", "passkeys"},
		Short:   "manage discoverable credentials (passkeys) via CTAP 2.1 / 2.1-PRE",
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "info",
		Short: "show discoverable credential storage counts",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			pin, err := a.askPIN("FIDO2_PIN", "FIDO2 PIN: ")
			if err != nil {
				return err
			}
			defer clear(pin)
			var meta *ctap.CredentialMetadata
			if err := a.withClient(cmd.Context(), func(_ ctap.DeviceDescriptor, c *ctap.Client) error {
				tok, err := c.GetPINToken(cmd.Context(), pin, ctap.PermCredentialManagement, "")
				if err != nil {
					return err
				}
				defer tok.Clear()
				meta, err = c.CredentialMetadata(cmd.Context(), tok)
				return err
			}); err != nil {
				return err
			}
			return a.report(meta, func(w io.Writer) error {
				s := sheet.New(w)
				s.Row("Existing passkeys", strconv.FormatUint(uint64(meta.ExistingResidentCredentials), 10))
				s.Row("Remaining slots", strconv.FormatUint(uint64(meta.MaxPossibleRemainingCreds), 10))
				return s.Flush()
			})
		},
	})
	cmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "list all stored discoverable credentials",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			pin, err := a.askPIN("FIDO2_PIN", "FIDO2 PIN: ")
			if err != nil {
				return err
			}
			defer clear(pin)
			var creds []ctap.DiscoverableCredential
			if err := a.withClient(cmd.Context(), func(_ ctap.DeviceDescriptor, c *ctap.Client) error {
				tok, err := c.GetPINToken(cmd.Context(), pin, ctap.PermCredentialManagement, "")
				if err != nil {
					return err
				}
				defer tok.Clear()
				creds, err = c.ListCredentials(cmd.Context(), tok)
				return err
			}); err != nil {
				return err
			}
			return a.report(creds, func(w io.Writer) error {
				if len(creds) == 0 {
					_, err := fmt.Fprintln(w, "no discoverable credentials stored")
					return err
				}
				s := sheet.New(w)
				s.Header("rp", "user", "credential id")
				for _, cr := range creds {
					u := cr.User.Name
					if cr.User.DisplayName != "" && cr.User.DisplayName != u {
						u += " (" + cr.User.DisplayName + ")"
					}
					s.Row(cr.RP.ID, u, hex.EncodeToString(cr.CredentialID.ID))
				}
				return s.Flush()
			})
		},
	})
	var force bool
	delCmd := &cobra.Command{
		Use:     "delete <CREDENTIAL-ID-HEX>",
		Aliases: []string{"rm"},
		Short:   "delete a discoverable credential by hex ID",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := hex.DecodeString(strings.TrimSpace(args[0]))
			if err != nil || len(id) == 0 {
				return clierr.Usage("invalid hex credential ID %q", args[0])
			}
			if err := a.confirm(force, fmt.Sprintf("Delete credential %s?", args[0])); err != nil {
				return err
			}
			pin, err := a.askPIN("FIDO2_PIN", "FIDO2 PIN: ")
			if err != nil {
				return err
			}
			defer clear(pin)
			if err := a.withClient(cmd.Context(), func(_ ctap.DeviceDescriptor, c *ctap.Client) error {
				tok, err := c.GetPINToken(cmd.Context(), pin, ctap.PermCredentialManagement, "")
				if err != nil {
					return err
				}
				defer tok.Clear()
				return c.DeleteCredential(cmd.Context(), tok, id)
			}); err != nil {
				return err
			}
			return a.report(map[string]string{"deleted": args[0]}, func(w io.Writer) error {
				_, err := fmt.Fprintf(w, "deleted credential %s\n", args[0])
				return err
			})
		},
	}
	delCmd.Flags().BoolVarP(&force, "force", "f", false, "skip confirmation prompt")
	cmd.AddCommand(delCmd)

	var (
		userName    string
		displayName string
	)
	updCmd := &cobra.Command{
		Use:   "update-user <CREDENTIAL-ID-HEX>",
		Short: "update user name / display name on a discoverable credential (CTAP 2.1)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := hex.DecodeString(strings.TrimSpace(args[0]))
			if err != nil || len(id) == 0 {
				return clierr.Usage("invalid hex credential ID %q", args[0])
			}
			pin, err := a.askPIN("FIDO2_PIN", "FIDO2 PIN: ")
			if err != nil {
				return err
			}
			defer clear(pin)
			if err := a.withClient(cmd.Context(), func(_ ctap.DeviceDescriptor, c *ctap.Client) error {
				tok, err := c.GetPINToken(cmd.Context(), pin, ctap.PermCredentialManagement, "")
				if err != nil {
					return err
				}
				defer tok.Clear()
				return c.UpdateUserInformation(cmd.Context(), tok, id, ctap.UserEntity{
					ID:          id,
					Name:        userName,
					DisplayName: displayName,
				})
			}); err != nil {
				return err
			}
			return a.report(map[string]string{"updated": args[0]}, func(w io.Writer) error {
				_, err := fmt.Fprintf(w, "updated user info on credential %s\n", args[0])
				return err
			})
		},
	}
	updCmd.Flags().StringVar(&userName, "name", "", "new user.name")
	updCmd.Flags().StringVar(&displayName, "display-name", "", "new user.displayName")
	cmd.AddCommand(updCmd)
	return cmd
}

func (a *App) bioCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "bio",
		Short: "manage biometric fingerprint enrollments (CTAP 2.1 / 2.1-PRE)",
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "info",
		Short: "show biometric fingerprint sensor capabilities",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var info *ctap.FingerprintSensorInfo
			if err := a.withClient(cmd.Context(), func(_ ctap.DeviceDescriptor, c *ctap.Client) error {
				var err error
				info, err = c.GetFingerprintSensorInfo(cmd.Context())
				return err
			}); err != nil {
				return err
			}
			return a.report(info, func(w io.Writer) error {
				s := sheet.New(w)
				s.Row("Modality", strconv.FormatUint(uint64(info.Modality), 10))
				s.Row("Samples required", strconv.FormatUint(uint64(info.MaxCaptureSamplesRequired), 10))
				if info.MaxTemplateFriendlyNameBytes > 0 {
					s.Row("Max name bytes", strconv.FormatUint(uint64(info.MaxTemplateFriendlyNameBytes), 10))
				}
				return s.Flush()
			})
		},
	})
	cmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "list enrolled fingerprint templates",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			pin, err := a.askPIN("FIDO2_PIN", "FIDO2 PIN: ")
			if err != nil {
				return err
			}
			defer clear(pin)
			var tmpls []ctap.BioTemplate
			if err := a.withClient(cmd.Context(), func(_ ctap.DeviceDescriptor, c *ctap.Client) error {
				tok, err := c.GetPINToken(cmd.Context(), pin, ctap.PermBioEnrollment, "")
				if err != nil {
					return err
				}
				defer tok.Clear()
				tmpls, err = c.EnumerateEnrollments(cmd.Context(), tok)
				return err
			}); err != nil {
				return err
			}
			return a.report(tmpls, func(w io.Writer) error {
				if len(tmpls) == 0 {
					_, err := fmt.Fprintln(w, "no fingerprints enrolled")
					return err
				}
				s := sheet.New(w)
				s.Header("id", "name")
				for _, t := range tmpls {
					s.Row(hex.EncodeToString(t.ID), t.FriendlyName)
				}
				return s.Flush()
			})
		},
	})
	var enrollName string
	enrollCmd := &cobra.Command{
		Use:   "enroll",
		Short: "enroll a new fingerprint template",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			pin, err := a.askPIN("FIDO2_PIN", "FIDO2 PIN: ")
			if err != nil {
				return err
			}
			defer clear(pin)
			var tid []byte
			if err := a.withClient(cmd.Context(), func(_ ctap.DeviceDescriptor, c *ctap.Client) error {
				tok, err := c.GetPINToken(cmd.Context(), pin, ctap.PermBioEnrollment, "")
				if err != nil {
					return err
				}
				defer tok.Clear()
				res, err := c.EnrollBegin(cmd.Context(), tok, 15000)
				if err != nil {
					return err
				}
				tid = res.TemplateID
				for res.RemainingSamples > 0 {
					res, err = c.EnrollCaptureNextSample(cmd.Context(), tok, tid, 15000)
					if err != nil {
						return err
					}
				}
				if enrollName != "" {
					return c.SetBioFriendlyName(cmd.Context(), tok, tid, enrollName)
				}
				return nil
			}); err != nil {
				return err
			}
			return a.report(map[string]string{"template_id": hex.EncodeToString(tid), "name": enrollName}, func(w io.Writer) error {
				_, err := fmt.Fprintf(w, "enrolled fingerprint %s\n", hex.EncodeToString(tid))
				return err
			})
		},
	}
	enrollCmd.Flags().StringVar(&enrollName, "name", "", "friendly name for the enrolled fingerprint")
	cmd.AddCommand(enrollCmd)

	cmd.AddCommand(&cobra.Command{
		Use:   "rename <TEMPLATE-ID-HEX> <NAME>",
		Short: "set a friendly name on an enrolled fingerprint",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			tid, err := hex.DecodeString(strings.TrimSpace(args[0]))
			if err != nil || len(tid) == 0 {
				return clierr.Usage("invalid hex template ID %q", args[0])
			}
			pin, err := a.askPIN("FIDO2_PIN", "FIDO2 PIN: ")
			if err != nil {
				return err
			}
			defer clear(pin)
			return a.withClient(cmd.Context(), func(_ ctap.DeviceDescriptor, c *ctap.Client) error {
				tok, err := c.GetPINToken(cmd.Context(), pin, ctap.PermBioEnrollment, "")
				if err != nil {
					return err
				}
				defer tok.Clear()
				return c.SetBioFriendlyName(cmd.Context(), tok, tid, args[1])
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
			if err := a.confirm(force, fmt.Sprintf("Delete fingerprint template %s?", args[0])); err != nil {
				return err
			}
			pin, err := a.askPIN("FIDO2_PIN", "FIDO2 PIN: ")
			if err != nil {
				return err
			}
			defer clear(pin)
			return a.withClient(cmd.Context(), func(_ ctap.DeviceDescriptor, c *ctap.Client) error {
				tok, err := c.GetPINToken(cmd.Context(), pin, ctap.PermBioEnrollment, "")
				if err != nil {
					return err
				}
				defer tok.Clear()
				return c.RemoveEnrollment(cmd.Context(), tok, tid)
			})
		},
	}
	delCmd.Flags().BoolVarP(&force, "force", "f", false, "skip confirmation prompt")
	cmd.AddCommand(delCmd)
	return cmd
}

func (a *App) blobsCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "blobs",
		Short: "read and write CTAP 2.1 Large Blobs storage",
	}
	var outPath string
	readCmd := &cobra.Command{
		Use:   "read",
		Short: "read and SHA-256 verify the authenticator's large-blob array",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var blob []byte
			if err := a.withClient(cmd.Context(), func(_ ctap.DeviceDescriptor, c *ctap.Client) error {
				var err error
				blob, err = c.GetLargeBlobs(cmd.Context())
				return err
			}); err != nil {
				return err
			}
			return termio.OutputBinary(a.Out, a.IsTerminal, outPath, blob)
		},
	}
	readCmd.Flags().StringVarP(&outPath, "out", "o", "", "write raw large-blob bytes to file")
	cmd.AddCommand(readCmd)

	cmd.AddCommand(&cobra.Command{
		Use:   "write [FILE]",
		Short: "write a serialized large-blob array from FILE or stdin",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			inPath := "-"
			if len(args) == 1 {
				inPath = args[0]
			}
			data, err := termio.Input(a.In, cmd.CommandPath(), inPath)
			if err != nil {
				return err
			}
			pin, err := a.askPIN("FIDO2_PIN", "FIDO2 PIN: ")
			if err != nil {
				return err
			}
			defer clear(pin)
			return a.withClient(cmd.Context(), func(_ ctap.DeviceDescriptor, c *ctap.Client) error {
				tok, err := c.GetPINToken(cmd.Context(), pin, ctap.PermLargeBlobWrite, "")
				if err != nil {
					return err
				}
				defer tok.Clear()
				return c.SetLargeBlobs(cmd.Context(), tok, data)
			})
		},
	})
	return cmd
}

func (a *App) authenticatorCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "authenticator",
		Short: "configure CTAP 2.1/2.2 authenticator policies (AlwaysUV, Enterprise Attestation)",
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "toggle-always-uv",
		Short: "toggle Always Require User Verification (alwaysUv)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			pin, err := a.askPIN("FIDO2_PIN", "FIDO2 PIN: ")
			if err != nil {
				return err
			}
			defer clear(pin)
			var enabled bool
			if err := a.withClient(cmd.Context(), func(_ ctap.DeviceDescriptor, c *ctap.Client) error {
				tok, err := c.GetPINToken(cmd.Context(), pin, ctap.PermAuthenticatorConfig, "")
				if err != nil {
					return err
				}
				defer tok.Clear()
				if err := c.ToggleAlwaysUV(cmd.Context(), tok); err != nil {
					return err
				}
				info, err := c.GetInfo(cmd.Context())
				if err == nil {
					enabled = info.Options["alwaysUv"]
				}
				return nil
			}); err != nil {
				return err
			}
			return a.report(map[string]bool{"always_uv": enabled}, func(w io.Writer) error {
				_, err := fmt.Fprintf(w, "alwaysUv is now %v\n", enabled)
				return err
			})
		},
	})
	cmd.AddCommand(&cobra.Command{
		Use:   "enable-enterprise-attestation",
		Short: "enable CTAP 2.1 Enterprise Attestation",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			pin, err := a.askPIN("FIDO2_PIN", "FIDO2 PIN: ")
			if err != nil {
				return err
			}
			defer clear(pin)
			if err := a.withClient(cmd.Context(), func(_ ctap.DeviceDescriptor, c *ctap.Client) error {
				tok, err := c.GetPINToken(cmd.Context(), pin, ctap.PermAuthenticatorConfig, "")
				if err != nil {
					return err
				}
				defer tok.Clear()
				return c.EnableEnterpriseAttestation(cmd.Context(), tok)
			}); err != nil {
				return err
			}
			return a.report(map[string]bool{"enterprise_attestation": true}, func(w io.Writer) error {
				_, err := fmt.Fprintln(w, "enterprise attestation enabled")
				return err
			})
		},
	})
	return cmd
}

func (a *App) u2fCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "u2f",
		Short: "CTAP 1.0 / FIDO U2F version, registration, and authentication commands",
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "version",
		Short: "query CTAP1/U2F protocol version string",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var ver string
			if err := a.withClient(cmd.Context(), func(_ ctap.DeviceDescriptor, c *ctap.Client) error {
				var err error
				ver, err = c.U2FVersion(cmd.Context())
				return err
			}); err != nil {
				return err
			}
			return a.report(map[string]string{"version": ver}, func(w io.Writer) error {
				_, err := fmt.Fprintln(w, ver)
				return err
			})
		},
	})

	var appID string
	regCmd := &cobra.Command{
		Use:   "register",
		Short: "perform a CTAP1/U2F registration",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if appID == "" {
				appID = "https://example.com"
			}
			var chal [32]byte
			_, _ = rand.Read(chal[:])
			appHash := sha256.Sum256([]byte(appID))
			var resp *ctap.U2FRegisterResponse
			if err := a.withClient(cmd.Context(), func(_ ctap.DeviceDescriptor, c *ctap.Client) error {
				var err error
				resp, err = c.U2FRegister(cmd.Context(), chal, appHash)
				return err
			}); err != nil {
				return err
			}
			out := map[string]string{
				"app_id":     appID,
				"key_handle": hex.EncodeToString(resp.KeyHandle),
				"public_key": hex.EncodeToString(resp.PublicKey),
			}
			return a.report(out, func(w io.Writer) error {
				s := sheet.New(w)
				s.Row("App ID", appID)
				s.Row("Key handle", out["key_handle"])
				s.Row("Public key", out["public_key"])
				return s.Flush()
			})
		},
	}
	regCmd.Flags().StringVar(&appID, "app", "https://example.com", "U2F Application ID URL")
	cmd.AddCommand(regCmd)

	var (
		authAppID string
		khHex     string
	)
	authCmd := &cobra.Command{
		Use:   "authenticate",
		Short: "perform a CTAP1/U2F authentication with a key handle",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			kh, err := hex.DecodeString(strings.TrimSpace(khHex))
			if err != nil || len(kh) == 0 {
				return clierr.Usage("--key-handle (hex) is required")
			}
			var chal [32]byte
			_, _ = rand.Read(chal[:])
			appHash := sha256.Sum256([]byte(authAppID))
			var resp *ctap.U2FAuthResponse
			if err := a.withClient(cmd.Context(), func(_ ctap.DeviceDescriptor, c *ctap.Client) error {
				var err error
				resp, err = c.U2FAuthenticate(cmd.Context(), ctap.U2FControlEnforceUP, chal, appHash, kh)
				return err
			}); err != nil {
				return err
			}
			out := map[string]any{
				"app_id":        authAppID,
				"user_presence": resp.UserPresence,
				"counter":       resp.Counter,
				"signature":     hex.EncodeToString(resp.Signature),
			}
			return a.report(out, func(w io.Writer) error {
				s := sheet.New(w)
				s.Row("App ID", authAppID)
				s.Row("Counter", strconv.FormatUint(uint64(resp.Counter), 10))
				s.Row("Signature", hex.EncodeToString(resp.Signature))
				return s.Flush()
			})
		},
	}
	authCmd.Flags().StringVar(&authAppID, "app", "https://example.com", "U2F Application ID URL")
	authCmd.Flags().StringVar(&khHex, "key-handle", "", "hex-encoded U2F key handle")
	cmd.AddCommand(authCmd)
	return cmd
}

func (a *App) registerCmd() *cobra.Command {
	var (
		rpID        string
		userName    string
		displayName string
		resident    bool
	)
	cmd := &cobra.Command{
		Use:   "register",
		Short: "create a test WebAuthn/CTAP2 credential (MakeCredential)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if rpID == "" || userName == "" {
				return clierr.Usage("--rp and --user are required")
			}
			var cdh [32]byte
			_, _ = rand.Read(cdh[:])
			uid := make([]byte, 16)
			_, _ = rand.Read(uid)
			var resp *ctap.MakeCredentialResponse
			if err := a.withClient(cmd.Context(), func(_ ctap.DeviceDescriptor, c *ctap.Client) error {
				var err error
				resp, err = c.MakeCredential(cmd.Context(), ctap.MakeCredentialRequest{
					ClientDataHash: cdh[:],
					RP:             ctap.RelyingParty{ID: rpID, Name: rpID},
					User:           ctap.UserEntity{ID: uid, Name: userName, DisplayName: displayName},
					Options:        map[string]bool{"rk": resident},
				})
				return err
			}); err != nil {
				return err
			}
			return a.report(resp, func(w io.Writer) error {
				s := sheet.New(w)
				s.Row("RP", rpID)
				s.Row("User", userName)
				s.Row("Format", resp.Format)
				s.Row("AuthData", fmt.Sprintf("%d bytes", len(resp.AuthData)))
				return s.Flush()
			})
		},
	}
	cmd.Flags().StringVar(&rpID, "rp", "", "Relying Party ID (e.g. example.com)")
	cmd.Flags().StringVar(&userName, "user", "", "user account name")
	cmd.Flags().StringVar(&displayName, "display-name", "", "user display name")
	cmd.Flags().BoolVar(&resident, "resident", true, "create a discoverable credential (passkey)")
	return cmd
}

func (a *App) assertCmd() *cobra.Command {
	var rpID string
	cmd := &cobra.Command{
		Use:   "assert",
		Short: "request a WebAuthn/CTAP2 assertion (GetAssertion) for an RP",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if rpID == "" {
				return clierr.Usage("--rp is required")
			}
			var cdh [32]byte
			_, _ = rand.Read(cdh[:])
			var asserts []ctap.Assertion
			if err := a.withClient(cmd.Context(), func(_ ctap.DeviceDescriptor, c *ctap.Client) error {
				var err error
				asserts, err = c.GetAssertion(cmd.Context(), ctap.GetAssertionRequest{
					RPID:           rpID,
					ClientDataHash: cdh[:],
				})
				return err
			}); err != nil {
				return err
			}
			return a.report(asserts, func(w io.Writer) error {
				s := sheet.New(w)
				s.Header("#", "user", "signature bytes")
				for i, as := range asserts {
					u := "-"
					if as.User != nil && as.User.Name != "" {
						u = as.User.Name
					}
					s.Row(strconv.Itoa(i), u, strconv.Itoa(len(as.Signature)))
				}
				return s.Flush()
			})
		},
	}
	cmd.Flags().StringVar(&rpID, "rp", "", "Relying Party ID (e.g. example.com)")
	return cmd
}

func (a *App) resetCmd() *cobra.Command {
	var force bool
	cmd := &cobra.Command{
		Use:   "reset",
		Short: "factory-reset the FIDO2 authenticator, erasing all credentials and PIN",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := a.confirm(force, "Factory-reset FIDO2 authenticator and erase ALL credentials and PIN?"); err != nil {
				return err
			}
			if err := a.withClient(cmd.Context(), func(_ ctap.DeviceDescriptor, c *ctap.Client) error {
				return c.Reset(cmd.Context())
			}); err != nil {
				return err
			}
			return a.report(map[string]bool{"reset": true}, func(w io.Writer) error {
				_, err := fmt.Fprintln(w, "FIDO2 authenticator reset")
				return err
			})
		},
	}
	cmd.Flags().BoolVarP(&force, "force", "f", false, "skip confirmation prompt")
	return cmd
}
