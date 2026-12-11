package cli

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/clikit/sheet"
	"github.com/smartcard-go/clikit/termio"
	"github.com/smartcard-go/ctap"
	"github.com/smartcard-go/hid"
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
			if len(devs) == 0 {
				_, err := fmt.Fprintln(cmd.OutOrStdout(), "no FIDO authenticators found")
				return err
			}
			s := sheet.New(cmd.OutOrStdout())
			s.Header("#", "transport", "id", "name", "path")
			for _, d := range devs {
				id := "-"
				if d.VendorID != 0 || d.ProductID != 0 {
					id = fmt.Sprintf("%04x:%04x", d.VendorID, d.ProductID)
				}
				s.Row(strconv.Itoa(d.Index), string(d.Transport), id, d.Name, d.Path)
			}
			return s.Flush()
		},
	}
}

func (a *App) infoCmd() *cobra.Command {
	var ppuatHex string
	cmd := &cobra.Command{
		Use:   "info",
		Short: "show authenticator info across CTAP 1.0, 2.0, 2.1, and 2.3",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ppuat, hasPPUAT, err := parsePPUATFlag(ppuatHex)
			if err != nil {
				return err
			}
			if hasPPUAT {
				defer ppuat.Clear()
			}
			return a.withClient(cmd.Context(), func(desc ctap.DeviceDescriptor, c *ctap.Client) error {
				i, err := c.GetInfo(cmd.Context())
				if err != nil {
					return err
				}
				s := sheet.New(cmd.OutOrStdout())
				s.Row("Device", fmt.Sprintf("%s (%s)", desc.Name, desc.Transport))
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
					s.Row("PIN complexity", strconv.FormatBool(*i.PINComplexityPolicy))
				}
				if u := i.PINComplexityPolicyURLString(); u != "" {
					s.Row("PIN complexity URL", u)
				}
				if i.Options["alwaysUv"] {
					s.Row("Always UV", "enabled")
				}
				if i.UVCountSinceLastPinEntry != nil {
					s.Row("UV count since PIN", strconv.FormatUint(uint64(*i.UVCountSinceLastPinEntry), 10))
				}
				if i.SupportsPersistentAuthToken() {
					s.Row("Persistent auth token", "supported")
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
				if i.LongTouchForReset {
					s.Row("Long touch for reset", "true (5s)")
				}
				if len(i.TransportsForReset) > 0 {
					s.Row("Reset transports", strings.Join(i.TransportsForReset, ", "))
				}
				if len(i.EncIdentifier) > 0 {
					if hasPPUAT {
						id, err := ppuat.DecryptIdentifier(i.EncIdentifier)
						if err != nil {
							return fmt.Errorf("decrypt encIdentifier: %w", err)
						}
						s.Row("Device identifier", hex.EncodeToString(id))
					} else {
						s.Row("Device identifier", fmt.Sprintf("encrypted (%d bytes; pass --ppuat to decrypt)", len(i.EncIdentifier)))
					}
				}
				if len(i.EncCredStoreState) > 0 {
					if hasPPUAT {
						st, err := ppuat.DecryptCredStoreState(i.EncCredStoreState)
						if err != nil {
							return fmt.Errorf("decrypt encCredStoreState: %w", err)
						}
						s.Row("Cred store state", hex.EncodeToString(st))
					} else {
						s.Row("Cred store state", fmt.Sprintf("encrypted (%d bytes; pass --ppuat to decrypt)", len(i.EncCredStoreState)))
					}
				}
				if len(i.AuthenticatorConfigCommands) > 0 {
					cmds := make([]string, len(i.AuthenticatorConfigCommands))
					for idx, cid := range i.AuthenticatorConfigCommands {
						cmds[idx] = formatConfigCommand(cid)
					}
					s.Row("Config commands", strings.Join(cmds, ", "))
				}
				return s.Flush()
			})
		},
	}
	cmd.Flags().StringVar(&ppuatHex, "ppuat", "", "hex-encoded CTAP 2.3 Persistent PIN/UV Auth Token to decrypt encIdentifier and encCredStoreState (or FIDO2_PPUAT)")
	return cmd
}

func (a *App) winkCmd() *cobra.Command {
	return &cobra.Command{
		Use:     "wink",
		Aliases: []string{"select"},
		Short:   "blink (CTAPHID_WINK) or prompt touch (CTAP 2.1 Selection) to identify a token",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.withClient(cmd.Context(), func(desc ctap.DeviceDescriptor, c *ctap.Client) error {
				if err := c.Wink(cmd.Context()); err != nil {
					return err
				}
				_, err := fmt.Fprintf(cmd.OutOrStdout(), "signaled %s\n", desc.Name)
				return err
			})
		},
	}
}

func (a *App) pinCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "pin",
		Short: "manage FIDO2 PIN, retries, minimum length, CTAP 2.3 complexity policy, and PPUAT",
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "retries",
		Short: "show remaining PIN retry attempts",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.withClient(cmd.Context(), func(_ ctap.DeviceDescriptor, c *ctap.Client) error {
				retries, _, err := c.GetPINRetries(cmd.Context())
				if err != nil {
					return err
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "PIN retries remaining: %d\n", retries)
				return err
			})
		},
	})
	cmd.AddCommand(&cobra.Command{
		Use:   "uv-retries",
		Short: "show remaining built-in user verification (biometric) retries",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.withClient(cmd.Context(), func(_ ctap.DeviceDescriptor, c *ctap.Client) error {
				retries, err := c.GetUVRetries(cmd.Context())
				if err != nil {
					return err
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "UV retries remaining: %d\n", retries)
				return err
			})
		},
	})
	cmd.AddCommand(&cobra.Command{
		Use:   "set",
		Short: "set an initial FIDO2 PIN",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			next, err := a.Prompter.NewSecret("FIDO2_NEW_PIN", "New FIDO2 PIN: ")
			if err != nil {
				return err
			}
			defer clear(next)
			return a.withClient(cmd.Context(), func(_ ctap.DeviceDescriptor, c *ctap.Client) error {
				if err := c.SetPIN(cmd.Context(), next); err != nil {
					return err
				}
				_, err := fmt.Fprintln(cmd.OutOrStdout(), "FIDO2 PIN set")
				return err
			})
		},
	})
	cmd.AddCommand(&cobra.Command{
		Use:   "change",
		Short: "change an existing FIDO2 PIN",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cur, err := a.Prompter.Secret("FIDO2_PIN", "Current FIDO2 PIN: ")
			if err != nil {
				return err
			}
			defer clear(cur)
			next, err := a.Prompter.NewSecret("FIDO2_NEW_PIN", "New FIDO2 PIN: ")
			if err != nil {
				return err
			}
			defer clear(next)
			return a.withClient(cmd.Context(), func(_ ctap.DeviceDescriptor, c *ctap.Client) error {
				if err := c.ChangePIN(cmd.Context(), cur, next); err != nil {
					return err
				}
				_, err := fmt.Fprintln(cmd.OutOrStdout(), "FIDO2 PIN changed")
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
		Short: "set minimum PIN length (CTAP 2.1) and optional CTAP 2.3 complexity policy",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			n, err := strconv.ParseUint(args[0], 10, 8)
			if err != nil || n < 4 || n > 63 {
				return clierr.Usage("minimum PIN length must be 4..63")
			}
			pin, err := a.Prompter.Secret("FIDO2_PIN", "FIDO2 PIN: ")
			if err != nil {
				return err
			}
			defer clear(pin)
			return a.withClient(cmd.Context(), func(_ ctap.DeviceDescriptor, c *ctap.Client) error {
				tok, err := c.GetPINToken(cmd.Context(), pin, ctap.PermAuthenticatorConfig, "")
				if err != nil {
					return err
				}
				defer tok.Clear()
				if complexity {
					err = c.SetPINComplexityPolicy(cmd.Context(), tok, uint(n), true, forceChange)
				} else {
					err = c.SetMinPINLength(cmd.Context(), tok, uint(n), rpIDs, forceChange)
				}
				if err != nil {
					return err
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "minimum PIN length set to %d\n", n)
				return err
			})
		},
	}
	minLenCmd.Flags().StringSliceVar(&rpIDs, "rp-id", nil, "RP ID(s) allowed to query minPINLength")
	minLenCmd.Flags().BoolVar(&forceChange, "force-change", false, "require PIN change before next use")
	minLenCmd.Flags().BoolVar(&complexity, "complexity", false, "enable CTAP 2.3 PIN complexity policy")
	cmd.AddCommand(minLenCmd)

	cmd.AddCommand(&cobra.Command{
		Use:   "ppuat",
		Short: "obtain a CTAP 2.3 Persistent PIN/UV Auth Token (read-only credential management & identifier decryption)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			pin, err := a.Prompter.Secret("FIDO2_PIN", "FIDO2 PIN: ")
			if err != nil {
				return err
			}
			defer clear(pin)
			return a.withClient(cmd.Context(), func(_ ctap.DeviceDescriptor, c *ctap.Client) error {
				tok, err := c.GetPersistentPINToken(cmd.Context(), pin)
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
	})
	return cmd
}

func (a *App) credentialsCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "credentials",
		Aliases: []string{"creds", "passkeys"},
		Short:   "manage discoverable credentials (passkeys) via CTAP 2.1 / 2.3",
	}
	var infoPPUAT string
	infoCmd := &cobra.Command{
		Use:   "info",
		Short: "show discoverable credential storage counts",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.withClient(cmd.Context(), func(_ ctap.DeviceDescriptor, c *ctap.Client) error {
				tok, err := a.credMgmtToken(cmd.Context(), c, infoPPUAT, true)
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
	infoCmd.Flags().StringVar(&infoPPUAT, "ppuat", "", "hex-encoded CTAP 2.3 Persistent PIN/UV Auth Token (or FIDO2_PPUAT)")
	cmd.AddCommand(infoCmd)

	var listPPUAT string
	listCmd := &cobra.Command{
		Use:   "list",
		Short: "list all stored discoverable credentials",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.withClient(cmd.Context(), func(_ ctap.DeviceDescriptor, c *ctap.Client) error {
				tok, err := a.credMgmtToken(cmd.Context(), c, listPPUAT, true)
				if err != nil {
					return err
				}
				defer tok.Clear()
				creds, err := c.ListCredentials(cmd.Context(), tok)
				if err != nil {
					return err
				}
				if len(creds) == 0 {
					_, err := fmt.Fprintln(cmd.OutOrStdout(), "no discoverable credentials stored")
					return err
				}
				s := sheet.New(cmd.OutOrStdout())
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
	}
	listCmd.Flags().StringVar(&listPPUAT, "ppuat", "", "hex-encoded CTAP 2.3 Persistent PIN/UV Auth Token (or FIDO2_PPUAT)")
	cmd.AddCommand(listCmd)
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
			if err := a.Prompter.Confirm(force, fmt.Sprintf("Delete credential %s?", args[0])); err != nil {
				return err
			}
			pin, err := a.Prompter.Secret("FIDO2_PIN", "FIDO2 PIN: ")
			if err != nil {
				return err
			}
			defer clear(pin)
			return a.withClient(cmd.Context(), func(_ ctap.DeviceDescriptor, c *ctap.Client) error {
				tok, err := c.GetPINToken(cmd.Context(), pin, ctap.PermCredentialManagement, "")
				if err != nil {
					return err
				}
				defer tok.Clear()
				if err := c.DeleteCredential(cmd.Context(), tok, id); err != nil {
					return err
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "deleted credential %s\n", args[0])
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
			pin, err := a.Prompter.Secret("FIDO2_PIN", "FIDO2 PIN: ")
			if err != nil {
				return err
			}
			defer clear(pin)
			return a.withClient(cmd.Context(), func(_ ctap.DeviceDescriptor, c *ctap.Client) error {
				tok, err := c.GetPINToken(cmd.Context(), pin, ctap.PermCredentialManagement, "")
				if err != nil {
					return err
				}
				defer tok.Clear()
				if err := c.UpdateUserInformation(cmd.Context(), tok, id, ctap.UserEntity{
					ID:          id,
					Name:        userName,
					DisplayName: displayName,
				}); err != nil {
					return err
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "updated user info on credential %s\n", args[0])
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
			return a.withClient(cmd.Context(), func(_ ctap.DeviceDescriptor, c *ctap.Client) error {
				info, err := c.GetFingerprintSensorInfo(cmd.Context())
				if err != nil {
					return err
				}
				s := sheet.New(cmd.OutOrStdout())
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
			pin, err := a.Prompter.Secret("FIDO2_PIN", "FIDO2 PIN: ")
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
	var enrollName string
	enrollCmd := &cobra.Command{
		Use:   "enroll",
		Short: "enroll a new fingerprint template",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			pin, err := a.Prompter.Secret("FIDO2_PIN", "FIDO2 PIN: ")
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
				res, err := c.EnrollBegin(cmd.Context(), tok, 15000)
				if err != nil {
					return err
				}
				tid := res.TemplateID
				for res.RemainingSamples > 0 {
					res, err = c.EnrollCaptureNextSample(cmd.Context(), tok, tid, 15000)
					if err != nil {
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
			pin, err := a.Prompter.Secret("FIDO2_PIN", "FIDO2 PIN: ")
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
			if err := a.Prompter.Confirm(force, fmt.Sprintf("Delete fingerprint template %s?", args[0])); err != nil {
				return err
			}
			pin, err := a.Prompter.Secret("FIDO2_PIN", "FIDO2 PIN: ")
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
			return a.withClient(cmd.Context(), func(_ ctap.DeviceDescriptor, c *ctap.Client) error {
				blob, err := c.GetLargeBlobs(cmd.Context())
				if err != nil {
					return err
				}
				return termio.OutputBinary(cmd.OutOrStdout(), a.IsTerminal, outPath, blob)
			})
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
			data, err := termio.Input(cmd.InOrStdin(), cmd.CommandPath(), inPath)
			if err != nil {
				return err
			}
			pin, err := a.Prompter.Secret("FIDO2_PIN", "FIDO2 PIN: ")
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
		Short: "configure CTAP 2.1/2.3 authenticator policies (AlwaysUV, Enterprise Attestation, Long Touch Reset)",
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "toggle-always-uv",
		Short: "toggle Always Require User Verification (alwaysUv)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			pin, err := a.Prompter.Secret("FIDO2_PIN", "FIDO2 PIN: ")
			if err != nil {
				return err
			}
			defer clear(pin)
			return a.withClient(cmd.Context(), func(_ ctap.DeviceDescriptor, c *ctap.Client) error {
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
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "alwaysUv is now %v\n", enabled)
				return err
			})
		},
	})
	cmd.AddCommand(&cobra.Command{
		Use:   "enable-enterprise-attestation",
		Short: "enable CTAP 2.1 Enterprise Attestation",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			pin, err := a.Prompter.Secret("FIDO2_PIN", "FIDO2 PIN: ")
			if err != nil {
				return err
			}
			defer clear(pin)
			return a.withClient(cmd.Context(), func(_ ctap.DeviceDescriptor, c *ctap.Client) error {
				tok, err := c.GetPINToken(cmd.Context(), pin, ctap.PermAuthenticatorConfig, "")
				if err != nil {
					return err
				}
				defer tok.Clear()
				if err := c.EnableEnterpriseAttestation(cmd.Context(), tok); err != nil {
					return err
				}
				_, err = fmt.Fprintln(cmd.OutOrStdout(), "enterprise attestation enabled")
				return err
			})
		},
	})
	cmd.AddCommand(&cobra.Command{
		Use:   "enable-long-touch-reset",
		Short: "require a CTAP 2.3 5-second long touch to confirm factory reset",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			pin, err := a.Prompter.Secret("FIDO2_PIN", "FIDO2 PIN: ")
			if err != nil {
				return err
			}
			defer clear(pin)
			return a.withClient(cmd.Context(), func(_ ctap.DeviceDescriptor, c *ctap.Client) error {
				tok, err := c.GetPINToken(cmd.Context(), pin, ctap.PermAuthenticatorConfig, "")
				if err != nil {
					return err
				}
				defer tok.Clear()
				if err := c.EnableLongTouchForReset(cmd.Context(), tok); err != nil {
					return err
				}
				_, err = fmt.Fprintln(cmd.OutOrStdout(), "long touch for reset enabled")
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
			return a.withClient(cmd.Context(), func(_ ctap.DeviceDescriptor, c *ctap.Client) error {
				ver, err := c.U2FVersion(cmd.Context())
				if err != nil {
					return err
				}
				_, err = fmt.Fprintln(cmd.OutOrStdout(), ver)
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
			return a.withClient(cmd.Context(), func(_ ctap.DeviceDescriptor, c *ctap.Client) error {
				resp, err := c.U2FRegister(cmd.Context(), chal, appHash)
				if err != nil {
					return err
				}
				s := sheet.New(cmd.OutOrStdout())
				s.Row("App ID", appID)
				s.Row("Key handle", hex.EncodeToString(resp.KeyHandle))
				s.Row("Public key", hex.EncodeToString(resp.PublicKey))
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
			return a.withClient(cmd.Context(), func(_ ctap.DeviceDescriptor, c *ctap.Client) error {
				resp, err := c.U2FAuthenticate(cmd.Context(), ctap.U2FControlEnforceUP, chal, appHash, kh)
				if err != nil {
					return err
				}
				s := sheet.New(cmd.OutOrStdout())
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
		rpID              string
		userName          string
		displayName       string
		resident          bool
		uv                bool
		attFormats        []string
		hmacSecret        bool
		salt1Hex          string
		salt2Hex          string
		thirdPartyPayment bool
		pinComplexity     bool
	)
	cmd := &cobra.Command{
		Use:   "register",
		Short: "create a WebAuthn/CTAP2 credential (MakeCredential)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if rpID == "" || userName == "" {
				return clierr.Usage("--rp and --user are required")
			}
			hmacIn, err := parseHMACSecretFlags(salt1Hex, salt2Hex)
			if err != nil {
				return err
			}
			var cdh [32]byte
			_, _ = rand.Read(cdh[:])
			uid := make([]byte, 16)
			_, _ = rand.Read(uid)

			exts := map[string]any{}
			if hmacSecret || hmacIn != nil {
				exts["hmac-secret"] = true
			}
			if thirdPartyPayment {
				exts["thirdPartyPayment"] = true
			}
			if pinComplexity {
				exts["pinComplexityPolicy"] = true
			}

			return a.withClient(cmd.Context(), func(_ ctap.DeviceDescriptor, c *ctap.Client) error {
				req := ctap.MakeCredentialRequest{
					ClientDataHash:               cdh[:],
					RP:                           ctap.RelyingParty{ID: rpID, Name: rpID},
					User:                         ctap.UserEntity{ID: uid, Name: userName, DisplayName: displayName},
					Extensions:                   exts,
					Options:                      map[string]bool{"rk": resident},
					AttestationFormatsPreference: attFormats,
					HMACSecret:                   hmacIn,
				}
				needPIN := uv
				if !needPIN {
					if info, ierr := c.GetInfo(cmd.Context()); ierr == nil && info.Options["clientPin"] && (resident || info.Options["alwaysUv"]) {
						needPIN = true
					}
				}
				if needPIN {
					pin, err := a.Prompter.Secret("FIDO2_PIN", "FIDO2 PIN: ")
					if err != nil {
						return err
					}
					defer clear(pin)
					tok, err := c.GetPINToken(cmd.Context(), pin, ctap.PermMakeCredential, rpID)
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
				ad, _ := ctap.ParseAuthData(resp.AuthData)
				s := sheet.New(cmd.OutOrStdout())
				s.Row("RP", rpID)
				s.Row("User", userName)
				if ad != nil && len(ad.CredentialID) > 0 {
					s.Row("Credential ID", hex.EncodeToString(ad.CredentialID))
				}
				s.Row("Format", resp.Format)
				s.Row("AuthData", fmt.Sprintf("%d bytes", len(resp.AuthData)))
				if resp.HMACSecret != nil {
					s.Row("HMAC secret 1", hex.EncodeToString(resp.HMACSecret.Output1))
					if len(resp.HMACSecret.Output2) > 0 {
						s.Row("HMAC secret 2", hex.EncodeToString(resp.HMACSecret.Output2))
					}
				}
				if ad != nil && ad.Extensions != nil {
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
	cmd.Flags().StringVar(&userName, "user", "", "user account name")
	cmd.Flags().StringVar(&displayName, "display-name", "", "user display name")
	cmd.Flags().BoolVar(&resident, "resident", true, "create a discoverable credential (passkey)")
	cmd.Flags().BoolVar(&uv, "uv", false, "require user verification (FIDO2 PIN)")
	cmd.Flags().StringSliceVar(&attFormats, "attestation-format", nil, "preferred CTAP 2.3 attestation format(s) in priority order (packed, fido-u2f, none)")
	cmd.Flags().BoolVar(&hmacSecret, "hmac-secret", false, "enable the hmac-secret PRF extension on the credential")
	cmd.Flags().StringVar(&salt1Hex, "salt", "", "hex-encoded 32-byte salt1 for CTAP 2.3 hmac-secret-mc PRF evaluation during registration")
	cmd.Flags().StringVar(&salt2Hex, "salt2", "", "optional second hex-encoded 32-byte salt2 for hmac-secret-mc (requires --salt)")
	cmd.Flags().BoolVar(&thirdPartyPayment, "third-party-payment", false, "request CTAP 2.3 thirdPartyPayment (Secure Payment Confirmation) extension")
	cmd.Flags().BoolVar(&pinComplexity, "pin-complexity", false, "request CTAP 2.3 pinComplexityPolicy extension output")
	return cmd
}

func (a *App) assertCmd() *cobra.Command {
	var (
		rpID     string
		uv       bool
		salt1Hex string
		salt2Hex string
	)
	cmd := &cobra.Command{
		Use:   "assert",
		Short: "request a WebAuthn/CTAP2 assertion (GetAssertion) for an RP",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if rpID == "" {
				return clierr.Usage("--rp is required")
			}
			hmacIn, err := parseHMACSecretFlags(salt1Hex, salt2Hex)
			if err != nil {
				return err
			}
			var cdh [32]byte
			_, _ = rand.Read(cdh[:])
			return a.withClient(cmd.Context(), func(_ ctap.DeviceDescriptor, c *ctap.Client) error {
				req := ctap.GetAssertionRequest{
					RPID:           rpID,
					ClientDataHash: cdh[:],
					HMACSecret:     hmacIn,
				}
				needPIN := uv
				if !needPIN {
					if info, ierr := c.GetInfo(cmd.Context()); ierr == nil && info.Options["clientPin"] && info.Options["alwaysUv"] {
						needPIN = true
					}
				}
				if needPIN {
					pin, err := a.Prompter.Secret("FIDO2_PIN", "FIDO2 PIN: ")
					if err != nil {
						return err
					}
					defer clear(pin)
					tok, err := c.GetPINToken(cmd.Context(), pin, ctap.PermGetAssertion, rpID)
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

				hasHMAC1, hasHMAC2 := false, false
				for _, as := range asserts {
					if as.HMACSecret != nil {
						hasHMAC1 = true
						if len(as.HMACSecret.Output2) > 0 {
							hasHMAC2 = true
						}
					}
				}
				s := sheet.New(cmd.OutOrStdout())
				hdr := []string{"#", "user", "signature bytes"}
				if hasHMAC1 {
					hdr = append(hdr, "hmac secret 1")
				}
				if hasHMAC2 {
					hdr = append(hdr, "hmac secret 2")
				}
				s.Header(hdr...)
				for i, as := range asserts {
					u := "-"
					if as.User != nil && as.User.Name != "" {
						u = as.User.Name
					}
					row := []string{strconv.Itoa(i), u, strconv.Itoa(len(as.Signature))}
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
	cmd.Flags().BoolVar(&uv, "uv", false, "require user verification (FIDO2 PIN)")
	cmd.Flags().StringVar(&salt1Hex, "salt", "", "hex-encoded 32-byte salt1 for hmac-secret PRF evaluation")
	cmd.Flags().StringVar(&salt2Hex, "salt2", "", "optional second hex-encoded 32-byte salt2 for hmac-secret (requires --salt)")
	return cmd
}

func (a *App) resetCmd() *cobra.Command {
	var force bool
	cmd := &cobra.Command{
		Use:   "reset",
		Short: "factory-reset the FIDO2 authenticator, erasing all credentials and PIN",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := a.Prompter.Confirm(force, "Factory-reset FIDO2 authenticator and erase ALL credentials and PIN?"); err != nil {
				return err
			}
			var desc ctap.DeviceDescriptor
			err := a.withClient(cmd.Context(), func(d ctap.DeviceDescriptor, c *ctap.Client) error {
				desc = d
				if info, ierr := c.GetInfo(cmd.Context()); ierr == nil && info.LongTouchForReset && a.Err != nil {
					_, _ = fmt.Fprintln(a.Err, "Note: this authenticator requires a 5-second long touch to confirm reset.")
				}
				return c.Reset(cmd.Context())
			})
			if err == nil {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), "FIDO2 authenticator reset")
				return err
			}
			var se ctap.StatusError
			if !errors.As(err, &se) || byte(se) != ctap.StatusNotAllowed {
				return err
			}
			if desc.Transport != ctap.TransportHID {
				return fmt.Errorf("%w: remove the authenticator from the reader and re-tap within 5 seconds", err)
			}
			beforeDevs, discoverErr := hid.EnumerateFIDO()
			if discoverErr != nil || len(beforeDevs) == 0 {
				return err
			}
			newPath, err := waitForFIDOReinsert(cmd.Context(), beforeDevs, a.Err)
			if err != nil {
				return err
			}
			if err := a.resetReinsertedHID(cmd.Context(), newPath); err != nil {
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), "FIDO2 authenticator reset")
			return err
		},
	}
	cmd.Flags().BoolVarP(&force, "force", "f", false, "skip confirmation prompt")
	return cmd
}

func (a *App) credMgmtToken(ctx context.Context, c *ctap.Client, ppuatHex string, readOnly bool) (*ctap.PINToken, error) {
	if readOnly {
		tok, ok, err := parsePPUATFlag(ppuatHex)
		if err != nil {
			return nil, err
		}
		if ok {
			return tok, nil
		}
	}
	pin, err := a.Prompter.Secret("FIDO2_PIN", "FIDO2 PIN: ")
	if err != nil {
		return nil, err
	}
	defer clear(pin)
	return c.GetPINToken(ctx, pin, ctap.PermCredentialManagement, "")
}

func parsePPUATFlag(flagVal string) (*ctap.PINToken, bool, error) {
	hexStr := strings.TrimSpace(flagVal)
	if hexStr == "" {
		hexStr = strings.TrimSpace(os.Getenv("FIDO2_PPUAT"))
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

func waitForFIDOReinsert(ctx context.Context, before []hid.DeviceInfo, errW interface{ Write([]byte) (int, error) }) (string, error) {
	initial := make(map[string]bool, len(before))
	for _, d := range before {
		initial[d.Path] = true
	}
	if errW != nil {
		_, _ = fmt.Fprintln(errW, "Remove and re-insert your authenticator...")
	}
	ticker := time.NewTicker(150 * time.Millisecond)
	defer ticker.Stop()

	removed := false
	var afterRemove map[string]bool
	for {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-ticker.C:
			devs, err := hid.EnumerateFIDO()
			if err != nil {
				continue
			}
			cur := make(map[string]bool, len(devs))
			for _, d := range devs {
				cur[d.Path] = true
			}
			if !removed {
				for p := range initial {
					if !cur[p] {
						removed = true
						afterRemove = cur
						break
					}
				}
				continue
			}
			for _, d := range devs {
				if !afterRemove[d.Path] {
					return d.Path, nil
				}
			}
		}
	}
}

func (a *App) resetReinsertedHID(ctx context.Context, path string) error {
	deadline := time.Now().Add(3 * time.Second)
	for {
		var touchOnce sync.Once
		hidOpt := ctap.WithKeepAlive(func(st ctap.KeepAliveStatus) {
			if st == ctap.KeepAliveUPNeeded && a.Err != nil {
				touchOnce.Do(func() {
					_, _ = fmt.Fprintln(a.Err, "Touch your authenticator...")
				})
			}
		})
		err := ctap.WithDescriptor(ctx, ctap.DeviceDescriptor{Transport: ctap.TransportHID, Path: path}, func(c *ctap.Client) error {
			return c.Reset(ctx)
		}, hidOpt)
		if err == nil {
			return nil
		}
		if (errors.Is(err, hid.ErrNotFound) || errors.Is(err, hid.ErrPermission)) && time.Now().Before(deadline) {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(150 * time.Millisecond):
				continue
			}
		}
		return err
	}
}
