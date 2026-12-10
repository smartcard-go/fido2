package cli

import (
	"io"
	"os"
	"slices"
	"strconv"

	clikitcfg "github.com/smartcard-go/clikit/config"
	"github.com/smartcard-go/clikit/sheet"
	"github.com/spf13/cobra"
)

var fido2ForbiddenSecretKeys = slices.Concat(
	clikitcfg.DefaultForbiddenSecretKeys,
	[]string{
		"pin",
		"fido_pin",
		"fido-pin",
		"fido2_pin",
		"fido2-pin",
		"password",
		"passphrase",
	},
)

// ResolvedConfigJSON is printed by `fido2 config show`.
type ResolvedConfigJSON struct {
	ConfigFile string `json:"config_file,omitempty"`
	Device     string `json:"device,omitempty"`
	Transport  string `json:"transport"`
	JSON       bool   `json:"json"`
	Verbose    bool   `json:"verbose"`
}

func (a *App) loadConfig(cmd *cobra.Command) error {
	cfgFile := a.ConfigFile
	if cfgFile == "" && !cmd.Flags().Changed("config") {
		cfgFile = os.Getenv("FIDO2_CONFIG")
	}
	v, usedFile, err := clikitcfg.Load(cmd, clikitcfg.Options{
		AppName:       "fido2",
		EnvPrefix:     "FIDO2",
		ConfigFile:    cfgFile,
		Defaults:      map[string]any{"transport": "auto"},
		ForbiddenKeys: fido2ForbiddenSecretKeys,
	})
	if err != nil {
		return err
	}
	a.ConfigUsed = usedFile
	if !cmd.Flags().Changed("device") {
		a.Device = v.GetString("device")
	}
	if !cmd.Flags().Changed("transport") {
		a.Transport = v.GetString("transport")
	}
	a.JSON = v.GetBool("json")
	a.Verbose = v.GetBool("verbose")
	return nil
}

func (a *App) configCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "config",
		Short: "inspect resolved CLI configuration (flags, environment, and config file)",
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "show",
		Short: "show active config file and resolved non-secret settings",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			out := ResolvedConfigJSON{
				ConfigFile: a.ConfigUsed,
				Device:     a.Device,
				Transport:  a.Transport,
				JSON:       a.JSON,
				Verbose:    a.Verbose,
			}
			return a.report(&out, func(w io.Writer) error {
				s := sheet.New(w)
				cfg := out.ConfigFile
				if cfg == "" {
					cfg = "(none)"
				}
				s.Row("Config file", cfg)
				if out.Device != "" {
					s.Row("Device", out.Device)
				}
				s.Row("Transport", out.Transport)
				s.Row("JSON", strconv.FormatBool(out.JSON))
				return s.Flush()
			})
		},
	})
	return cmd
}
