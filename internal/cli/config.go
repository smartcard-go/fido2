package cli

import (
	"os"
	"slices"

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
		RunE: func(cmd *cobra.Command, _ []string) error {
			s := sheet.New(cmd.OutOrStdout())
			cfg := a.ConfigUsed
			if cfg == "" {
				cfg = "(none)"
			}
			s.Row("Config file", cfg)
			if a.Device != "" {
				s.Row("Device", a.Device)
			}
			s.Row("Transport", a.Transport)
			return s.Flush()
		},
	})
	return cmd
}
