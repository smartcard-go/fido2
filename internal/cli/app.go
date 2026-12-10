// Package cli implements the general-purpose fido2 CLI for any FIDO/CTAP
// security key (CTAP 1.0/U2F, CTAP 2.0, CTAP 2.1-PRE, CTAP 2.1, and CTAP 2.2)
// over USB HID or ISO/IEC 7816-4 NFC.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"sync"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/clikit/cobrax"
	"github.com/smartcard-go/clikit/termio"
	"github.com/smartcard-go/ctap"
	"github.com/smartcard-go/hid"
	"github.com/spf13/cobra"
)

// App holds runtime configuration and I/O streams for one fido2 CLI run.
type App struct {
	In  io.Reader
	Out io.Writer
	Err io.Writer

	Prompter   termio.Prompter
	IsTerminal func(io.Writer) bool

	ConfigFile string
	ConfigUsed string
	Device     string
	Transport  string
	JSON       bool
	Verbose    bool
}

// NewApp returns an App wired to OS stdio and terminal prompts.
func NewApp() *App {
	return &App{
		In:         os.Stdin,
		Out:        os.Stdout,
		Err:        os.Stderr,
		Prompter:   termio.NewPrompter(),
		IsTerminal: termio.DefaultIsTerminal,
	}
}

// Main runs the fido2 CLI with SIGINT cancellation and returns the process exit code.
func Main(args []string) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	app := NewApp()
	err := app.Run(ctx, args)
	if err == nil {
		return clierr.ExitOK
	}
	if errors.Is(err, cobrax.ErrHelpShown) {
		return clierr.ExitUsage
	}
	return clierr.ExitCode(err, classifyError)
}

func classifyError(err error) (int, bool) {
	if errors.Is(err, ctap.ErrNotFound) || errors.Is(err, hid.ErrNotFound) {
		return clierr.ExitNoCard, true
	}
	var se ctap.StatusError
	if errors.As(err, &se) {
		switch byte(se) {
		case ctap.StatusPINInvalid, ctap.StatusPINBlocked, ctap.StatusPINAuthInvalid, ctap.StatusPINAuthBlocked, ctap.StatusPINRequired, ctap.StatusUVInvalid, ctap.StatusUVBlocked:
			return clierr.ExitAuth, true
		}
	}
	return 0, false
}

// Run builds the Cobra tree and executes args.
func (a *App) Run(ctx context.Context, args []string) error {
	return cobrax.Execute(ctx, a.rootCmd(), args, a.Err)
}

func (a *App) rootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "fido2",
		Short: "Inspect and manage any FIDO / CTAP security key over USB HID or NFC",
		Long: "fido2 is a general-purpose pure-Go CLI for any FIDO/CTAP authenticator " +
			"(CTAP 1.0/U2F, CTAP 2.0, CTAP 2.1-PRE, CTAP 2.1, and CTAP 2.2) over " +
			"USB HID or ISO/IEC 7816-4 NFC.",
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			return a.loadConfig(cmd)
		},
	}
	root.SetIn(a.In)
	root.SetOut(a.Out)
	root.SetErr(a.Err)

	pf := root.PersistentFlags()
	pf.StringVar(&a.ConfigFile, "config", "", "config file path (YAML, TOML, or JSON)")
	pf.StringVarP(&a.Device, "device", "d", "", "authenticator index, path, product name, or reader name")
	pf.StringVarP(&a.Transport, "transport", "t", "auto", "transport: auto, hid, or nfc")
	pf.BoolVar(&a.JSON, "json", false, "emit machine-readable JSON output")
	pf.BoolVarP(&a.Verbose, "verbose", "v", false, "show extra details")

	root.AddCommand(
		a.listCmd(),
		a.infoCmd(),
		a.winkCmd(),
		a.pinCmd(),
		a.credentialsCmd(),
		a.bioCmd(),
		a.blobsCmd(),
		a.authenticatorCmd(),
		a.u2fCmd(),
		a.registerCmd(),
		a.assertCmd(),
		a.resetCmd(),
		a.configCmd(),
	)

	a.wireCompletions(root)
	attachExamples(root)
	cobrax.ApplyNoFileCompletions(root)
	return root
}

func (a *App) report(v any, text func(io.Writer) error) error {
	if a.JSON {
		enc := json.NewEncoder(a.Out)
		enc.SetIndent("", "  ")
		return enc.Encode(v)
	}
	return text(a.Out)
}

func (a *App) transportKind() (ctap.TransportKind, error) {
	switch strings.ToLower(strings.TrimSpace(a.Transport)) {
	case "", "auto":
		return ctap.TransportAuto, nil
	case "hid", "usb":
		return ctap.TransportHID, nil
	case "nfc", "pcsc", "ccid":
		return ctap.TransportNFC, nil
	default:
		return "", clierr.Usage("unknown transport %q (want auto, hid, or nfc)", a.Transport)
	}
}

func (a *App) withClient(ctx context.Context, fn func(ctap.DeviceDescriptor, *ctap.Client) error) error {
	kind, err := a.transportKind()
	if err != nil {
		return err
	}
	devs, err := ctap.Discover(ctx, ctap.DiscoverOptions{Transport: kind})
	if err != nil {
		return err
	}
	desc, err := ctap.SelectDevice(devs, a.Device)
	if err != nil {
		return err
	}

	var touchOnce sync.Once
	hidOpt := ctap.WithKeepAlive(func(st ctap.KeepAliveStatus) {
		if st == ctap.KeepAliveUPNeeded && a.Err != nil {
			touchOnce.Do(func() {
				_, _ = fmt.Fprintln(a.Err, "Touch your authenticator...")
			})
		}
	})
	return ctap.WithDescriptor(ctx, desc, func(c *ctap.Client) error {
		return fn(desc, c)
	}, hidOpt)
}

func (a *App) confirm(force bool, question string) error {
	if force {
		return nil
	}
	if !a.Prompter.AskConfirm(question) {
		return clierr.Usage("aborted")
	}
	return nil
}

func (a *App) askPIN(env, prompt string) ([]byte, error) {
	return a.Prompter.Secret(env, prompt)
}
