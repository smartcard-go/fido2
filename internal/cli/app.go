// Package cli implements a simple, idiomatic Cobra CLI for any FIDO/CTAP
// security key (CTAP 1.0/U2F, CTAP 2.0, CTAP 2.1-PRE, CTAP 2.1, and CTAP 2.3)
// over USB HID or ISO/IEC 7816-4 NFC/CCID.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/clikit/cobrax"
	"github.com/smartcard-go/clikit/termio"
	"github.com/smartcard-go/ctap"
	"github.com/smartcard-go/fido2/fidocmd"
	"github.com/smartcard-go/hid"
	"github.com/smartcard-go/pcsc"
	"github.com/spf13/cobra"
)

// App holds runtime configuration and I/O streams for one fido2 CLI run.
type App struct {
	In         io.Reader
	Out        io.Writer
	Err        io.Writer
	Prompter   termio.Prompter
	IsTerminal func(io.Writer) bool

	ConfigFile string
	ConfigUsed string
	Device     string
	Transport  string
	Verbose    bool
	Trace      bool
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

// Main runs the fido2 CLI with SIGINT cancellation and returns the exit code.
func Main(args []string) int {
	return cobrax.Main(NewApp().rootCmd(), args, classifyError)
}

func classifyError(err error) (int, bool) {
	if errors.Is(err, ctap.ErrNotFound) || errors.Is(err, hid.ErrNotFound) {
		return clierr.ExitNoCard, true
	}
	var se ctap.StatusError
	if errors.As(err, &se) {
		switch byte(se) {
		case ctap.StatusPINInvalid, ctap.StatusPINBlocked, ctap.StatusPINAuthInvalid,
			ctap.StatusPINAuthBlocked, ctap.StatusPINRequired, ctap.StatusUVInvalid, ctap.StatusUVBlocked:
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
		Short: "Inspect and manage any FIDO / CTAP security key over USB HID or NFC/CCID",
		Long: "fido2 is a general-purpose, vendor-neutral pure-Go CLI for any FIDO/CTAP " +
			"authenticator (CTAP 1.0/U2F, CTAP 2.0, CTAP 2.1-PRE, CTAP 2.1, and CTAP 2.3, " +
			"including RFC 9964 post-quantum ML-DSA keys) over USB HID or ISO/IEC 7816-4 NFC/CCID.",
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
	pf.BoolVarP(&a.Verbose, "verbose", "v", false, "show extra details")
	pf.BoolVar(&a.Trace, "trace", false, "trace CTAP1/CTAP2 frames to stderr (ClientPIN redacted)")

	root.AddCommand(a.listCmd())
	root.AddCommand(fidocmd.Commands(a.fidoHooks())...)
	root.AddCommand(a.configCmd())

	a.wireCompletions(root)
	attachExamples(root)
	cobrax.ApplyNoFileCompletions(root)
	return root
}

func (a *App) fidoHooks() fidocmd.Hooks {
	return fidocmd.Hooks{
		DeviceLabel:  "authenticator",
		PinEnvVar:    "FIDO2_PIN",
		NewPinEnvVar: "FIDO2_NEW_PIN",
		PPUATEnvVar:  "FIDO2_PPUAT",
		Secret:       a.Prompter.Secret,
		NewSecret:    a.Prompter.NewSecret,
		Confirm:      a.Prompter.Confirm,
		IsTerminal:   a.IsTerminal,
		Verbose:      func() bool { return a.Verbose },
		ErrWriter:    func() io.Writer { return a.Err },
		WithClient: func(ctx context.Context, fn func(*ctap.Client) error) error {
			return a.withClient(ctx, func(_ ctap.DeviceDescriptor, c *ctap.Client) error {
				return fn(c)
			})
		},
		ResetReinsert: a.resetReinsert,
	}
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
	switch desc.Transport {
	case ctap.TransportHID:
		dev, err := hid.Open(desc.Path)
		if err != nil {
			return err
		}
		hidTr, err := ctap.OpenHID(ctx, dev, hidOpt)
		if err != nil {
			_ = dev.Close()
			return err
		}
		var tr ctap.Transport = hidTr
		if a.Trace && a.Err != nil {
			tr = fidocmd.TraceTransport(tr, a.Err)
		}
		c := ctap.New(tr)
		defer func() { _ = c.Close() }()
		return fn(desc, c)

	case ctap.TransportNFC:
		conn, err := pcsc.Reader(desc.Path).Connect(ctx)
		if err != nil {
			return err
		}
		defer func() { _ = conn.Close() }()
		return conn.Transact(ctx, func(tx *pcsc.Tx) error {
			nfcTr, err := ctap.SelectISO7816(ctx, tx)
			if err != nil {
				return err
			}
			nfcTr.SetKeepAlive(func(st ctap.KeepAliveStatus) {
				if st == ctap.KeepAliveUPNeeded && a.Err != nil {
					touchOnce.Do(func() {
						_, _ = fmt.Fprintln(a.Err, "Touch your authenticator...")
					})
				}
			})
			var tr ctap.Transport = nfcTr
			if a.Trace && a.Err != nil {
				tr = fidocmd.TraceTransport(tr, a.Err)
			}
			return fn(desc, ctap.New(tr))
		})

	default:
		return fmt.Errorf("ctap: unknown transport %q", desc.Transport)
	}
}
