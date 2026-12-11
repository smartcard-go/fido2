package cli

import (
	"context"
	"fmt"

	"github.com/smartcard-go/clikit/cobrax"
	"github.com/smartcard-go/ctap"
	"github.com/smartcard-go/fido2/fidocmd"
	"github.com/spf13/cobra"
)

var completeTransports = cobrax.CompleteStatic(
	"auto\tDiscover both USB HID and PC/SC NFC/CCID authenticators (default)",
	"hid\tUSB HID (CTAPHID) authenticators only",
	"nfc\tPC/SC NFC / ISO 7816-4 authenticators only",
)

var completeDevices = cobrax.CompleteDynamicList(0, func(ctx context.Context) ([]string, error) {
	devs, err := ctap.Discover(ctx, ctap.DiscoverOptions{Transport: ctap.TransportAuto})
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(devs))
	for _, d := range devs {
		out = append(out, fmt.Sprintf("%s\t%s (%s)", d.Path, d.Name, d.Transport))
	}
	return out, nil
})

func (a *App) wireCompletions(root *cobra.Command) {
	cobrax.RegisterFlagCompletions(root, map[string]cobrax.CompletionFunc{
		"config":    cobrax.CompleteFileExts("yaml", "yml", "toml", "json"),
		"device":    completeDevices,
		"transport": completeTransports,
	})
}

func attachExamples(root *cobra.Command) {
	ex := fidocmd.Examples("", "fido2")
	ex["list"] = "fido2 list"
	cobrax.AttachExamples(root, ex)
}
