package cli

import (
	"context"
	"fmt"

	"github.com/smartcard-go/clikit/cobrax"
	"github.com/smartcard-go/ctap"
	"github.com/spf13/cobra"
)

var completeTransports = cobrax.CompleteStatic(
	"auto\tDiscover both USB HID and PC/SC NFC authenticators (default)",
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
		"out":       cobrax.CompleteFileExts(),
	})
	if cmd, _, err := root.Find([]string{"blobs", "write"}); err == nil && cmd != root {
		cmd.ValidArgsFunction = cobrax.CompleteArgs(cobrax.CompleteFiles)
	}
}

func attachExamples(root *cobra.Command) {
	cobrax.AttachExamples(root, map[string]string{
		"list": `# List all attached USB HID and NFC FIDO authenticators
fido2 list`,

		"info": `# Inspect CTAP 1.0 / 2.0 / 2.1 / 2.2 capabilities of the connected token
fido2 info
fido2 --transport nfc info`,

		"credentials list": `# List all discoverable passkeys stored on the authenticator
fido2 credentials list`,

		"pin set-min-length": `# Enforce minimum 6-character PIN with CTAP 2.2 complexity policy
fido2 pin set-min-length 6 --complexity`,

		"bio enroll": `# Enroll a fingerprint and give it a friendly name
fido2 bio enroll --name "Right Index"`,
	})
}
