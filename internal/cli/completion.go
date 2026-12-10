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

func (a *App) completeDevices(_ *cobra.Command, _ []string, _ string) ([]string, cobra.ShellCompDirective) {
	devs, err := ctap.Discover(context.Background(), ctap.DiscoverOptions{Transport: ctap.TransportAuto})
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	out := make([]string, 0, len(devs))
	for _, d := range devs {
		out = append(out, fmt.Sprintf("%s\t%s (%s)", d.Path, d.Name, d.Transport))
	}
	return out, cobra.ShellCompDirectiveNoFileComp
}

func (a *App) wireCompletions(root *cobra.Command) {
	_ = root.RegisterFlagCompletionFunc("device", a.completeDevices)
	_ = root.RegisterFlagCompletionFunc("transport", completeTransports)
	_ = root.MarkPersistentFlagFilename("config", "yaml", "yml", "toml", "json")

	if cmd, _, err := root.Find([]string{"blobs", "read"}); err == nil && cmd != root {
		_ = cmd.MarkFlagFilename("out")
	}
	if cmd, _, err := root.Find([]string{"blobs", "write"}); err == nil && cmd != root {
		cmd.ValidArgsFunction = cobrax.CompleteArgs(cobrax.CompleteFiles)
	}
}

func attachExamples(root *cobra.Command) {
	cobrax.AttachExamples(root, map[string]string{
		"fido2 list": `# List all attached USB HID and NFC FIDO authenticators
fido2 list
fido2 --json list`,

		"fido2 info": `# Inspect CTAP 1.0 / 2.0 / 2.1 / 2.2 capabilities of the connected token
fido2 info
fido2 --transport nfc info`,

		"fido2 credentials list": `# List all discoverable passkeys stored on the authenticator
fido2 credentials list`,

		"fido2 pin set-min-length": `# Enforce minimum 6-character PIN with CTAP 2.2 complexity policy
fido2 pin set-min-length 6 --complexity`,

		"fido2 bio enroll": `# Enroll a fingerprint and give it a friendly name
fido2 bio enroll --name "Right Index"`,
	})
}
