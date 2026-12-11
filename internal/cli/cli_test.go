package cli_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/smartcard-go/clikit/cobrax"
	"github.com/smartcard-go/ctap/ctaptest"
	"github.com/smartcard-go/fido2/internal/cli"
	"github.com/smartcard-go/hid"
	"github.com/smartcard-go/hid/hidtest"
	"github.com/smartcard-go/pcsc/pcsctest"
)

func runFIDO2(t *testing.T, stdin string, args ...string) (string, string, error) {
	t.Helper()
	var out, errBuf bytes.Buffer
	app := cli.NewApp()
	app.In = strings.NewReader(stdin)
	app.Out = &out
	app.Err = &errBuf
	app.Prompter.AskConfirm = func(string) bool { return true }
	err := app.Run(context.Background(), args)
	return out.String(), errBuf.String(), err
}

func fieldValue(output, label string) string {
	for _, line := range strings.Split(output, "\n") {
		if strings.HasPrefix(line, label) {
			fields := strings.Fields(strings.TrimPrefix(line, label))
			if len(fields) > 0 {
				return fields[0]
			}
		}
	}
	return ""
}

func TestFIDO2CLIEndToEndOverHIDAndNFC(t *testing.T) {
	authUSB := ctaptest.New()
	hidSvc := hidtest.Use(t)
	hidSvc.AddDevice(hid.DeviceInfo{
		Path:      "/dev/hidraw0",
		VendorID:  0x1209,
		ProductID: 0x5070,
		UsagePage: hid.UsagePageFIDO,
		Usage:     hid.UsageFIDO,
		Product:   "Generic SoloKey FIDO2",
	}, authUSB.HIDHandler())

	authNFC := ctaptest.New()
	pcscSvc := pcsctest.Use(t)
	pcscSvc.AddReader("Generic NFC Reader", &pcsctest.Card{Respond: authNFC.ISO7816Responder()})

	// 1. `fido2 list` discovers both USB HID and NFC tokens.
	listOut, _, err := runFIDO2(t, "", "list")
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if !strings.Contains(listOut, "SoloKey") || !strings.Contains(listOut, "Generic NFC Reader") {
		t.Fatalf("expected both HID and NFC devices in list:\n%s", listOut)
	}

	// 2. Test full workflow targeting the USB HID token via `--device SoloKey`.
	if out, _, err := runFIDO2(t, "", "-d", "SoloKey", "info"); err != nil || !strings.Contains(out, "FIDO_2_2") {
		t.Fatalf("info = (%q, %v)", out, err)
	}
	if _, _, err := runFIDO2(t, "", "-d", "SoloKey", "wink"); err != nil || authUSB.WinkCount() != 1 {
		t.Fatalf("wink failed: err=%v count=%d", err, authUSB.WinkCount())
	}

	// CTAP 1.0 / U2F
	u2fRegOut, _, err := runFIDO2(t, "", "-d", "SoloKey", "u2f", "register", "--app", "https://example.com")
	if err != nil {
		t.Fatalf("u2f register: %v", err)
	}
	kh := fieldValue(u2fRegOut, "Key handle")
	if kh == "" {
		t.Fatalf("missing key handle in u2f register output:\n%s", u2fRegOut)
	}
	if _, _, err := runFIDO2(t, "", "-d", "SoloKey", "u2f", "authenticate", "--app", "https://example.com", "--key-handle", kh); err != nil {
		t.Fatalf("u2f authenticate: %v", err)
	}

	// CTAP 2.0 MakeCredential + GetAssertion
	if _, _, err := runFIDO2(t, "", "-d", "SoloKey", "register", "--rp", "acme.example", "--user", "carol"); err != nil {
		t.Fatalf("register: %v", err)
	}
	if _, _, err := runFIDO2(t, "", "-d", "SoloKey", "assert", "--rp", "acme.example"); err != nil {
		t.Fatalf("assert: %v", err)
	}

	// PIN + CTAP 2.2 complexity policy
	t.Setenv("FIDO2_NEW_PIN", "123456")
	t.Setenv("FIDO2_PIN", "123456")
	if _, _, err := runFIDO2(t, "", "-d", "SoloKey", "pin", "set"); err != nil {
		t.Fatalf("pin set: %v", err)
	}
	if _, _, err := runFIDO2(t, "", "-d", "SoloKey", "pin", "set-min-length", "6", "--complexity"); err != nil {
		t.Fatalf("pin set-min-length: %v", err)
	}

	// Credentials list & delete
	credsOut, _, err := runFIDO2(t, "", "-d", "SoloKey", "credentials", "list")
	if err != nil {
		t.Fatalf("credentials list: %v", err)
	}
	if !strings.Contains(credsOut, "github.com") || !strings.Contains(credsOut, "acme.example") {
		t.Fatalf("unexpected credentials list:\n%s", credsOut)
	}
	// First row after header has hex credential ID as last column.
	var firstCredID string
	for _, line := range strings.Split(strings.TrimSpace(credsOut), "\n") {
		if strings.HasPrefix(line, "github.com") {
			fields := strings.Fields(line)
			firstCredID = fields[len(fields)-1]
			break
		}
	}
	if _, _, err := runFIDO2(t, "", "-d", "SoloKey", "credentials", "delete", firstCredID, "--force"); err != nil {
		t.Fatalf("credentials delete: %v", err)
	}

	// Bio enroll, rename, delete
	bioOut, _, err := runFIDO2(t, "", "-d", "SoloKey", "bio", "enroll", "--name", "Thumb")
	if err != nil {
		t.Fatalf("bio enroll: %v", err)
	}
	fields := strings.Fields(strings.TrimSpace(bioOut))
	tid := fields[len(fields)-1]
	if _, _, err := runFIDO2(t, "", "-d", "SoloKey", "bio", "rename", tid, "Left Thumb"); err != nil {
		t.Fatalf("bio rename: %v", err)
	}
	if _, _, err := runFIDO2(t, "", "-d", "SoloKey", "bio", "delete", tid, "--force"); err != nil {
		t.Fatalf("bio delete: %v", err)
	}

	// Large Blobs write & read
	blobFile := filepath.Join(t.TempDir(), "blob.bin")
	if _, _, err := runFIDO2(t, "hello-large-blob", "-d", "SoloKey", "blobs", "write", "-"); err != nil {
		t.Fatalf("blobs write: %v", err)
	}
	if _, _, err := runFIDO2(t, "", "-d", "SoloKey", "blobs", "read", "-o", blobFile); err != nil {
		t.Fatalf("blobs read: %v", err)
	}
	gotBlob, _ := os.ReadFile(blobFile)
	if string(gotBlob) != "hello-large-blob" {
		t.Fatalf("blob mismatch: got %q", gotBlob)
	}

	// NFC transport test via `--transport nfc`
	if _, _, err := runFIDO2(t, "", "--transport", "nfc", "wink"); err != nil || authNFC.SelectCount() != 1 {
		t.Fatalf("NFC wink/selection failed: err=%v selectCount=%d", err, authNFC.SelectCount())
	}

	// Config secret rejection, missing-arg help, completions
	badCfg := filepath.Join(t.TempDir(), "bad.yaml")
	_ = os.WriteFile(badCfg, []byte("pin: 123456\n"), 0o600)
	if _, _, err := runFIDO2(t, "", "--config", badCfg, "config", "show"); err == nil {
		t.Fatalf("expected secret-key rejection for pin in config")
	}
	if _, _, err := runFIDO2(t, "", "credentials", "delete"); !errors.Is(err, cobrax.ErrHelpShown) {
		t.Fatalf("expected cobrax.ErrHelpShown on missing arg, got %v", err)
	}
	if compOut, _, err := runFIDO2(t, "", "__complete", "--transport", ""); err != nil || !strings.Contains(compOut, "hid") {
		t.Fatalf("expected transport completions, got err=%v out=%q", err, compOut)
	}
	if compOut, _, err := runFIDO2(t, "", "__complete", "--device", ""); err != nil || !strings.Contains(compOut, "/dev/hidraw0") {
		t.Fatalf("expected live device completions, got err=%v out=%q", err, compOut)
	}
}
