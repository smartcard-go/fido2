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
	if out, _, err := runFIDO2(t, "", "-d", "SoloKey", "info"); err != nil || !strings.Contains(out, "FIDO_2_3") {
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

	// PIN + CTAP 2.3 complexity policy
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

func TestFIDO2CLI_CTAP23(t *testing.T) {
	auth := ctaptest.New()
	hidSvc := hidtest.Use(t)
	_ = pcsctest.Use(t)
	hidSvc.AddDevice(hid.DeviceInfo{
		Path:      "/dev/hidraw-23",
		VendorID:  0x1050,
		ProductID: 0x0407,
		UsagePage: hid.UsagePageFIDO,
		Usage:     hid.UsageFIDO,
		Product:   "CTAP 2.3 Authenticator",
	}, auth.HIDHandler())

	// 1. Info shows CTAP 2.3 + PQC ML-DSA fields and --trace logs CTAP2 frames.
	infoOut, infoErr, err := runFIDO2(t, "", "info", "--trace", "-v")
	if err != nil {
		t.Fatalf("info --trace: %v", err)
	}
	for _, want := range []string{"FIDO_2_3", "ML-DSA-65 (-49)", "Persistent auth token", "Config commands", "enableLongTouchForReset (4)", "Device identifier", "Cred store state", "Options"} {
		if !strings.Contains(infoOut, want) {
			t.Fatalf("info missing %q in:\n%s", want, infoOut)
		}
	}
	if !strings.Contains(infoErr, "> CTAP2 04") {
		t.Fatalf("expected CTAP2 trace in stderr, got: %q", infoErr)
	}

	// 2. Set PIN and obtain PPUAT.
	t.Setenv("FIDO2_NEW_PIN", "654321")
	t.Setenv("FIDO2_PIN", "654321")
	if _, _, err := runFIDO2(t, "", "access", "set-pin"); err != nil {
		t.Fatalf("access set-pin: %v", err)
	}
	ppuatOut, _, err := runFIDO2(t, "", "access", "ppuat")
	if err != nil {
		t.Fatalf("access ppuat: %v", err)
	}
	ppuatHex := fieldValue(ppuatOut, "PPUAT")
	devID := fieldValue(ppuatOut, "Device identifier")
	state1 := fieldValue(ppuatOut, "Cred store state")
	if len(ppuatHex) != 64 || len(devID) != 32 || len(state1) != 32 {
		t.Fatalf("unexpected access ppuat output:\n%s", ppuatOut)
	}

	// 3. info --ppuat decrypts Device identifier and Cred store state.
	infoDec, _, err := runFIDO2(t, "", "info", "--ppuat", ppuatHex)
	if err != nil || !strings.Contains(infoDec, devID) || !strings.Contains(infoDec, state1) {
		t.Fatalf("info --ppuat = (%q, %v)", infoDec, err)
	}

	// 4. Register PQC ML-DSA-65 credential with compound attestation + hmac-secret-mc + thirdPartyPayment + pinComplexityPolicy.
	salt1 := strings.Repeat("aa", 32)
	salt2 := strings.Repeat("bb", 32)
	regOut, _, err := runFIDO2(t, "", "register",
		"--rp", "shop.example",
		"--user", "dana",
		"--algorithm", "mldsa65",
		"--attestation-format", "compound,packed",
		"--salt", salt1,
		"--salt2", salt2,
		"--third-party-payment",
		"--pin-complexity",
	)
	if err != nil {
		t.Fatalf("register CTAP 2.3 ML-DSA-65: %v", err)
	}
	credID := fieldValue(regOut, "Credential ID")
	mcOut1 := fieldValue(regOut, "HMAC secret 1")
	mcOut2 := fieldValue(regOut, "HMAC secret 2")
	if fieldValue(regOut, "Format") != "compound" || !strings.Contains(regOut, "ML-DSA-65 (-49)") || !strings.Contains(regOut, "AKP (ML-DSA-65)") ||
		len(credID) == 0 || len(mcOut1) != 64 || len(mcOut2) != 64 || !strings.Contains(regOut, "Third-party payment") {
		t.Fatalf("unexpected register output:\n%s", regOut)
	}

	// 5. Assert with matching salts returns identical PRF outputs.
	assertOut, _, err := runFIDO2(t, "", "assert", "--rp", "shop.example", "--salt", salt1, "--salt2", salt2)
	if err != nil || !strings.Contains(assertOut, mcOut1) || !strings.Contains(assertOut, mcOut2) {
		t.Fatalf("assert --salt = (%q, %v), want %s and %s", assertOut, err, mcOut1, mcOut2)
	}

	// 6. Read-only credential management (info, list, show <PREFIX>, show --pem) works with --ppuat and no PIN,
	//    and exports a standard RFC 9881 ML-DSA-65 PKIX PEM public key!
	t.Setenv("FIDO2_PIN", "")
	if out, _, err := runFIDO2(t, "", "credentials", "info", "--ppuat", ppuatHex); err != nil || !strings.Contains(out, "Existing passkeys") {
		t.Fatalf("credentials info --ppuat = (%q, %v)", out, err)
	}
	if out, _, err := runFIDO2(t, "", "credentials", "list", "--ppuat", ppuatHex, "-v"); err != nil || !strings.Contains(out, "shop.example") || !strings.Contains(out, "ML-DSA-65") {
		t.Fatalf("credentials list --ppuat -v = (%q, %v)", out, err)
	}
	showOut, _, err := runFIDO2(t, "", "credentials", "show", credID[:8], "--ppuat", ppuatHex)
	if err != nil || !strings.Contains(showOut, "ML-DSA-65 (-49)") || !strings.Contains(showOut, "AKP (ML-DSA-65)") || !strings.Contains(showOut, "-----BEGIN PUBLIC KEY-----") {
		t.Fatalf("credentials show --ppuat = (%q, %v)", showOut, err)
	}
	pemOut, _, err := runFIDO2(t, "", "credentials", "show", credID[:8], "--ppuat", ppuatHex, "--pem")
	if err != nil || !strings.HasPrefix(pemOut, "-----BEGIN PUBLIC KEY-----") {
		t.Fatalf("credentials show --pem = (%q, %v)", pemOut, err)
	}

	// 7. EnableLongTouchForReset + completions + reset notice.
	t.Setenv("FIDO2_PIN", "654321")
	if out, _, err := runFIDO2(t, "", "authenticator", "enable-long-touch-reset"); err != nil || !strings.Contains(out, "long touch for reset enabled") {
		t.Fatalf("authenticator enable-long-touch-reset = (%q, %v)", out, err)
	}
	if compOut, _, err := runFIDO2(t, "", "__complete", "register", "--attestation-format", ""); err != nil || !strings.Contains(compOut, "compound") {
		t.Fatalf("attestation-format completion = (%q, %v)", compOut, err)
	}
	if compOut, _, err := runFIDO2(t, "", "__complete", "register", "--algorithm", ""); err != nil || !strings.Contains(compOut, "mldsa65") {
		t.Fatalf("algorithm completion = (%q, %v)", compOut, err)
	}
	resetOut, resetErr, err := runFIDO2(t, "", "reset", "--force")
	if err != nil || !strings.Contains(resetOut, "FIDO2 reset complete") || !strings.Contains(resetErr, "5-second long touch") {
		t.Fatalf("reset = (%q, %q, %v)", resetOut, resetErr, err)
	}
}

func TestFIDO2CLI_AdvancedFeaturesAndCompletions(t *testing.T) {
	auth := ctaptest.New()
	auth.SetUVEnabled(true)
	hidSvc := hidtest.Use(t)
	_ = pcsctest.Use(t)
	hidSvc.AddDevice(hid.DeviceInfo{
		Path:      "/dev/hidraw-adv",
		VendorID:  0x1050,
		ProductID: 0x0407,
		UsagePage: hid.UsagePageFIDO,
		Usage:     hid.UsageFIDO,
		Product:   "Advanced Biometric Key",
	}, auth.HIDHandler())

	// 1. Built-in UV works without any PIN configured (e.g. biometric key).
	ppuatOut, ppuatErr, err := runFIDO2(t, "", "access", "ppuat", "--uv-builtin")
	if err != nil || !strings.Contains(ppuatErr, "Verify user on your authenticator") {
		t.Fatalf("access ppuat --uv-builtin = (%q, %q, %v)", ppuatOut, ppuatErr, err)
	}
	ppuatHex := fieldValue(ppuatOut, "PPUAT")
	if len(ppuatHex) != 64 {
		t.Fatalf("unexpected ppuat: %q", ppuatOut)
	}

	// 2. Dynamic completions via FIDO2_PPUAT env var (no prompt!).
	t.Setenv("FIDO2_PPUAT", ppuatHex)
	if compOut, _, err := runFIDO2(t, "", "__complete", "credentials", "show", ""); err != nil || !strings.Contains(compOut, "github.com / alice") {
		t.Fatalf("credentials show completion = (%q, %v)", compOut, err)
	}
	if compOut, _, err := runFIDO2(t, "", "__complete", "credentials", "list", "--rp", ""); err != nil || !strings.Contains(compOut, "github.com") {
		t.Fatalf("credentials list --rp completion = (%q, %v)", compOut, err)
	}

	// 3. Register Ed25519 SSH key with --cred-protect 3, --large-blob-key, --cred-blob, --verify, and --attestation-cert!
	t.Setenv("FIDO2_NEW_PIN", "654321")
	t.Setenv("FIDO2_PIN", "654321")
	if _, _, err := runFIDO2(t, "", "access", "set-pin"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runFIDO2(t, "", "access", "set-min-length", "6", "--rp-id", "ssh:", "--complexity"); err != nil {
		t.Fatalf("set-min-length --rp-id --complexity: %v", err)
	}
	if rpids := auth.MinPINLenRPIDs(); len(rpids) != 1 || rpids[0] != "ssh:" {
		t.Fatalf("MinPINLenRPIDs = %v, want [ssh:]", rpids)
	}

	tmpDir := t.TempDir()
	attCertPath := filepath.Join(tmpDir, "att.pem")
	chalHex := strings.Repeat("11", 32)
	regOut, _, err := runFIDO2(t, "", "register",
		"--rp", "ssh:",
		"--user", "ops",
		"--algorithm", "eddsa",
		"--cred-protect", "3",
		"--large-blob-key",
		"--cred-blob", "git-signing-v1",
		"--min-pin-length",
		"--verify",
		"--attestation-cert", attCertPath,
		"--challenge", chalHex,
	)
	if err != nil {
		t.Fatalf("register --verify --attestation-cert: %v", err)
	}
	for _, want := range []string{"verified (basic)", "CredProtect", "userVerificationRequired", "CredBlob stored", "Min PIN length"} {
		if !strings.Contains(regOut, want) {
			t.Fatalf("register output missing %q:\n%s", want, regOut)
		}
	}
	certPEM, err := os.ReadFile(attCertPath)
	if err != nil || !strings.Contains(string(certPEM), "BEGIN CERTIFICATE") {
		t.Fatalf("attestation cert PEM missing: (%q, %v)", certPEM, err)
	}
	sshCredID := fieldValue(regOut, "Credential ID")

	// 4. credentials show --ssh emits valid sk-ssh-ed25519@openssh.com key, --pem emits PKIX PEM.
	sshPub, _, err := runFIDO2(t, "", "credentials", "show", sshCredID[:8], "--ssh")
	if err != nil || !strings.HasPrefix(sshPub, "sk-ssh-ed25519@openssh.com ") || !strings.Contains(sshPub, "ssh:/ops") {
		t.Fatalf("credentials show --ssh = (%q, %v)", sshPub, err)
	}
	pubPEMPath := filepath.Join(tmpDir, "ssh_ed25519.pem")
	pemOut, _, err := runFIDO2(t, "", "credentials", "show", sshCredID[:8], "--pem")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(pubPEMPath, []byte(pemOut), 0o600)

	// 5. assert --get-cred-blob --verify <PEM> cryptographically verifies the assertion signature!
	assertOut, _, err := runFIDO2(t, "", "assert", "--rp", "ssh:", "--allow", sshCredID, "--get-cred-blob", "--verify", pubPEMPath)
	if err != nil || !strings.Contains(assertOut, "ok") || !strings.Contains(assertOut, "6769742d7369676e696e672d7631") {
		t.Fatalf("assert --verify --get-cred-blob = (%q, %v)", assertOut, err)
	}

	// 6. Per-credential encrypted blobs set/get/delete via --cred <PREFIX> (auto largeBlobKey)!
	secretFile := filepath.Join(tmpDir, "secret.txt")
	if _, _, err := runFIDO2(t, "top-secret-encrypted-note", "blobs", "set", "-", "--cred", sshCredID[:8]); err != nil {
		t.Fatalf("blobs set --cred: %v", err)
	}
	if _, _, err := runFIDO2(t, "", "blobs", "get", "--cred", sshCredID[:8], "--ppuat", ppuatHex, "-o", secretFile); err != nil {
		t.Fatalf("blobs get --cred: %v", err)
	}
	gotSecret, _ := os.ReadFile(secretFile)
	if string(gotSecret) != "top-secret-encrypted-note" {
		t.Fatalf("blobs get = %q, want top-secret-encrypted-note", gotSecret)
	}
	if _, _, err := runFIDO2(t, "", "blobs", "delete", "--cred", sshCredID[:8], "--force"); err != nil {
		t.Fatalf("blobs delete --cred: %v", err)
	}
}
