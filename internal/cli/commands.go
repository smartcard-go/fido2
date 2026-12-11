package cli

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/smartcard-go/clikit/sheet"
	"github.com/smartcard-go/ctap"
	"github.com/smartcard-go/fido2/fidocmd"
	"github.com/smartcard-go/hid"
	"github.com/spf13/cobra"
)

func (a *App) listCmd() *cobra.Command {
	return &cobra.Command{
		Use:     "list",
		Aliases: []string{"ls", "devices"},
		Short:   "list attached FIDO/CTAP authenticators over USB HID and NFC/CCID",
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

func (a *App) resetReinsert(ctx context.Context) (bool, error) {
	beforeDevs, discoverErr := hid.EnumerateFIDO()
	if discoverErr != nil || len(beforeDevs) == 0 {
		return false, nil
	}
	newPath, err := waitForFIDOReinsert(ctx, beforeDevs, a.Err)
	if err != nil {
		return true, err
	}
	return true, a.resetReinsertedHID(ctx, newPath)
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
		dev, err := hid.Open(path)
		if err == nil {
			var hidTr *ctap.HIDTransport
			hidTr, err = ctap.OpenHID(ctx, dev, hidOpt)
			if err != nil {
				_ = dev.Close()
			} else {
				var tr ctap.Transport = hidTr
				if a.Trace && a.Err != nil {
					tr = fidocmd.TraceTransport(tr, a.Err)
				}
				c := ctap.New(tr)
				err = c.Reset(ctx)
				_ = c.Close()
			}
		}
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
