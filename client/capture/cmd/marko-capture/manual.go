//go:build with_gvisor

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode"
)

// Manual maintenance is separate from ownership, startup and automatic recovery.
// No target, PID, command or device path is ever deserialized from a GUI request.
type manualTarget struct {
	Kind     string
	Name     string
	Path     string
	PID      uint32
	Created  uint64
	Instance string
	Service  string
	GUID     string
	Node     uint32
	Index    uint32
	LUID     uint64
	Oper     uint32
	Present  bool
	Started  bool
	Problem  bool
}

func engineImage(name string) bool {
	return strings.EqualFold(name, "sing-box.exe") || strings.EqualFold(name, "marko-capture.exe") || strings.EqualFold(name, "wireguard.exe")
}

func manualDriver(instance, service string) bool {
	parts := strings.Split(instance, "\\")
	return len(parts) == 3 && strings.EqualFold(parts[0], "SWD") && parts[2] != "" &&
		strings.EqualFold(parts[1], service) && (strings.EqualFold(service, "Wintun") || strings.EqualFold(service, "WireGuard"))
}

func (t manualTarget) valid() bool {
	switch t.Kind {
	case "process":
		return t.PID > 4 && t.Created != 0 && engineImage(t.Name) && strings.Contains(t.Path, "\\") &&
			strings.EqualFold(t.Path[strings.LastIndex(t.Path, "\\")+1:], t.Name) && t.Instance == ""
	case "adapter":
		return t.PID == 0 && t.Name != "" && t.GUID != "" && t.Node != 0 && manualDriver(t.Instance, t.Service)
	}
	return false
}

// A fingerprint identifies one observed snapshot; it is NOT authorization.
func (t manualTarget) fingerprint() string {
	b, _ := json.Marshal(t)
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

func safeLabel(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) {
			return '?'
		}
		return r
	}, s)
}

func (t manualTarget) label() string {
	if t.Kind == "process" {
		return fmt.Sprintf("%s • PID %d • %s", safeLabel(t.Name), t.PID, safeLabel(t.Path))
	}
	state := "no interface"
	if t.Index != 0 {
		state = fmt.Sprintf("ifIndex %d, oper=%d", t.Index, t.Oper)
		if t.Oper == 1 {
			state += ", UP"
		} else if t.Oper == 2 {
			state += ", down"
		}
	}
	return fmt.Sprintf("%s • %s • %s • present=%t, started=%t • %s", safeLabel(t.Name), state, t.GUID, t.Present, t.Started, safeLabel(t.Instance))
}

type manualInventory struct {
	Targets []manualTarget
	Notes   []string
}

// A broken network inventory must not disable manual process maintenance
// or vice versa. Discard the entire partial result of a failed enumeration.
func independentScans(engines, tunnels func(*manualInventory) error) (manualInventory, error) {
	var all manualInventory
	var failures []error
	for _, scan := range []func(*manualInventory) error{engines, tunnels} {
		var part manualInventory
		if err := scan(&part); err != nil {
			failures = append(failures, err)
			all.Notes = append(all.Notes, safeLabel(err.Error()))
			continue
		}
		all.Targets = append(all.Targets, part.Targets...)
		all.Notes = append(all.Notes, part.Notes...)
	}
	if len(failures) == 2 {
		return manualInventory{}, errors.Join(failures...)
	}
	return all, nil
}

func (i manualInventory) report() map[string]any {
	items := []map[string]string{}
	for _, t := range i.Targets {
		if t.valid() {
			items = append(items, map[string]string{"kind": t.Kind, "label": t.label(), "token": t.fingerprint()})
		}
	}
	return map[string]any{"targets": items, "notes": i.Notes}
}

var (
	errStale    = errors.New("target has changed or is no longer uniquely identifiable")
	errCanceled = errors.New("canceled")
	errReboot   = errors.New("Windows requested a reboot")
	errPending  = errors.New("operation requested, removal not yet verified")
)

func resolveManual(i manualInventory, token string) (manualTarget, error) {
	var found manualTarget
	count := 0
	for _, t := range i.Targets {
		if t.valid() && t.fingerprint() == token {
			found = t
			count++
		}
	}
	if count != 1 {
		return manualTarget{}, errStale
	}
	for _, t := range i.Targets {
		if t == found {
			continue
		}
		if found.Kind == "process" && t.PID == found.PID ||
			found.Kind == "adapter" && (strings.EqualFold(t.GUID, found.GUID) || strings.EqualFold(t.Instance, found.Instance)) {
			return manualTarget{}, errStale
		}
	}
	return found, nil
}

// Inspected -> matched -> explicitly confirmed -> re-matched -> one apply.
// The OS backend also checks the actual handle immediately before use.
func runManual(token string, scan func() (manualInventory, error), confirm func(manualTarget) bool, apply func(manualTarget) error) error {
	if len(token) != 64 {
		return errStale
	}
	if _, err := hex.DecodeString(token); err != nil {
		return errStale
	}
	i, err := scan()
	if err != nil {
		return err
	}
	target, err := resolveManual(i, token)
	if err != nil {
		return err
	}
	if !confirm(target) {
		return errCanceled
	}
	i, err = scan()
	if err != nil {
		return err
	}
	now, err := resolveManual(i, token)
	if err != nil || now != target {
		return errStale
	}
	return apply(target)
}
