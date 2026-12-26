//go:build with_gvisor

package main

import (
	"errors"
	"strings"
	"testing"
)

func manualFixtures() (manualTarget, manualTarget) {
	p := manualTarget{Kind: "process", Name: "sing-box.exe", Path: "D:\\Other VPN\\sing-box.exe", PID: 57160, Created: 12345}
	a := manualTarget{Kind: "adapter", Name: "wg0", Instance: "SWD\\Wintun\\{abc}", Service: "wintun", GUID: "{unique}", Node: 11, Index: 73, LUID: 23, Oper: 1, Present: true, Started: true}
	return p, a
}

func TestManualConfirmAndApplyOnce(t *testing.T) {
	p, a := manualFixtures()
	ghost := a
	ghost.Present, ghost.Started, ghost.Index, ghost.Oper, ghost.LUID = false, false, 0, 0, 0
	nt := a
	nt.Instance, nt.Service = "SWD\\WireGuard\\{old}", "WireGuard"
	for _, want := range []manualTarget{p, a, ghost, nt} {
		steps := ""
		scan := func() (manualInventory, error) {
			steps += "s"
			return manualInventory{Targets: []manualTarget{want}}, nil
		}
		err := runManual(want.fingerprint(), scan, func(x manualTarget) bool {
			if x != want {
				t.Fatal("wrong prompt")
			}
			steps += "c"
			return true
		}, func(x manualTarget) error {
			if x != want {
				t.Fatal("wrong execution")
			}
			steps += "a"
			return errPending
		})
		if steps != "scsa" || err != errPending {
			t.Fatalf("%s %v", steps, err)
		}
	}
}

func TestManualCannotFollowReplacements(t *testing.T) {
	p, a := manualFixtures()
	for _, change := range []struct {
		target manualTarget
		alter  func(*manualTarget)
	}{
		{p, func(x *manualTarget) { x.Created++ }},
		{p, func(x *manualTarget) { x.Path = "D:\\another\\sing-box.exe" }},
		{a, func(x *manualTarget) { x.Instance += "2" }},
		{a, func(x *manualTarget) { x.Node++ }},
		{a, func(x *manualTarget) { x.GUID += "2" }},
		{a, func(x *manualTarget) { x.Oper = 2 }},
		{a, func(x *manualTarget) { x.LUID++ }},
		{a, func(x *manualTarget) { x.Name = "renamed" }},
		{a, func(x *manualTarget) { x.Present = false }},
	} {
		now := change.target
		scan := func() (manualInventory, error) { return manualInventory{Targets: []manualTarget{now}}, nil }
		err := runManual(now.fingerprint(), scan, func(manualTarget) bool { change.alter(&now); return true },
			func(manualTarget) error { t.Fatal("followed replacement"); return nil })
		if err != errStale {
			t.Fatalf("expected stale, got %v", err)
		}
	}
}

func TestManualCancelMalformedDuplicateAndQueryFailure(t *testing.T) {
	p, a := manualFixtures()
	other := a
	other.Instance += "2"
	noApply := func(manualTarget) error { t.Fatal("unexpected action"); return nil }
	noConfirm := func(manualTarget) bool { t.Fatal("unexpected prompt"); return false }
	for _, targets := range [][]manualTarget{nil, {p}, {a, a}, {a, other}} {
		err := runManual(a.fingerprint(), func() (manualInventory, error) { return manualInventory{Targets: targets}, nil }, noConfirm, noApply)
		if err != errStale {
			t.Fatal(err)
		}
	}
	for _, token := range []string{"", "73", "--other", strings.Repeat("g", 64)} {
		err := runManual(token, func() (manualInventory, error) { t.Fatal("invalid token queried"); return manualInventory{}, nil }, noConfirm, noApply)
		if err != errStale {
			t.Fatal(err)
		}
	}
	calls := 0
	failure := errors.New("read failed")
	scan := func() (manualInventory, error) {
		calls++
		if calls > 1 {
			return manualInventory{}, failure
		}
		return manualInventory{Targets: []manualTarget{p}}, nil
	}
	if err := runManual(p.fingerprint(), scan, func(manualTarget) bool { return false }, noApply); err != errCanceled || calls != 1 {
		t.Fatal(err)
	}
	calls = 0
	if err := runManual(p.fingerprint(), scan, func(manualTarget) bool { return true }, noApply); err != failure {
		t.Fatal(err)
	}
}

func TestManualTargetsAreNotAliasesOrArbitraryExecutables(t *testing.T) {
	p, a := manualFixtures()
	for _, id := range []string{"", "wg0", "PCI\\Wintun\\fake", "SWD\\WintunX\\fake", "SWD\\WireGuard\\fake", "SWD\\Wintun\\", "SWD\\Wintun\\a\\b"} {
		a.Instance = id
		if a.valid() {
			t.Fatal(id)
		}
	}
	for _, name := range []string{"explorer.exe", "interconn-client.exe", "sing-box.exe.bak", "other.exe"} {
		p.Name = name
		p.Path = "C:\\" + name
		if p.valid() {
			t.Fatal(name)
		}
	}
	if !engineImage("MARKO-CAPTURE.EXE") || !engineImage("WireGuard.exe") {
		t.Fatal("known engine")
	}
	if safeLabel("wg0\n\u202e?") != "wg0???" {
		t.Fatal("spoofed label")
	}
}

func TestManualFailedScanCannotLeakPartialTargets(t *testing.T) {
	p, a := manualFixtures()
	fail := func(i *manualInventory) error {
		i.Targets = append(i.Targets, a)
		return errors.New("device lookup failed")
	}
	pass := func(i *manualInventory) error { i.Targets = append(i.Targets, p); return nil }
	i, err := independentScans(pass, fail)
	if err != nil || len(i.Targets) != 1 || i.Targets[0] != p || len(i.Notes) != 1 {
		t.Fatal(i, err)
	}
	if _, err = resolveManual(i, a.fingerprint()); err != errStale {
		t.Fatal("partial device survived")
	}
	if _, err = independentScans(fail, fail); err == nil {
		t.Fatal("failed queries reported as empty")
	}
}
