package topology

import (
	"errors"
	"strings"
	"testing"
)

const (
	validInterconnName = "Interconn-9425bbf9d7cdceace9f8f6fba561e9ca"
	validInterconnID   = `SWD\WINTUN\{2D896F41-6B22-484F-BD7B-DDB3C5363316}`
	validMarkoName     = "Marko-0123456789abcdef0123456789abcdef"
	validMarkoID       = `SWD\WINTUN\{11111111-2222-3333-4444-555555555555}`
	wg0ID              = `SWD\WINTUN\{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}`
)

func TestSelectOrphanForRemovalDisconnectedInterconnWithLiveWG0(t *testing.T) {
	devices := []PnPDevice{
		{
			InstanceID:  wg0ID,
			WintunName:  "wg0",
			Description: "WireGuard Tunnel",
			Present:     true,
			Started:     true,
		},
		{
			InstanceID:   validInterconnID,
			WintunName:   validInterconnName,
			Description:  "InterconnForward Tunnel",
			Present:      false,
			Started:      false,
			DevNodeError: CRNoSuchDevNode,
		},
	}

	got, err := SelectOrphanForRemoval(devices, OrphanCheck{
		TargetName:      validInterconnName,
		InTopologyStale: true,
	})
	if err != nil {
		t.Fatalf("expected unique orphan match, got error: %v", err)
	}
	if got.InstanceID != validInterconnID {
		t.Fatalf("selected wrong instance ID: got %q want %q", got.InstanceID, validInterconnID)
	}

	// Post-UAC re-verification with exact matching InstanceID succeeds.
	got2, err := SelectOrphanForRemoval(devices, OrphanCheck{
		TargetName:         validInterconnName,
		ExpectedInstanceID: validInterconnID,
		OwnedRecordAdapter: validInterconnName,
		InTopologyStale:    true,
	})
	if err != nil || got2.InstanceID != validInterconnID {
		t.Fatalf("post-UAC exact match failed: got=%+v err=%v", got2, err)
	}
}

func TestSelectOrphanForRemovalProtectsWG0AndNonProductWintun(t *testing.T) {
	// wg0 must always be refused by target name validation.
	if _, err := SelectOrphanForRemoval([]PnPDevice{
		{InstanceID: wg0ID, WintunName: "wg0", Description: "WireGuard Tunnel", Present: false, Started: false},
	}, OrphanCheck{TargetName: "wg0", InTopologyStale: true}); OrphanErrorCode(err) != "invalid_target_name" {
		t.Fatalf("expected invalid_target_name for wg0, got %v", err)
	}

	// Prefix-only Interconn-* (not 32 hex chars) must be refused.
	if _, err := SelectOrphanForRemoval(nil, OrphanCheck{
		TargetName:      "Interconn-short",
		InTopologyStale: true,
	}); OrphanErrorCode(err) != "invalid_target_name" {
		t.Fatalf("expected invalid_target_name for short prefix, got %v", err)
	}

	// Even if a foreign Wintun adapter carries an Interconn-<32hex> name,
	// a non-product DeviceDesc must be rejected.
	for _, foreignDesc := range []string{"WireGuard Tunnel", "Wintun Userspace Tunnel", "Clash Tunnel", "MarkoForward Tunnel", ""} {
		_, err := SelectOrphanForRemoval([]PnPDevice{
			{
				InstanceID:  validInterconnID,
				WintunName:  validInterconnName,
				Description: foreignDesc,
				Present:     false,
				Started:     false,
			},
		}, OrphanCheck{TargetName: validInterconnName, InTopologyStale: true})
		if OrphanErrorCode(err) != "non_product_device" {
			t.Fatalf("desc=%q: expected non_product_device, got %v", foreignDesc, err)
		}
	}

	// Legacy Marko-<32hex> matches MarkoForward Tunnel.
	got, err := SelectOrphanForRemoval([]PnPDevice{
		{
			InstanceID:  validMarkoID,
			WintunName:  validMarkoName,
			Description: "MarkoForward Tunnel",
			Present:     false,
			Started:     false,
		},
	}, OrphanCheck{TargetName: validMarkoName, InTopologyStale: true})
	if err != nil || got.InstanceID != validMarkoID {
		t.Fatalf("expected MarkoForward match, got=%+v err=%v", got, err)
	}
}

func TestSelectOrphanForRemovalSafetyMatrix(t *testing.T) {
	orphan := PnPDevice{
		InstanceID:   validInterconnID,
		WintunName:   validInterconnName,
		Description:  "InterconnForward Tunnel",
		Present:      false,
		Started:      false,
		DevNodeError: CRNoSuchDevNode,
	}

	// 1. Zero match
	if _, err := SelectOrphanForRemoval(nil, OrphanCheck{
		TargetName:      validInterconnName,
		InTopologyStale: true,
	}); OrphanErrorCode(err) != "zero_match" {
		t.Fatalf("expected zero_match, got %v", err)
	}

	// 2. Non-SWD\WINTUN instance ignored -> zero match
	nonWintun := orphan
	nonWintun.InstanceID = `ROOT\NET\0001`
	if _, err := SelectOrphanForRemoval([]PnPDevice{nonWintun}, OrphanCheck{
		TargetName:      validInterconnName,
		InTopologyStale: true,
	}); OrphanErrorCode(err) != "zero_match" {
		t.Fatalf("expected zero_match for non-SWD\\WINTUN device, got %v", err)
	}

	// 3. Multiple matches -> ambiguous_match
	dup := orphan
	dup.InstanceID = `SWD\WINTUN\{99999999-8888-7777-6666-555555555555}`
	if _, err := SelectOrphanForRemoval([]PnPDevice{orphan, dup}, OrphanCheck{
		TargetName:      validInterconnName,
		InTopologyStale: true,
	}); OrphanErrorCode(err) != "ambiguous_match" {
		t.Fatalf("expected ambiguous_match, got %v", err)
	}

	// 4. Active capture process running
	if _, err := SelectOrphanForRemoval([]PnPDevice{orphan}, OrphanCheck{
		TargetName:       validInterconnName,
		HasActiveCapture: true,
		InTopologyStale:  true,
	}); OrphanErrorCode(err) != "active_capture" {
		t.Fatalf("expected active_capture, got %v", err)
	}

	// 5. Adapter currently Up in topology
	if _, err := SelectOrphanForRemoval([]PnPDevice{orphan}, OrphanCheck{
		TargetName:        validInterconnName,
		TopologyAdapterUp: true,
		InTopologyStale:   true,
	}); OrphanErrorCode(err) != "adapter_up" {
		t.Fatalf("expected adapter_up, got %v", err)
	}

	// 6. PnP device currently started/connected
	started := orphan
	started.Present = true
	started.Started = true
	started.DevNodeError = 0
	if _, err := SelectOrphanForRemoval([]PnPDevice{started}, OrphanCheck{
		TargetName:      validInterconnName,
		InTopologyStale: true,
	}); OrphanErrorCode(err) != "device_started" {
		t.Fatalf("expected device_started, got %v", err)
	}

	// 7. Identity changed after UAC elevation
	if _, err := SelectOrphanForRemoval([]PnPDevice{orphan}, OrphanCheck{
		TargetName:         validInterconnName,
		ExpectedInstanceID: `SWD\WINTUN\{00000000-0000-0000-0000-000000000000}`,
		InTopologyStale:    true,
	}); OrphanErrorCode(err) != "identity_changed" {
		t.Fatalf("expected identity_changed, got %v", err)
	}

	// 8. Trusted runtime-state.json records a different adapter
	if _, err := SelectOrphanForRemoval([]PnPDevice{orphan}, OrphanCheck{
		TargetName:         validInterconnName,
		OwnedRecordAdapter: "Interconn-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		InTopologyStale:    true,
	}); OrphanErrorCode(err) != "ownership_mismatch" {
		t.Fatalf("expected ownership_mismatch, got %v", err)
	}

	// 9. Not in startup stale inventory
	if _, err := SelectOrphanForRemoval([]PnPDevice{orphan}, OrphanCheck{
		TargetName:      validInterconnName,
		InTopologyStale: false,
	}); OrphanErrorCode(err) != "not_in_stale" {
		t.Fatalf("expected not_in_stale, got %v", err)
	}
}

func TestJournaledBrokenSharedDeviceAndNegativeControls(t *testing.T) {
	name := "Interconn-0123456789abcdef0123456789abcdef"
	d := PnPDevice{InstanceID: `SWD\WINTUN\{11111111-2222-3333-4444-555555555555}`, WintunName: name, Description: "InterconnForward Tunnel", Started: true, Present: true, Problem: true}
	c := OrphanCheck{TargetName: name, OwnedRecordAdapter: name, ExpectedInstanceID: d.InstanceID, InTopologyStale: true, TopologyAdapterUp: true}
	if _, err := SelectOrphanForRemoval([]PnPDevice{d}, c); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*PnPDevice, *OrphanCheck){
		func(d *PnPDevice, c *OrphanCheck) { d.Problem = false },
		func(d *PnPDevice, c *OrphanCheck) { d.DevNodeError = 5 },
		func(d *PnPDevice, c *OrphanCheck) { c.HasActiveCapture = true },
		func(d *PnPDevice, c *OrphanCheck) { c.OwnedRecordAdapter = "" },
		func(d *PnPDevice, c *OrphanCheck) { c.ExpectedInstanceID += "X" },
		func(d *PnPDevice, c *OrphanCheck) { d.Description = "WireGuard Tunnel" },
	} {
		x, y := d, c
		change(&x, &y)
		if _, err := SelectOrphanForRemoval([]PnPDevice{x}, y); err == nil {
			t.Fatalf("unsafe target accepted: %+v %+v", x, y)
		}
	}
}

func TestOrphanReadErrorsAreNotAbsenceOrPermissionToDelete(t *testing.T) {
	check := OrphanCheck{TargetName: validInterconnName, InTopologyStale: true, OwnedRecordAdapter: validInterconnName}
	const pinned = `SWD\WINTUN\{9425BBF9-D7CD-CEAC-E9F8-F6FBA561E9CA}`
	good := PnPDevice{InstanceID: pinned, WintunName: validInterconnName, Description: "InterconnForward Tunnel"}
	denied := errors.New("Access denied (5)")
	for _, test := range []struct {
		device PnPDevice
		code   string
	}{
		{PnPDevice{InstanceID: pinned, NameError: denied}, "name_unreadable"},
		{PnPDevice{InstanceID: wg0ID, NameError: denied}, "name_unreadable"},
		{PnPDevice{InstanceID: pinned, WintunName: "different"}, "identity_changed"},
		{PnPDevice{InstanceID: pinned, WintunName: validInterconnName, DescriptionError: denied}, "description_unreadable"},
	} {
		_, err := SelectOrphanForRemoval([]PnPDevice{test.device}, check)
		if OrphanErrorCode(err) != test.code || (test.code != "identity_changed" && !strings.Contains(err.Error(), denied.Error())) {
			t.Fatalf("expected %s with reason, got %v", test.code, err)
		}
	}
	if _, err := SelectOrphanForRemoval([]PnPDevice{{InstanceID: wg0ID, NameError: denied}, good}, check); err != nil {
		t.Fatalf("unrelated Wintun blocked verified device: %v", err)
	}
}
