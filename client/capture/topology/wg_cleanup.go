package topology

import (
	"fmt"
	"strings"
	"time"
)

// A down interface is not proof of ownership. Pin the OS identity before
// inspecting PnP; never follow the alias onto a new interface.
func DownWG(rows []Adapter, name string) (Adapter, error) {
	var found Adapter
	for _, a := range rows {
		if !strings.EqualFold(a.Name, name) {
			continue
		}
		if found.Index != 0 || a.Name != name || a.Index == 0 || a.Guid == "" || a.Up || a.Physical {
			return Adapter{}, fmt.Errorf("refusing ambiguous, physical, active or unidentified %s (ifIndex=%d up=%t)", name, a.Index, a.Up)
		}
		found = a
	}
	return found, nil
}

func CheckWGDevice(a Adapter, d PnPDevice, netID string) error {
	if a.Up || a.Physical || a.Index == 0 || a.Guid == "" || !strings.EqualFold(netID, a.Guid) || !IsSWDWintunInstanceID(d.InstanceID) || d.WintunName != a.Name || d.Description != "InterconnWG Tunnel" {
		return fmt.Errorf("not a verified InterconnWG device: %s ifIndex=%d instance=%q WintunName=%q description=%q; check the owning VPN", a.Name, a.Index, d.InstanceID, d.WintunName, d.Description)
	}
	return nil
}

// PnP completion and IP Helper inventory convergence are asynchronous.
// Observe only after the single removal attempt, including a concurrent close.
func AwaitWGRemoval(target Adapter, read func() ([]Adapter, error), delay func(time.Duration)) error {
	for attempt := 0; attempt <= 20; attempt++ {
		if attempt > 0 {
			delay(150 * time.Millisecond)
		}
		rows, err := read()
		if err != nil {
			return fmt.Errorf("checking %s removal: %w", target.Name, err)
		}
		a, err := DownWG(rows, target.Name)
		if err != nil {
			return err
		}
		if a.Index == 0 {
			return nil
		}
		if a.Index != target.Index || !strings.EqualFold(a.Guid, target.Guid) {
			return fmt.Errorf("%s replaced during removal; new ifIndex=%d left untouched", a.Name, a.Index)
		}
	}
	return fmt.Errorf("%s ifIndex=%d GUID=%s still present after 3s; retry Start after Windows finishes device removal", target.Name, target.Index, target.Guid)
}
