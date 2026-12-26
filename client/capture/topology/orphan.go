package topology

import (
	"errors"
	"fmt"
	"strings"
)

// CRNoSuchDevNode is Windows cfgmgr32 CR_NO_SUCH_DEVNODE (0x0000000D),
// reported for disconnected / non-present SWD\WINTUN PnP device instances.
const CRNoSuchDevNode uint32 = 0x0000000D

// PnPDevice represents read-only Windows SetupAPI + Configuration Manager
// evidence for a Net-class SWD\WINTUN\* PnP device instance.
type PnPDevice struct {
	NameError        error  `json:"-"`
	DescriptionError error  `json:"-"`
	InstanceID       string `json:"instance_id"`
	WintunName       string `json:"wintun_name"`
	Description      string `json:"description"`
	Present          bool   `json:"present"`
	Started          bool   `json:"started"`
	Problem          bool   `json:"problem"`
	DevNodeError     uint32 `json:"devnode_error,omitempty"`
}

// OrphanCheck bundles topology, process, ownership, and post-UAC pinning inputs
// required before an orphaned InterconnForward/MarkoForward TUN device may be removed.
type OrphanCheck struct {
	TargetName         string
	ExpectedInstanceID string
	OwnedRecordAdapter string
	HasActiveCapture   bool
	TopologyAdapterUp  bool
	InTopologyStale    bool
}

// OrphanError carries a machine-readable refusal code alongside a clear message.
type OrphanError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *OrphanError) Error() string {
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// IsOwnedCaptureAdapterName strictly validates Interconn-<32hex> or Marko-<32hex>.
// It never matches wg0, tun0, or arbitrary Interconn-* prefixes.
func IsOwnedCaptureAdapterName(name string) bool {
	var rest string
	switch {
	case strings.HasPrefix(name, "Interconn-"):
		rest = strings.TrimPrefix(name, "Interconn-")
	case strings.HasPrefix(name, "Marko-"):
		rest = strings.TrimPrefix(name, "Marko-")
	default:
		return false
	}
	if len(rest) != 32 {
		return false
	}
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// ExpectedCaptureDescription returns the exact Wintun PnP DeviceDesc created by this product.
func ExpectedCaptureDescription(adapterName string) (string, bool) {
	if !IsOwnedCaptureAdapterName(adapterName) {
		return "", false
	}
	if strings.HasPrefix(adapterName, "Interconn-") {
		return "InterconnForward Tunnel", true
	}
	if strings.HasPrefix(adapterName, "Marko-") {
		return "MarkoForward Tunnel", true
	}
	return "", false
}

// IsSWDWintunInstanceID validates that a PnP instance ID belongs to SWD\WINTUN\.
func IsSWDWintunInstanceID(instanceID string) bool {
	upper := strings.ToUpper(strings.TrimSpace(instanceID))
	return strings.HasPrefix(upper, `SWD\WINTUN\`) && len(upper) > len(`SWD\WINTUN\`)
}

// SelectOrphanForRemoval enforces all safety invariants for identifying a unique,
// disconnected, product-owned Wintun capture PnP device safe for single-device uninstall.
func SelectOrphanForRemoval(devices []PnPDevice, check OrphanCheck) (PnPDevice, error) {
	expectedDesc, ok := ExpectedCaptureDescription(check.TargetName)
	if !ok {
		return PnPDevice{}, &OrphanError{
			Code:    "invalid_target_name",
			Message: fmt.Sprintf("refusing non-owned capture adapter name %q", check.TargetName),
		}
	}
	if !check.InTopologyStale {
		return PnPDevice{}, &OrphanError{
			Code:    "not_in_stale",
			Message: fmt.Sprintf("adapter %q is not present in startup stale inventory; refusing deletion", check.TargetName),
		}
	}
	if check.HasActiveCapture {
		return PnPDevice{}, &OrphanError{
			Code:    "active_capture",
			Message: fmt.Sprintf("an active marko-capture.exe process is running; refusing to remove %q", check.TargetName),
		}
	}
	if check.OwnedRecordAdapter != "" && check.OwnedRecordAdapter != check.TargetName {
		return PnPDevice{}, &OrphanError{
			Code:    "ownership_mismatch",
			Message: fmt.Sprintf("trusted runtime-state.json records adapter %q, not %q; refusing deletion", check.OwnedRecordAdapter, check.TargetName),
		}
	}

	// Prefer the pinned instance for diagnostics only. Never authorize
	// removal by GUID without the existing product and name checks.
	pinned := check.ExpectedInstanceID
	if guid, err := SharedGUID(check.TargetName); err == nil && pinned == "" && check.OwnedRecordAdapter == check.TargetName {
		pinned = `SWD\WINTUN\` + guid
	}
	var unreadable error
	var (
		matches           []PnPDevice
		nonProductMatches []string
		startedMatches    []string
	)
	for _, d := range devices {
		if !IsSWDWintunInstanceID(d.InstanceID) {
			continue
		}
		if d.NameError != nil {
			unreadable = &OrphanError{Code: "name_unreadable", Message: fmt.Sprintf("incomplete PnP inventory: DEVPKEY_Wintun_Name: %v", d.NameError)}
			if strings.EqualFold(d.InstanceID, pinned) {
				return PnPDevice{}, &OrphanError{Code: "name_unreadable", Message: fmt.Sprintf("cannot verify DEVPKEY_Wintun_Name on %s: %v", pinned, d.NameError)}
			}
			continue
		}
		if d.WintunName != check.TargetName {
			if strings.EqualFold(d.InstanceID, pinned) {
				return PnPDevice{}, &OrphanError{Code: "identity_changed", Message: fmt.Sprintf("DEVPKEY_Wintun_Name mismatch on %s; refusing deletion", pinned)}
			}
			continue
		}
		if d.DescriptionError != nil {
			return PnPDevice{}, &OrphanError{Code: "description_unreadable", Message: fmt.Sprintf("cannot verify description for %s: %v", d.InstanceID, d.DescriptionError)}
		}
		if strings.TrimSpace(d.Description) != expectedDesc {
			nonProductMatches = append(nonProductMatches, fmt.Sprintf("%s (desc=%q)", d.InstanceID, d.Description))
			continue
		}
		if d.DevNodeError != 0 && d.DevNodeError != CRNoSuchDevNode {
			return PnPDevice{}, &OrphanError{Code: "devnode_unknown", Message: fmt.Sprintf("cannot verify PnP status for %s (CONFIGRET %#x)", d.InstanceID, d.DevNodeError)}
		}
		// The shared helper reserves this name across the entire device lifetime.
		// Only a journaled, demonstrably unhealthy devnode can override stale
		// Up/Started observations; never treat query failure as proof of death.
		damaged := check.OwnedRecordAdapter == check.TargetName && (d.Problem || d.DevNodeError == CRNoSuchDevNode)
		if check.TopologyAdapterUp && !damaged {
			return PnPDevice{}, &OrphanError{Code: "adapter_up", Message: fmt.Sprintf("adapter %q is still Up; ownership or PnP failure not established", check.TargetName)}
		}
		if d.Started && !damaged {
			startedMatches = append(startedMatches, d.InstanceID)
			continue
		}
		matches = append(matches, d)
	}

	if len(startedMatches) > 0 {
		return PnPDevice{}, &OrphanError{
			Code:    "device_started",
			Message: fmt.Sprintf("matching PnP device %s for %q is currently started/connected; refusing deletion", strings.Join(startedMatches, ", "), check.TargetName),
		}
	}
	if len(matches) == 0 {
		if len(nonProductMatches) > 0 {
			return PnPDevice{}, &OrphanError{
				Code:    "non_product_device",
				Message: fmt.Sprintf("device(s) matching %q do not have product description %q: %s; refusing deletion", check.TargetName, expectedDesc, strings.Join(nonProductMatches, ", ")),
			}
		}
		if unreadable != nil {
			return PnPDevice{}, unreadable
		}
		return PnPDevice{}, &OrphanError{
			Code:    "zero_match",
			Message: fmt.Sprintf("no disconnected SWD\\WINTUN PnP device matched DEVPKEY_Wintun_Name=%q (%s)", check.TargetName, expectedDesc),
		}
	}
	if len(matches) > 1 || len(nonProductMatches) > 0 {
		ids := make([]string, 0, len(matches))
		for _, m := range matches {
			ids = append(ids, m.InstanceID)
		}
		return PnPDevice{}, &OrphanError{
			Code:    "ambiguous_match",
			Message: fmt.Sprintf("expected exactly 1 PnP device for %q, found %d (%s); refusing deletion", check.TargetName, len(matches), strings.Join(ids, ", ")),
		}
	}

	selected := matches[0]
	if check.ExpectedInstanceID != "" && !strings.EqualFold(strings.TrimSpace(selected.InstanceID), strings.TrimSpace(check.ExpectedInstanceID)) {
		return PnPDevice{}, &OrphanError{
			Code:    "identity_changed",
			Message: fmt.Sprintf("PnP device identity changed after elevation for %q (expected %s, got %s); refusing deletion", check.TargetName, check.ExpectedInstanceID, selected.InstanceID),
		}
	}
	return selected, nil
}

// OrphanErrorCode extracts the structured refusal code if err is an *OrphanError.
func OrphanErrorCode(err error) string {
	var oe *OrphanError
	if errors.As(err, &oe) {
		return oe.Code
	}
	return ""
}
