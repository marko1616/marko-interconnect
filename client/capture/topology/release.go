package topology

import (
	"fmt"
	"strings"
)

// SharedGUID is the requested Windows device identity, not proof of ownership.
func SharedGUID(name string) (string, error) {
	if !IsOwnedCaptureAdapterName(name) || !strings.HasPrefix(name, "Interconn-") {
		return "", fmt.Errorf("invalid shared adapter name")
	}
	h := strings.TrimPrefix(name, "Interconn-")
	return fmt.Sprintf("{%s-%s-%s-%s-%s}", h[:8], h[8:12], h[12:16], h[16:20], h[20:]), nil
}

// A renamed interface and a replacement with the original alias both block
// reuse. Neither authorizes uninstall. Only a successful inventory is evidence.
func CheckRelease(name string, rows []Adapter, devices []PnPDevice) error {
	guid, err := SharedGUID(name)
	if err != nil {
		return err
	}
	for _, a := range rows {
		if strings.EqualFold(a.Name, name) || strings.EqualFold(strings.Trim(a.Guid, "{}"), strings.Trim(guid, "{}")) {
			return fmt.Errorf("interface still visible (GUID=%s ifIndex=%d up=%t)", a.Guid, a.Index, a.Up)
		}
	}
	for _, d := range devices {
		if !strings.EqualFold(d.InstanceID, `SWD\WINTUN\`+guid) && !strings.EqualFold(d.WintunName, name) {
			continue
		}
		if d.Present || d.DevNodeError != CRNoSuchDevNode {
			return fmt.Errorf("PnP release pending (present=%t started=%t problem=%t CONFIGRET=%#x)", d.Present, d.Started, d.Problem, d.DevNodeError)
		}
	}
	return nil
}
