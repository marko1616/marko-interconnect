//go:build with_gvisor && windows

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	ip "golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

func processIdentity(h windows.Handle, pid uint32) (manualTarget, error) {
	var created, exited, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(h, &created, &exited, &kernel, &user); err != nil {
		return manualTarget{}, err
	}
	var path [32768]uint16
	size := uint32(len(path))
	if err := windows.QueryFullProcessImageName(h, 0, &path[0], &size); err != nil {
		return manualTarget{}, err
	}
	image := windows.UTF16ToString(path[:size])
	t := manualTarget{Kind: "process", Name: filepath.Base(image), Path: image, PID: pid,
		Created: uint64(created.HighDateTime)<<32 | uint64(created.LowDateTime)}
	if !t.valid() || exited.HighDateTime != 0 || exited.LowDateTime != 0 {
		return manualTarget{}, errStale
	}
	return t, nil
}

func scanEngines(i *manualInventory) error {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return fmt.Errorf("process snapshot: %w", err)
	}
	defer windows.CloseHandle(snap)
	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	for err = windows.Process32First(snap, &entry); err == nil; err = windows.Process32Next(snap, &entry) {
		name := windows.UTF16ToString(entry.ExeFile[:])
		pid := entry.ProcessID
		if !engineImage(name) || pid == uint32(os.Getpid()) || pid <= 4 {
			continue
		}
		h, e := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
		if e != nil {
			i.Notes = append(i.Notes, fmt.Sprintf("%s PID %d: cannot verify image (%v).", name, pid, e))
			continue
		}
		t, e := processIdentity(h, pid)
		windows.CloseHandle(h)
		if e == nil && strings.EqualFold(t.Name, name) {
			i.Targets = append(i.Targets, t)
		} else {
			i.Notes = append(i.Notes, fmt.Sprintf("%s PID %d: identity unavailable or changed.", name, pid))
		}
	}
	if !errors.Is(err, windows.ERROR_NO_MORE_FILES) {
		return fmt.Errorf("process enumeration: %w", err)
	}
	return nil
}

func forceEngine(t manualTarget) error {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, t.PID)
	if err != nil {
		return fmt.Errorf("open engine: %w", err)
	}
	defer windows.CloseHandle(h)
	current, err := processIdentity(h, t.PID)
	if err != nil {
		return err
	}
	if current != t {
		return errStale
	}
	if err = windows.TerminateProcess(h, 1); err != nil {
		return fmt.Errorf("terminate engine: %w", err)
	}
	code, err := windows.WaitForSingleObject(h, 5000)
	if err != nil {
		return fmt.Errorf("check process exit: %w", err)
	}
	if code != windows.WAIT_OBJECT_0 {
		return errPending
	}
	return nil
}

func netDevices(visit func(windows.DevInfo, *windows.DevInfoData, string) error) error {
	info, err := windows.SetupDiGetClassDevsEx(&guidDevClassNet, "", 0, 0, 0, "")
	if err != nil {
		return fmt.Errorf("open network device list: %w", err)
	}
	defer windows.SetupDiDestroyDeviceInfoList(info)
	for n := 0; ; n++ {
		data, err := windows.SetupDiEnumDeviceInfo(info, n)
		if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("enumerate network devices: %w", err)
		}
		id, err := windows.SetupDiGetDeviceInstanceId(info, data)
		if err != nil {
			return fmt.Errorf("read network instance: %w", err)
		}
		if err = visit(info, data, id); err != nil {
			return err
		}
	}
}

func deviceIdentity(info windows.DevInfo, data *windows.DevInfoData, id string, rows []ip.MibIfRow2) (manualTarget, error) {
	raw, err := windows.SetupDiGetDeviceRegistryProperty(info, data, windows.SPDRP_SERVICE)
	if err != nil {
		return manualTarget{}, err
	}
	service, _ := raw.(string)
	if !manualDriver(id, service) {
		return manualTarget{}, errors.New("not a supported tunnel service")
	}
	key, err := windows.SetupDiOpenDevRegKey(info, data, windows.DICS_FLAG_GLOBAL, 0, windows.DIREG_DRV, windows.KEY_QUERY_VALUE)
	if err != nil {
		return manualTarget{}, err
	}
	reg := registry.Key(key)
	defer reg.Close()
	cfg, _, err := reg.GetStringValue("NetCfgInstanceId")
	if err != nil {
		return manualTarget{}, err
	}
	g, err := windows.GUIDFromString(cfg)
	if err != nil || g == (windows.GUID{}) {
		return manualTarget{}, errors.New("missing network GUID")
	}
	present, started, problem, cr := queryDevNodeState(data.DevInst)
	if cr != crSuccess && cr != crNoSuchNode {
		return manualTarget{}, fmt.Errorf("device status CONFIGRET=%d", cr)
	}
	t := manualTarget{Kind: "adapter", Name: service, Instance: id, Service: service, Node: uint32(data.DevInst), GUID: g.String(), Present: present, Started: started, Problem: problem}
	for _, row := range rows {
		if row.InterfaceGUID != g {
			continue
		}
		if t.Index != 0 || row.InterfaceIndex == 0 {
			return manualTarget{}, errStale
		}
		t.Name = row.Alias()
		t.Index = row.InterfaceIndex
		t.LUID = uint64(row.InterfaceLUID)
		t.Oper = uint32(row.OperStatus)
	}
	if t.Index == 0 {
		if name, e := readDeviceStringProp(info, data, &devpkeyWintunName); e == nil {
			t.Name = name
		}
	}
	if !t.valid() {
		return manualTarget{}, errStale
	}
	return t, nil
}

func scanManual() (manualInventory, error) {
	return independentScans(scanEngines, scanTunnels)
}

func scanTunnels(i *manualInventory) error {
	rows, err := ip.GetIfTable2Ex(ip.MibIfEntryNormal)
	if err != nil {
		return fmt.Errorf("read network interfaces: %w", err)
	}
	seen := map[uint32]bool{}
	err = netDevices(func(info windows.DevInfo, data *windows.DevInfoData, id string) error {
		if !manualDriver(id, "Wintun") && !manualDriver(id, "WireGuard") {
			return nil
		}
		t, e := deviceIdentity(info, data, id, rows)
		if e != nil {
			i.Notes = append(i.Notes, fmt.Sprintf("%s: cannot verify device (%v).", safeLabel(id), e))
			return nil
		}
		i.Targets = append(i.Targets, t)
		seen[t.Index] = true
		return nil
	})
	if err != nil {
		return err
	}
	for _, r := range rows {
		if seen[r.InterfaceIndex] {
			continue
		}
		name := strings.ToLower(r.Alias())
		if strings.HasPrefix(name, "wg") || strings.HasPrefix(name, "tun") || strings.HasPrefix(name, "interconn-") || strings.HasPrefix(name, "marko-") || name == "markov1forwardtun" {
			i.Notes = append(i.Notes, fmt.Sprintf("%s • ifIndex %d • %s: no verified Wintun/WireGuard device. Cannot remove an interface by name.", safeLabel(r.Alias()), r.InterfaceIndex, r.InterfaceGUID.String()))
		}
	}
	return nil
}

func forceDevice(t manualTarget) error {
	// Keep the enumerated NET device set alive through the uninstall. Do not
	// look up a replacement by name, remove the driver package or force reboot.
	done := errors.New("request submitted")
	err := netDevices(func(info windows.DevInfo, data *windows.DevInfoData, id string) error {
		if id != t.Instance {
			return nil
		}
		rows, err := ip.GetIfTable2Ex(ip.MibIfEntryNormal)
		if err != nil {
			return err
		}
		current, err := deviceIdentity(info, data, id, rows)
		if err != nil {
			return err
		}
		if current != t {
			return errStale
		}
		reboot, err := uninstallDevice(info, data, id)
		if err != nil {
			return err
		}
		if reboot {
			return errReboot
		}
		return done
	})
	if err == nil {
		return errStale
	}
	if err != done {
		return err
	}
	for n := 0; n < 16; n++ {
		found := false
		err = netDevices(func(_ windows.DevInfo, _ *windows.DevInfoData, id string) error {
			found = found || strings.EqualFold(id, t.Instance)
			return nil
		})
		if err != nil {
			return fmt.Errorf("verify device removal: %w", err)
		}
		if !found {
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return errPending
}

func manualPrompt(body string, flags uint32) bool {
	text, err := windows.UTF16PtrFromString(body)
	if err != nil {
		return false
	}
	title, _ := windows.UTF16PtrFromString("Interconn Debug — Manual maintenance")
	reply, err := windows.MessageBox(0, text, title, flags|windows.MB_SETFOREGROUND)
	return err == nil && reply == 6 // IDYES
}

func confirmManual(t manualTarget) bool {
	verb := "Force kill this process?"
	if t.Kind == "adapter" {
		verb = "Force remove this virtual adapter?"
	}
	start := time.Now()
	return manualPrompt(verb+"\n\n"+t.label()+"\n\nThis may belong to another VPN. Connections and remote access can drop, traffic may go direct, unsaved data can be lost and reinstall or reboot may be needed. You accept responsibility. No undo. Expires in 2 minutes.",
		windows.MB_YESNO|windows.MB_ICONWARNING|windows.MB_DEFBUTTON2) && time.Since(start) < 2*time.Minute
}

func debugForce(token string) int {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return 15
	}
	err := runManual(token, scanManual, confirmManual, func(t manualTarget) error {
		switch t.Kind {
		case "process":
			return forceEngine(t)
		case "adapter":
			return forceDevice(t)
		default:
			return errStale
		}
	})
	switch err {
	case nil:
		return 0
	case errCanceled:
		return 10
	case errStale:
		return 11
	case errReboot:
		return 12
	case errPending:
		return 13
	default:
		manualPrompt("Manual operation could not be verified. Inspect again before retrying.\n\n"+err.Error(), windows.MB_OK|windows.MB_ICONERROR)
		return 14
	}
}

func debugInventory() error {
	i, err := scanManual()
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(i.report())
}
