//go:build with_gvisor && windows

package main

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"marko.local/capture/topology"
)

const (
	dnStarted    uint32 = 0x00000008
	crSuccess    uint32 = 0x00000000
	crNoSuchNode uint32 = 0x0000000D
)

var (
	modCfgMgr32            = windows.NewLazySystemDLL("cfgmgr32.dll")
	procCMGetDevNodeStatus = modCfgMgr32.NewProc("CM_Get_DevNode_Status")

	modNewDev             = windows.NewLazySystemDLL("newdev.dll")
	procDiUninstallDevice = modNewDev.NewProc("DiUninstallDevice")

	// DEVPKEY_Wintun_Name = {3361C968-2F2E-4660-B47E-699CDC4C32B9}, 3
	devpkeyWintunName = windows.DEVPROPKEY{
		FmtID: windows.DEVPROPGUID{
			Data1: 0x3361c968,
			Data2: 0x2f2e,
			Data3: 0x4660,
			Data4: [8]byte{0xb4, 0x7e, 0x69, 0x9c, 0xdc, 0x4c, 0x32, 0xb9},
		},
		PID: 3,
	}

	// DEVPKEY_Device_DeviceDesc = {A45C254E-DF1C-4EFD-8020-67D146A850E0}, 2
	devpkeyDeviceDesc = windows.DEVPROPKEY{
		FmtID: windows.DEVPROPGUID{
			Data1: 0xa45c254e,
			Data2: 0xdf1c,
			Data3: 0x4efd,
			Data4: [8]byte{0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0},
		},
		PID: 2,
	}
)

type orphanInspectReport struct {
	Elevated    bool   `json:"elevated"`
	WintunCount int    `json:"wintun_count"`
	ExactLookup string `json:"exact_lookup"`
	OK          bool   `json:"ok"`
	Stage       string `json:"stage"`
	Code        string `json:"code,omitempty"`
	Error       string `json:"error,omitempty"`
	Name        string `json:"name,omitempty"`
	InstanceID  string `json:"instance_id,omitempty"`
	Description string `json:"description,omitempty"`
	Present     bool   `json:"present"`
	Started     bool   `json:"started"`
}

type orphanRemoveReport struct {
	OK                bool   `json:"ok"`
	Stage             string `json:"stage"`
	Code              string `json:"code,omitempty"`
	Error             string `json:"error,omitempty"`
	Name              string `json:"name,omitempty"`
	RemovedInstanceID string `json:"removed_instance_id,omitempty"`
	NeedReboot        bool   `json:"need_reboot"`
	StillInStale      bool   `json:"still_in_stale"`
}

func queryDevNodeState(devInst windows.DEVINST) (present bool, started bool, problemFlag bool, cr uint32) {
	if err := procCMGetDevNodeStatus.Find(); err != nil {
		return false, false, false, ^uint32(0)
	}
	var status, problem uint32
	r, _, _ := syscall.SyscallN(
		procCMGetDevNodeStatus.Addr(),
		uintptr(unsafe.Pointer(&status)),
		uintptr(unsafe.Pointer(&problem)),
		uintptr(devInst),
		0,
	)
	runtime.KeepAlive(&status)
	runtime.KeepAlive(&problem)
	code := uint32(r)
	if code == crSuccess {
		return true, (status & dnStarted) != 0, status&0x400 != 0, 0 // DN_HAS_PROBLEM
	}
	return false, false, false, code
}

func readDeviceStringProp(devInfo windows.DevInfo, devData *windows.DevInfoData, key *windows.DEVPROPKEY) (string, error) {
	val, err := windows.SetupDiGetDeviceProperty(devInfo, devData, key)
	if err != nil {
		return "", err
	}
	text, ok := val.(string)
	if !ok {
		return "", fmt.Errorf("expected string, got %T", val)
	}
	if strings.TrimSpace(text) == "" {
		return "", errors.New("empty property")
	}
	return strings.TrimSpace(text), nil
}

func readDeviceDesc(devInfo windows.DevInfo, devData *windows.DevInfoData) (string, error) {
	s, primary := readDeviceStringProp(devInfo, devData, &devpkeyDeviceDesc)
	if primary == nil {
		return s, nil
	}
	val, err := windows.SetupDiGetDeviceRegistryProperty(devInfo, devData, windows.SPDRP_DEVICEDESC)
	if err != nil {
		return "", fmt.Errorf("DEVPKEY_Device_DeviceDesc: %v; SPDRP_DEVICEDESC: %w", primary, err)
	}
	text, ok := val.(string)
	if !ok || strings.TrimSpace(text) == "" {
		return "", fmt.Errorf("DEVPKEY_Device_DeviceDesc: %v; invalid SPDRP_DEVICEDESC (%T)", primary, val)
	}
	return strings.TrimSpace(text), nil
}

// Use Wintun's software-device enumerator, including non-present nodes.
// Open the pinned instance into the SAME Net-class set as well. SetupAPI
// reuses the element if present; listing twice must not manufacture a match.
var openDeviceInfo = windows.NewLazySystemDLL("setupapi.dll").NewProc("SetupDiOpenDeviceInfoW")

func wintunSet(id string) (windows.DevInfo, string, error) {
	set, err := windows.SetupDiGetClassDevsEx(&guidDevClassNet, `SWD\Wintun`, 0, 0, 0, "")
	if err != nil {
		return 0, "enum_failed", fmt.Errorf("SetupDiGetClassDevsEx(Net, SWD/Wintun): %w", err)
	}
	if id == "" {
		return set, "not_requested", nil
	}
	if !topology.IsSWDWintunInstanceID(id) {
		windows.SetupDiDestroyDeviceInfoList(set)
		return 0, "invalid_id", errors.New("not a Wintun instance ID")
	}
	ptr, err := windows.UTF16PtrFromString(id)
	if err == nil {
		err = openDeviceInfo.Find()
	}
	if err == nil {
		ok, _, callErr := openDeviceInfo.Call(uintptr(set), uintptr(unsafe.Pointer(ptr)), 0, 0, 0)
		runtime.KeepAlive(ptr)
		if ok != 0 {
			return set, "opened", nil
		}
		// SetupAPI ERROR_NO_SUCH_DEVINST (Win32 form, not HRESULT).
		if errors.Is(callErr, syscall.Errno(0xe000020b)) || errors.Is(callErr, windows.ERROR_NOT_FOUND) {
			return set, "not_found", nil
		}
		err = callErr
	}
	windows.SetupDiDestroyDeviceInfoList(set)
	return 0, "open_failed", fmt.Errorf("SetupDiOpenDeviceInfoW(%s): %w", id, err)
}

func pinnedWintunID(name string) string {
	if guid, err := topology.SharedGUID(name); err == nil {
		return `SWD\WINTUN\` + guid
	}
	return ""
}

func enumerateWintunPnPDevices(id string) ([]topology.PnPDevice, string, error) {
	devInfo, exact, err := wintunSet(id)
	if err != nil {
		return nil, exact, err
	}
	defer windows.SetupDiDestroyDeviceInfoList(devInfo)

	out := make([]topology.PnPDevice, 0)
	for i := 0; ; i++ {
		devData, err := windows.SetupDiEnumDeviceInfo(devInfo, i)
		if err != nil {
			if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
				break
			}
			return nil, exact, fmt.Errorf("SetupDiEnumDeviceInfo(%d): %w", i, err)
		}
		instanceID, err := windows.SetupDiGetDeviceInstanceId(devInfo, devData)
		if err != nil {
			return nil, exact, fmt.Errorf("SetupDiGetDeviceInstanceId (Net/SWD entry %d): %w", i, err)
		}
		if !topology.IsSWDWintunInstanceID(instanceID) {
			continue
		}
		present, started, problem, cr := queryDevNodeState(devData.DevInst)
		wName, nameErr := readDeviceStringProp(devInfo, devData, &devpkeyWintunName)
		desc, descErr := readDeviceDesc(devInfo, devData)
		out = append(out, topology.PnPDevice{
			InstanceID: instanceID,
			WintunName: wName, NameError: nameErr,
			Description: desc, DescriptionError: descErr,
			Present:      present,
			Started:      started,
			Problem:      problem,
			DevNodeError: cr,
		})
	}
	return out, exact, nil
}

func topologyFlagsFor(inv *topologyReport, name string) (inStale bool, isUp bool) {
	for _, s := range inv.Stale {
		if s == name {
			inStale = true
			break
		}
	}
	for _, a := range inv.Adapters {
		if a.Name == name && a.Up {
			isUp = true
			break
		}
	}
	return inStale, isUp
}

func inspectOrphanCapture(name, ownedRecord string) (report orphanInspectReport) {
	var devices []topology.PnPDevice
	var exact string
	defer func() {
		report.Elevated = windows.GetCurrentProcessToken().IsElevated()
		report.WintunCount = len(devices)
		report.ExactLookup = exact
	}()
	inv, err := collectNativeInventory()
	if err != nil {
		return orphanInspectReport{OK: false, Stage: "topology", Code: "inventory_failed", Error: err.Error(), Name: name}
	}
	devices, exact, err = enumerateWintunPnPDevices(pinnedWintunID(name))
	if err != nil {
		return orphanInspectReport{OK: false, Stage: "pnp_enum", Code: "pnp_enum_failed", Error: err.Error(), Name: name}
	}
	inStale, isUp := topologyFlagsFor(inv, name)
	selected, err := topology.SelectOrphanForRemoval(devices, topology.OrphanCheck{
		TargetName:         name,
		OwnedRecordAdapter: ownedRecord,
		TopologyAdapterUp:  isUp,
		InTopologyStale:    inStale,
	})
	if err != nil {
		return orphanInspectReport{
			OK:    false,
			Stage: "verify",
			Code:  topology.OrphanErrorCode(err),
			Error: err.Error(),
			Name:  name,
		}
	}
	return orphanInspectReport{
		OK:          true,
		Stage:       "verified",
		Name:        name,
		InstanceID:  selected.InstanceID,
		Description: selected.Description,
		Present:     selected.Present,
		Started:     selected.Started,
	}
}

// uninstallSinglePnPDevice removes one verified SWD\WINTUN\* device instance via
// native newdev.dll DiUninstallDevice(Flags=0): no driver delete, no force,
// no subtree removal, no auto-reboot.
func uninstallSinglePnPDevice(expected topology.PnPDevice) (bool, error) {
	if err := procDiUninstallDevice.Find(); err != nil {
		return false, fmt.Errorf("newdev.dll DiUninstallDevice unavailable: %w", err)
	}
	devInfo, _, err := wintunSet(expected.InstanceID)
	if err != nil {
		return false, err
	}
	defer windows.SetupDiDestroyDeviceInfoList(devInfo)

	var matchedData *windows.DevInfoData
	matchCount := 0
	for i := 0; ; i++ {
		devData, err := windows.SetupDiEnumDeviceInfo(devInfo, i)
		if err != nil {
			if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
				break
			}
			return false, fmt.Errorf("SetupDiEnumDeviceInfo(%d): %w", i, err)
		}
		instanceID, err := windows.SetupDiGetDeviceInstanceId(devInfo, devData)
		if err != nil {
			return false, fmt.Errorf("verify SetupDiGetDeviceInstanceId (Net/SWD entry %d): %w", i, err)
		}
		if !strings.EqualFold(instanceID, expected.InstanceID) {
			continue
		}
		// Final pre-uninstall re-verification on the exact devData handle.
		wName, err := readDeviceStringProp(devInfo, devData, &devpkeyWintunName)
		if err != nil {
			return false, fmt.Errorf("verify DEVPKEY_Wintun_Name for %s: %w", instanceID, err)
		}
		desc, err := readDeviceDesc(devInfo, devData)
		if err != nil {
			return false, fmt.Errorf("verify description for %s: %w", instanceID, err)
		}
		_, started, problem, cr := queryDevNodeState(devData.DevInst)
		if wName != expected.WintunName || desc != expected.Description || started != expected.Started || cr != expected.DevNodeError || problem != expected.Problem {
			return false, fmt.Errorf("device %s state/identity changed immediately before uninstall (name=%q desc=%q started=%v)", instanceID, wName, desc, started)
		}
		matchedData = devData
		matchCount++
	}
	if matchCount == 0 {
		return false, fmt.Errorf("verified PnP device %s disappeared before uninstall", expected.InstanceID)
	}
	if matchCount > 1 {
		return false, fmt.Errorf("ambiguous PnP handle count (%d) for %s; refusing uninstall", matchCount, expected.InstanceID)
	}

	return uninstallDevice(devInfo, matchedData, expected.InstanceID)
}

func uninstallDevice(devInfo windows.DevInfo, matchedData *windows.DevInfoData, instance string) (bool, error) {
	if err := procDiUninstallDevice.Find(); err != nil {
		return false, fmt.Errorf("DiUninstallDevice unavailable: %w", err)
	}
	var needReboot uint32
	r1, _, callErr := syscall.SyscallN(
		procDiUninstallDevice.Addr(),
		0,
		uintptr(devInfo),
		uintptr(unsafe.Pointer(matchedData)),
		0, // Flags = 0: single device, no force, no driver delete, no subtree
		uintptr(unsafe.Pointer(&needReboot)),
	)
	runtime.KeepAlive(matchedData)
	runtime.KeepAlive(&needReboot)
	if r1 == 0 {
		return false, fmt.Errorf("DiUninstallDevice(%s): %w", instance, callErr)
	}
	return needReboot != 0, nil
}

func removeOrphanCapture(name, expectedInstanceID, ownedRecord string) orphanRemoveReport {
	if !topology.IsOwnedCaptureAdapterName(name) {
		return orphanRemoveReport{Stage: "verify", Code: "invalid_target_name", Error: "invalid recovery target", Name: name}
	}
	lease, err := reserveWG(name)
	if err != nil {
		return orphanRemoveReport{Stage: "verify", Code: "active_capture", Error: err.Error(), Name: name}
	}
	defer windows.CloseHandle(lease)
	inv, err := collectNativeInventory()
	if err != nil {
		return orphanRemoveReport{OK: false, Stage: "post_uac_topology", Code: "inventory_failed", Error: err.Error(), Name: name}
	}
	pin := expectedInstanceID
	if pin == "" {
		pin = pinnedWintunID(name)
	}
	devices, _, err := enumerateWintunPnPDevices(pin)
	if err != nil {
		return orphanRemoveReport{OK: false, Stage: "post_uac_pnp_enum", Code: "pnp_enum_failed", Error: err.Error(), Name: name}
	}
	inStale, isUp := topologyFlagsFor(inv, name)
	selected, err := topology.SelectOrphanForRemoval(devices, topology.OrphanCheck{
		TargetName:         name,
		ExpectedInstanceID: expectedInstanceID,
		OwnedRecordAdapter: ownedRecord,
		TopologyAdapterUp:  isUp,
		InTopologyStale:    inStale,
	})
	if err != nil {
		return orphanRemoveReport{
			OK:    false,
			Stage: "post_uac_verify",
			Code:  topology.OrphanErrorCode(err),
			Error: err.Error(),
			Name:  name,
		}
	}

	needReboot, err := uninstallSinglePnPDevice(selected)
	if err != nil {
		return orphanRemoveReport{
			OK:                false,
			Stage:             "uninstall",
			Code:              "uninstall_failed",
			Error:             err.Error(),
			Name:              name,
			RemovedInstanceID: selected.InstanceID,
		}
	}

	// Re-run the exact same startup inventory check openRing uses.
	afterInv, err := collectNativeInventory()
	if err != nil {
		return orphanRemoveReport{
			OK:                false,
			Stage:             "post_remove_verify",
			Code:              "post_inventory_failed",
			Error:             fmt.Sprintf("PnP device %s was uninstalled, but post-removal topology check failed: %v", selected.InstanceID, err),
			Name:              name,
			RemovedInstanceID: selected.InstanceID,
			NeedReboot:        needReboot,
		}
	}
	stillStale, _ := topologyFlagsFor(afterInv, name)
	if needReboot {
		return orphanRemoveReport{
			OK:                false,
			Stage:             "reboot_required",
			Code:              "reboot_required",
			Error:             fmt.Sprintf("PnP device %s was uninstalled, but Windows reports a reboot is required (not auto-rebooted)", selected.InstanceID),
			Name:              name,
			RemovedInstanceID: selected.InstanceID,
			NeedReboot:        true,
			StillInStale:      stillStale,
		}
	}
	// DiUninstallDevice completion need not coincide with IP Helper visibility.
	// Repeat reads only; never reissue the uninstall. Verify the PnP instance too.
	deadline := time.Now().Add(4 * time.Second)
	present := true
	for {
		rows, _, err := enumerateWintunPnPDevices(selected.InstanceID)
		if err != nil {
			return orphanRemoveReport{Stage: "post_remove_verify", Code: "pnp_enum_failed", Error: err.Error(), Name: name}
		}
		present = false
		for _, row := range rows {
			if strings.EqualFold(row.InstanceID, selected.InstanceID) && (row.Present || row.DevNodeError != crNoSuchNode) {
				present = true
			}
		}
		if (!stillStale && !present) || time.Now().After(deadline) {
			break
		}
		time.Sleep(150 * time.Millisecond)
		inv, err := collectNativeInventory()
		if err != nil {
			return orphanRemoveReport{Stage: "post_remove_verify", Code: "inventory_failed", Error: err.Error(), Name: name}
		}
		stillStale, _ = topologyFlagsFor(inv, name)
	}
	// We already own the reservation. Never try to uninstall an empty
	// interface row again after a verified, completed PnP removal.
	if stillStale && !present && strings.EqualFold(selected.InstanceID, pinnedWintunID(name)) && shadowWhileReserved(name) {
		stillStale = false
	}
	if stillStale || present {
		return orphanRemoveReport{
			OK:                false,
			Stage:             "post_remove_verify",
			Code:              "still_in_stale",
			Error:             fmt.Sprintf("PnP device %s removal is pending: %s is still visible in PnP or startup inventory", selected.InstanceID, name),
			Name:              name,
			RemovedInstanceID: selected.InstanceID,
			NeedReboot:        false,
			StillInStale:      true,
		}
	}
	return orphanRemoveReport{
		OK:                true,
		Stage:             "removed",
		Name:              name,
		RemovedInstanceID: selected.InstanceID,
		NeedReboot:        false,
		StillInStale:      false,
	}
}

// Bounded observation only. The broker also imposes a hard child deadline.
// Two consecutive clean samples prevent a single empty observation from
// releasing the barrier during a PnP transition.
func verifyRelease(name string) (string, error) {
	if _, err := topology.SharedGUID(name); err != nil {
		return "", err
	}
	lease, err := reserveWG(name)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(lease)
	deadline := time.Now().Add(2 * time.Second)
	var window topology.ReleaseWindow
	for {
		proof, err := releaseSample(name)
		expired := time.Now().After(deadline)
		if state := window.Observe(proof, err, expired); state != "" {
			return state, nil
		}
		if expired {
			if err != nil {
				return "", err
			}
			return "", errors.New("adapter disappearance not yet stable")
		}
		time.Sleep(150 * time.Millisecond)
	}
}
