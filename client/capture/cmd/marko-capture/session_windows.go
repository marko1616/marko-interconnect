//go:build windows && with_gvisor

package main

import (
	"fmt"
	"os"
	"runtime"

	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// One per helper process. CREATE_NO_WINDOW gives us no console shutdown
// notification. A hidden top-level window (not HWND_MESSAGE) gets broadcasts
// even when the broker is busy or Windows ends it first.
func watchSessionEnd(release func()) {
	// Run before the broker (default 0x280): closing its kill-on-close job
	// would terminate the owners without giving them a chance to release.
	if err := windows.SetProcessShutdownParameters(0x380, 0); err != nil {
		fmt.Fprintf(os.Stderr, "Cannot prioritize adapter shutdown: %v\n", err)
	}
	ready := make(chan struct{})
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		if err := sessionLoop(ready, release); err != nil {
			fmt.Fprintf(os.Stderr, "Windows shutdown notification unavailable: %v\n", err)
			select {
			case <-ready:
			default:
				close(ready)
			}
		}
	}()
	<-ready
}

func sessionLoop(ready chan struct{}, release func()) error {
	var instance windows.Handle
	if err := windows.GetModuleHandleEx(windows.GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, nil, &instance); err != nil {
		return err
	}
	user := windows.NewLazySystemDLL("user32.dll")
	def := user.NewProc("DefWindowProcW")
	end := sessionRelease(release, 3*time.Second)
	proc := windows.NewCallback(func(hwnd, msg, w, l uintptr) uintptr {
		switch msg {
		case 0x11: // WM_QUERYENDSESSION: do not block or tear down on a proposal.
			return 1
		case 0x16: // WM_ENDSESSION
			if !end(w != 0) {
				fmt.Fprintln(os.Stderr, "Windows shutdown: adapter close timed out")
			}
			return 0
		case 0x10: // WM_CLOSE must not silently disable the listener.
			return 0
		}
		result, _, _ := def.Call(hwnd, msg, w, l)
		return result
	})
	name, _ := windows.UTF16PtrFromString("InterconnAdapterOwner")
	// WNDCLASSW and MSG, with native pointer alignment.
	wc := struct {
		style                   uint32
		wndProc                 uintptr
		classExtra, windowExtra int32
		instance                windows.Handle
		icon, cursor, brush     uintptr
		menu, class             *uint16
	}{wndProc: proc, instance: instance, class: name}
	atom, _, err := user.NewProc("RegisterClassW").Call(uintptr(unsafe.Pointer(&wc)))
	runtime.KeepAlive(name)
	if atom == 0 {
		return fmt.Errorf("RegisterClassW: %w", err)
	}
	hwnd, _, err := user.NewProc("CreateWindowExW").Call(0, atom, 0, 0, 0, 0, 0, 0, 0, 0, uintptr(instance), 0)
	if hwnd == 0 {
		return fmt.Errorf("CreateWindowExW: %w", err)
	}
	close(ready)
	var msg struct {
		hwnd    uintptr
		id      uint32
		w, l    uintptr
		time    uint32
		x, y    int32
		private uint32
	}
	get, dispatch := user.NewProc("GetMessageW"), user.NewProc("DispatchMessageW")
	for {
		r, _, err := get.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(r) == -1 {
			return fmt.Errorf("GetMessageW: %w", err)
		}
		if r == 0 {
			return nil
		}
		dispatch.Call(uintptr(unsafe.Pointer(&msg)))
	}
}
