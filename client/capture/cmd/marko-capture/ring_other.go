//go:build with_gvisor && !windows

package main

import (
	"errors"
	"io"
	"net/netip"
)

func probe(name string) ([]byte, error) { return nil, errors.New("Windows only") }
func openRing(name string, private []netip.Prefix) (io.ReadWriteCloser, string, error) {
	return nil, "", errors.New("Windows only")
}
func removeOwnedAdapter(name string) error { return errors.New("Windows only") }
func runWG() error                         { return errors.New("Windows only") }

type orphanInspectReport struct {
	OK    bool   `json:"ok"`
	Stage string `json:"stage"`
	Error string `json:"error,omitempty"`
}

type orphanRemoveReport struct {
	OK    bool   `json:"ok"`
	Stage string `json:"stage"`
	Error string `json:"error,omitempty"`
}

func inspectOrphanCapture(name, ownedRecord string) orphanInspectReport {
	return orphanInspectReport{OK: false, Stage: "unsupported", Error: "Windows only"}
}

func removeOrphanCapture(name, expectedInstanceID, ownedRecord string) orphanRemoveReport {
	return orphanRemoveReport{OK: false, Stage: "unsupported", Error: "Windows only"}
}
