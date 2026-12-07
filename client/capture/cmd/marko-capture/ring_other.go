//go:build with_gvisor && !windows

package main

import (
	"errors"
	"io"
	"net/netip"
)

func probe(name string) ([]byte, error) { return nil, errors.New("Windows only") }
func openRing(name string, private []netip.Prefix) (io.ReadWriteCloser, error) {
	return nil, errors.New("Windows only")
}
