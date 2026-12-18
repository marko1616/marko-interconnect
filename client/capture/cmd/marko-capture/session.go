//go:build with_gvisor

package main

import (
	"sync"
	"time"
)

// A cancelled end-session must not consume the one release. Never delay the
// window procedure indefinitely, even when another close is already pending.
func sessionRelease(release func(), budget time.Duration) func(bool) bool {
	done := make(chan struct{})
	start := sync.OnceFunc(func() {
		go func() { release(); close(done) }()
	})
	return func(confirmed bool) bool {
		if !confirmed {
			return true
		}
		start()
		select {
		case <-done:
			return true
		case <-time.After(budget):
			return false
		}
	}
}
