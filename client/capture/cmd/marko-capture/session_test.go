//go:build with_gvisor

package main

import (
	"sync/atomic"
	"testing"
	"time"
)

func TestSessionRelease(t *testing.T) {
	var calls atomic.Int32
	end := sessionRelease(func() { calls.Add(1) }, time.Second)
	if !end(false) || calls.Load() != 0 {
		t.Fatal("cancelled logoff closed adapter")
	}
	if !end(true) || !end(true) || calls.Load() != 1 {
		t.Fatal("release must finish exactly once")
	}
}
func TestSessionTimeout(t *testing.T) {
	unblock := make(chan struct{})
	defer close(unblock)
	end := sessionRelease(func() { <-unblock }, time.Millisecond)
	if end(true) {
		t.Fatal("blocked close reported success")
	}
}
