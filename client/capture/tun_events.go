//go:build with_gvisor

package capture

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
)

var nextFlow atomic.Uint64
var verbosity atomic.Int32

func parseLevel(s string) int32 {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "OFF":
		return 0
	case "FATAL":
		return 1
	case "ERROR", "ERRORS":
		return 2
	case "WARN":
		return 3
	case "DEBUG":
		return 5
	case "TRACE":
		return 6
	default:
		return 4
	}
}

// Only read a bounded level selector; never write from the elevated capture helper.
func WatchLogLevel(ctx context.Context) {
	verbosity.Store(4)
	exe, err := os.Executable()
	if err != nil {
		return
	}
	path := filepath.Join(filepath.Dir(filepath.Dir(exe)), "data", "tun-log-level.txt")
	read := func() {
		f, err := os.Open(path)
		if err != nil {
			verbosity.Store(4)
			return
		}
		defer f.Close()
		b, err := io.ReadAll(io.LimitReader(f, 16))
		if err == nil {
			verbosity.Store(parseLevel(string(b)))
		}
	}
	read()
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				read()
			}
		}
	}()
}
func note(level int32, flow uint64, event string, target netip.AddrPort, start time.Time, direction string, n int64) {
	v := verbosity.Load()
	required := int32(2)
	if level == 2 {
		required = 6
		if event == "socks_connected" {
			required = 5
		}
	}
	if v < required {
		return
	}
	dest := "hidden"
	if v >= 5 {
		dest = target.String()
	}
	fmt.Fprintf(os.Stderr, "tun_event utc=%s flow=%d event=%s dest=%s elapsed_ms=%d direction=%s bytes=%d\n", time.Now().UTC().Format(time.RFC3339Nano), flow, event, dest, time.Since(start).Milliseconds(), direction, n)
}
