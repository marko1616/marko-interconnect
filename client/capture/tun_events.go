//go:build with_gvisor

package capture

import (
	"context"
	"fmt"
	"net/netip"
	"os"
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

// View filtering belongs to the GUI; retain all levels in the broker ring.
func WatchLogLevel(context.Context) { verbosity.Store(6) }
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
