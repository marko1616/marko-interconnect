//go:build with_gvisor

package capture

import (
	"fmt"
	"net/netip"
	"os"
	"sync/atomic"
	"time"
)

var nextFlow atomic.Uint64
var flowEvents atomic.Bool

// Only the broker enables flow diagnostics. The GUI owns level filtering.
func EnableFlowEvents() { flowEvents.Store(true) }

func note(flow uint64, event string, target netip.AddrPort, start time.Time, direction string, n int64) {
	if !flowEvents.Load() {
		return
	}
	fmt.Fprintf(os.Stderr, "tun_event utc=%s flow=%d event=%s dest=%s elapsed_ms=%d direction=%s bytes=%d\n", time.Now().UTC().Format(time.RFC3339Nano), flow, event, target.String(), time.Since(start).Milliseconds(), direction, n)
}
