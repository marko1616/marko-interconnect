package capture

import (
	"strings"
	"testing"

	"golang.org/x/net/proxy"
)

func TestSanitizeAndEncodeProcessName(t *testing.T) {
	if got := sanitizeProcessName(`C:\Program Files\Google\Chrome\Application\chrome.exe`); got != "chrome.exe" {
		t.Fatalf("expected chrome.exe, got %q", got)
	}
	if got := sanitizeProcessName("/usr/bin/curl\r\n\x00"); got != "curl" {
		t.Fatalf("expected curl, got %q", got)
	}
	if got := sanitizeProcessName("   "); got != "" {
		t.Fatalf("expected empty, got %q", got)
	}

	longName := strings.Repeat("a", 100) + ".exe"
	if got := sanitizeProcessName(longName); len(got) != maxProcessTagBytes {
		t.Fatalf("expected capped length %d, got %d (%q)", maxProcessTagBytes, len(got), got)
	}

	if got := encodeTunUsername("marko", ""); got != "marko" {
		t.Fatalf("empty process should keep base username, got %q", got)
	}
	if got := encodeTunUsername("marko", `C:\Windows\System32\svchost.exe`); got != "marko\x00svchost.exe" {
		t.Fatalf("unexpected encoded username %q", got)
	}

	base := &proxy.Auth{User: "marko", Password: "secret"}
	cloned := authForProcess(base, "WeChat.exe")
	if base.User != "marko" {
		t.Fatalf("base auth mutated: %q", base.User)
	}
	if cloned.User != "marko\x00WeChat.exe" || cloned.Password != "secret" {
		t.Fatalf("unexpected cloned auth: %+v", cloned)
	}
	if same := authForProcess(base, ""); same != base {
		t.Fatalf("empty process should reuse base auth")
	}
}
