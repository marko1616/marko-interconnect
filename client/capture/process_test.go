package capture

import (
	"strings"
	"testing"

	"golang.org/x/net/proxy"
)

func TestSanitizeAndEncodeProcessInfo(t *testing.T) {
	if got := sanitizeProcessName(`C:\Program Files\Google\Chrome\Application\chrome.exe`); got != "chrome.exe" {
		t.Fatalf("expected chrome.exe, got %q", got)
	}
	if got := sanitizeProcessName("/usr/bin/curl\r\n\x00"); got != "curl" {
		t.Fatalf("expected curl, got %q", got)
	}
	if got := sanitizeProcessName("   "); got != "" {
		t.Fatalf("expected empty, got %q", got)
	}
	if got := sanitizeProcessPath(`\\?\C:\Program Files\OpenAI\ChatGPT\ChatGPT.exe` + "\r\n"); got != `C:\Program Files\OpenAI\ChatGPT\ChatGPT.exe` {
		t.Fatalf("unexpected sanitized path %q", got)
	}
	if got := sanitizeProcessPath("bare.exe"); got != "" {
		t.Fatalf("bare filename without path separator must not be treated as path, got %q", got)
	}

	longName := strings.Repeat("a", 100) + ".exe"
	if got := sanitizeProcessName(longName); len(got) != maxProcessTagBytes {
		t.Fatalf("expected capped length %d, got %d (%q)", maxProcessTagBytes, len(got), got)
	}

	if got := encodeTunUsername("marko", ProcessInfo{}); got != "marko" {
		t.Fatalf("empty process should keep base username, got %q", got)
	}
	if got := encodeTunUsername("marko", ProcessInfo{Name: "System"}); got != "marko\x00System" {
		t.Fatalf("name-only process should encode 2 parts, got %q", got)
	}
	if got := encodeTunUsername("marko", ProcessInfo{
		Name: "ChatGPT.exe",
		Path: `C:\Program Files\OpenAI\ChatGPT\ChatGPT.exe`,
	}); got != "marko\x00ChatGPT.exe\x00"+`C:\Program Files\OpenAI\ChatGPT\ChatGPT.exe` {
		t.Fatalf("unexpected encoded name+path %q", got)
	}

	// Ultra-long path exceeding RFC 1929 255-byte username budget degrades cleanly to name-only.
	veryLongPath := `C:\` + strings.Repeat("dir\\", 70) + "app.exe"
	if got := encodeTunUsername("marko", ProcessInfo{Name: "app.exe", Path: veryLongPath}); got != "marko\x00app.exe" {
		t.Fatalf("oversized path should degrade to name-only, got %q", got)
	}

	base := &proxy.Auth{User: "marko", Password: "secret"}
	cloned := authForProcess(base, ProcessInfo{Name: "WeChat.exe", Path: `C:\WeChat\WeChat.exe`})
	if base.User != "marko" {
		t.Fatalf("base auth mutated: %q", base.User)
	}
	if cloned.User != "marko\x00WeChat.exe\x00"+`C:\WeChat\WeChat.exe` || cloned.Password != "secret" {
		t.Fatalf("unexpected cloned auth: %+v", cloned)
	}
	if same := authForProcess(base, ProcessInfo{}); same != base {
		t.Fatalf("empty process should reuse base auth")
	}
}
