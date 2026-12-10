package capture

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/proxy"
)

const (
	maxProcessTagBytes  = 64
	maxProcessPathBytes = 240
	maxSocksUserBytes   = 255
)

// ProcessInfo carries sanitized executable basename and optional full path
// resolved locally for a TUN-captured flow.
type ProcessInfo struct {
	Name string
	Path string
}

func baseProcessName(path string) string {
	path = strings.TrimSpace(path)
	if path == "" {
		return ""
	}
	if i := strings.LastIndexAny(path, `\/`); i >= 0 {
		path = path[i+1:]
	}
	return path
}

func sanitizeProcessName(name string) string {
	name = strings.TrimSpace(baseProcessName(name))
	if name == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(name))
	for _, r := range name {
		if r == 0 || r == '/' || r == '\\' || unicode.IsControl(r) {
			continue
		}
		if b.Len()+utf8.RuneLen(r) > maxProcessTagBytes {
			break
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

func sanitizeProcessPath(raw string) string {
	raw = strings.TrimSpace(raw)
	raw = strings.TrimPrefix(raw, `\\?\`)
	if raw == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		if r == 0 || unicode.IsControl(r) {
			continue
		}
		if b.Len()+utf8.RuneLen(r) > maxProcessPathBytes {
			// Never truncate a path mid-way: a truncated path would never match
			// process_path rules accurately, so drop the path and keep Name only.
			return ""
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	if out == "" || !strings.ContainsAny(out, `\/`) {
		return ""
	}
	return out
}

// encodeTunUsername attaches the resolved process name (and full path when it
// fits within RFC 1929's 255-byte username limit) after NUL separators on the
// private loopback TUN ingress: "<baseUser>\x00<name>" or
// "<baseUser>\x00<name>\x00<path>".
func encodeTunUsername(baseUser string, info ProcessInfo) string {
	tag := sanitizeProcessName(info.Name)
	if tag == "" && info.Path != "" {
		tag = sanitizeProcessName(info.Path)
	}
	if tag == "" {
		return baseUser
	}
	maxTag := maxSocksUserBytes - len(baseUser) - 1
	if maxTag <= 0 {
		return baseUser
	}
	if len(tag) > maxTag {
		for len(tag) > maxTag {
			_, size := utf8.DecodeLastRuneInString(tag)
			tag = tag[:len(tag)-size]
		}
		tag = strings.TrimSpace(tag)
		if tag == "" {
			return baseUser
		}
	}
	encoded := baseUser + "\x00" + tag
	path := sanitizeProcessPath(info.Path)
	if path != "" && len(encoded)+1+len(path) <= maxSocksUserBytes {
		return encoded + "\x00" + path
	}
	return encoded
}

func authForProcess(base *proxy.Auth, info ProcessInfo) *proxy.Auth {
	if base == nil {
		return nil
	}
	user := encodeTunUsername(base.User, info)
	if user == base.User {
		return base
	}
	return &proxy.Auth{
		User:     user,
		Password: base.Password,
	}
}
