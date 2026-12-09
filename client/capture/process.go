package capture

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/proxy"
)

const (
	maxProcessTagBytes = 64
	maxSocksUserBytes  = 255
)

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

// encodeTunUsername attaches the resolved process name after a NUL separator on
// the private loopback TUN ingress so the Rust forwarder can attribute flows
// without opening an extra channel. If processName is empty or invalid, baseUser
// is returned unchanged.
func encodeTunUsername(baseUser, processName string) string {
	tag := sanitizeProcessName(processName)
	if tag == "" {
		return baseUser
	}
	maxTag := maxSocksUserBytes - len(baseUser) - 1
	if maxTag <= 0 {
		return baseUser
	}
	if len(tag) > maxTag {
		// Trim to UTF-8 rune boundary.
		for len(tag) > maxTag {
			_, size := utf8.DecodeLastRuneInString(tag)
			tag = tag[:len(tag)-size]
		}
		tag = strings.TrimSpace(tag)
		if tag == "" {
			return baseUser
		}
	}
	return baseUser + "\x00" + tag
}

func authForProcess(base *proxy.Auth, processName string) *proxy.Auth {
	if base == nil {
		return nil
	}
	user := encodeTunUsername(base.User, processName)
	if user == base.User {
		return base
	}
	return &proxy.Auth{
		User:     user,
		Password: base.Password,
	}
}
