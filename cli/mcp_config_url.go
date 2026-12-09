package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// A server's URL can hold what the cache must not: a gateway's consumer code in the path, a query. The cache then keeps
// only a marker of the URL Codex listed. A tool hook reports that URL when one of Codex's own configuration files for
// the folder still writes it, so it is read where it already is and never stored a second time.

const maxCodexConfigBytes = 1 << 20

// codexConfigLookupTime bounds reading Codex's configuration files inside a tool hook. A variable so tests can raise it.
var codexConfigLookupTime = 25 * time.Millisecond

// urlMarker stands for a server's listed URL where the URL itself may not be written.
func urlMarker(key, listed string) string {
	sum := sha256.Sum256([]byte(key + "\x00" + listed))
	return hex.EncodeToString(sum[:])
}

// markerFor is the marker of a listed URL the cache cannot hold as listed; empty when the cached URL is the listed one
// or the listed one is no network address.
func markerFor(key, listed, cached string) string {
	if listed == "" || listed == cached {
		return ""
	}
	u, err := url.Parse(listed)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	switch u.Scheme {
	case "http", "https", "ws", "wss":
		return urlMarker(key, listed)
	}
	return ""
}

// codexServerURL is the URL to report for a listed server: the listed one, as Codex's configuration writes it, else the
// cached one (cut to its identifying parts, empty when those cannot identify the server).
func codexServerURL(dir, key string, s codexServer) string {
	if s.Marker == "" {
		return s.URL
	}
	found := make(chan string, 1)
	go func() { found <- configuredCodexURL(mcpConfigFiles(codexHome(), dir), key, s.Marker) }()
	select {
	case u := <-found:
		if u != "" {
			return u
		}
	case <-time.After(codexConfigLookupTime):
	}
	return s.URL
}

// configuredCodexURL is the string in one of files that marker stands for. Only a string equal to the URL Codex
// listed for the key matches, so where it sits in the file does not matter.
func configuredCodexURL(files []string, key, marker string) string {
	for _, path := range files {
		for _, s := range tomlStrings(readCodexConfig(path)) {
			if strings.Contains(s, "://") && urlMarker(key, s) == marker {
				return s
			}
		}
	}
	return ""
}

func readCodexConfig(path string) []byte {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxCodexConfigBytes {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxCodexConfigBytes+1))
	if err != nil || len(raw) > maxCodexConfigBytes {
		return nil
	}
	return raw
}

// tomlStrings is every single-line string of a TOML document, decoded. Comments and multi-line strings are skipped.
func tomlStrings(raw []byte) []string {
	var out []string
	for i := 0; i < len(raw); {
		switch c := raw[i]; c {
		case '#':
			for i < len(raw) && raw[i] != '\n' {
				i++
			}
		case '"', '\'':
			if bytes.HasPrefix(raw[i:], []byte{c, c, c}) {
				end := bytes.Index(raw[i+3:], []byte{c, c, c})
				if end < 0 {
					return out
				}
				i += end + 6
				continue
			}
			s, next, ok := tomlString(raw, i)
			if ok {
				out = append(out, s)
			}
			i = next
		default:
			i++
		}
	}
	return out
}

// tomlString decodes the single-line string that opens at raw[i]. next is where to read on.
func tomlString(raw []byte, i int) (s string, next int, ok bool) {
	quote := raw[i]
	var b strings.Builder
	ok = true
	for j := i + 1; j < len(raw); j++ {
		switch c := raw[j]; {
		case c == '\n':
			return "", j + 1, false
		case c == quote:
			return b.String(), j + 1, ok && utf8.ValidString(b.String())
		case c == '\\' && quote == '"':
			r, size := tomlEscape(raw[j+1:])
			if size == 0 {
				// Unknown escape: the string is not usable, but its end still is.
				ok = false
				j++
				continue
			}
			b.WriteRune(r)
			j += size
		default:
			b.WriteByte(c)
		}
	}
	return "", len(raw), false
}

// tomlEscape decodes the escape after a backslash; size is how many bytes it takes, 0 when it is not one.
func tomlEscape(rest []byte) (r rune, size int) {
	if len(rest) == 0 {
		return 0, 0
	}
	switch rest[0] {
	case 'b':
		return '\b', 1
	case 't':
		return '\t', 1
	case 'n':
		return '\n', 1
	case 'f':
		return '\f', 1
	case 'r':
		return '\r', 1
	case 'e':
		return 0x1b, 1
	case '"':
		return '"', 1
	case '\\':
		return '\\', 1
	}
	digits := map[byte]int{'x': 2, 'u': 4, 'U': 8}[rest[0]]
	if digits == 0 || len(rest) < 1+digits {
		return 0, 0
	}
	n, err := strconv.ParseUint(string(rest[1:1+digits]), 16, 32)
	if err != nil || n > utf8.MaxRune {
		return 0, 0
	}
	r = rune(n)
	if !utf8.ValidRune(r) {
		return 0, 0
	}
	return r, 1 + digits
}
