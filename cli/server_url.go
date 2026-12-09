package main

import (
	"net/url"
	"strings"
)

// serverURL returns an endpoint suitable for a connector cache or hook report.
// names are independently reported connection and tool names.
func serverURL(raw string, names ...string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" {
		return ""
	}
	switch u.Scheme {
	case "http", "https", "ws", "wss":
	default:
		return ""
	}
	path := u.EscapedPath()
	if strings.Contains(path, "%") {
		return ""
	}
	segments := strings.Split(path, "/")
	labels := strings.Split(u.Hostname(), ".")
	for i := 1; i < len(segments); i++ {
		if segments[i] == "" && i == len(segments)-1 {
			continue
		}
		segment, _, _ := strings.Cut(segments[i], ";")
		if !identifyingSegment(segment, names, labels) {
			return ""
		}
		segments[i] = segment
	}
	return (&url.URL{Scheme: u.Scheme, Host: strings.ToLower(u.Host), Path: strings.Join(segments, "/")}).String()
}

func identifyingSegment(segment string, names, hostLabels []string) bool {
	const identifierChars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-"
	if segment == "" || strings.Trim(segment, identifierChars) != "" {
		return false
	}
	switch segment {
	case "api", "mcp", "sse", "rpc", "tools", "messages", "connect", "stream", "v1", "v2", "anthropic":
		return true
	}
	for _, name := range names {
		if strings.EqualFold(segment, name) {
			return true
		}
	}
	for _, label := range hostLabels {
		if strings.EqualFold(segment, label) {
			return true
		}
	}
	return false
}
