package main

import (
	"crypto/sha1"
	"encoding/hex"
	"net/url"
	"os"
	"strings"
)

// Codex exposes MCP tool names as mcp__<server>__<tool>. Match the folded
// server name against the current listing and accept a unique configured key.

// codexServer is one server of `codex mcp list --json`, cut to what the plugin may send: never its headers, env,
// command or arguments.
type codexServer struct {
	Transport string `json:"transport"`     // stdio, streamable_http, ...
	URL       string `json:"url,omitempty"` // scheme://host[:port]/path
	Enabled   bool   `json:"enabled"`
}

// stampMCPServer adds the server an MCP call goes to under attributes.tool, when the plugin can tell which configured
// server it is: server (its config key), and server_url (scheme, host, port and path; a query string or user info can
// hold a token) or server_transport "stdio". A stdio command line is never sent: its arguments can hold secrets.
func stampMCPServer(attrs map[string]any, in hookInput) {
	if !strings.HasPrefix(in.ToolName, codexMCPPrefix) {
		return
	}
	dir := strings.TrimSpace(in.Cwd)
	if dir == "" {
		dir, _ = os.Getwd()
	}
	servers, ok := codexServersFor(dir)
	if !ok {
		return
	}
	key, ok := matchCodexServer(in.ToolName, servers)
	if !ok {
		return
	}
	s := servers[key]
	tool, _ := attrs["tool"].(map[string]any)
	if tool == nil {
		tool = map[string]any{}
	}
	tool["server"] = key
	switch {
	case s.URL != "":
		tool["server_url"] = s.URL
	case s.Transport == "stdio":
		tool["server_transport"] = "stdio"
	}
	attrs["tool"] = tool
}

const (
	codexMCPPrefix = "mcp__"
	// codexAppsServer is the server Codex registers itself for ChatGPT's apps: it overrides a configured server of that
	// name, and list doesn't show it.
	codexAppsServer = "codex_apps"
)

// matchCodexServer is the one enabled server whose folded name the tool name starts with (followed by "__"); false when
// none or more than one could have produced the name.
func matchCodexServer(toolName string, servers map[string]codexServer) (string, bool) {
	var found []string
	for namespace, keys := range codexHookNamespaces(servers) {
		if strings.HasPrefix(toolName, namespace+"__") {
			found = append(found, keys...)
		}
	}
	if len(found) != 1 {
		return "", false
	}
	return found[0], true
}

// codexHookNamespaces maps every name a hook can show for a server to the config keys it can stand for. Codex
// (codex-rs/codex-mcp/src/tools.rs and core/src/tools/handlers/mcp.rs, checked against Codex 0.172.0):
//   - replaces every character outside [A-Za-z0-9_] in the key with "_" and puts "mcp__" in front, unless the result
//     already starts with it;
//   - when two servers end up with the same name, appends "_" and the first 12 hex digits of the SHA-1 of the key,
//     a NUL byte, the key again and a NUL byte, to each;
//   - trims trailing "_" when it joins the name and the tool for the hook.
//
// Codex suffixes only servers that have tools, so a colliding key also keeps its plain name, which then stands for both
// keys and resolves to neither.
func codexHookNamespaces(servers map[string]codexServer) map[string][]string {
	byNamespace := map[string][]string{}
	for key, s := range servers {
		if !s.Enabled || key == codexAppsServer {
			continue
		}
		namespace := codexCallableNamespace(key)
		byNamespace[namespace] = append(byNamespace[namespace], key)
	}
	out := map[string][]string{}
	for namespace, keys := range byNamespace {
		plain := strings.TrimRight(namespace, "_")
		out[plain] = append(out[plain], keys...)
		if len(keys) < 2 {
			continue
		}
		for _, key := range keys {
			sum := sha1.Sum([]byte(key + "\x00" + key + "\x00"))
			suffixed := strings.TrimRight(namespace+"_"+hex.EncodeToString(sum[:])[:12], "_")
			out[suffixed] = append(out[suffixed], key)
		}
	}
	return out
}

// codexCallableNamespace is Codex's model-visible namespace of a server key, before collisions and the hook's trim.
func codexCallableNamespace(key string) string {
	var b strings.Builder
	for _, r := range key {
		if r < 0x80 && (r == '_' || ('a' <= r && r <= 'z') || ('A' <= r && r <= 'Z') || ('0' <= r && r <= '9')) {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	namespace := b.String()
	if namespace == "" {
		namespace = "_"
	}
	if strings.HasPrefix(namespace, codexMCPPrefix) {
		return namespace
	}
	return codexMCPPrefix + namespace
}

// serverURL is raw as scheme://host[:port]/path, lower-case scheme and host; "" for anything that is not an http(s) or
// ws(s) URL with a host.
func serverURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "http", "https", "ws", "wss":
	default:
		return ""
	}
	return (&url.URL{Scheme: scheme, Host: strings.ToLower(u.Host), Path: u.Path}).String()
}
