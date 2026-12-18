package main

import (
	"crypto/sha1"
	"encoding/hex"
	"os"
	"strings"
)

// Codex exposes MCP tool names as mcp__<server>__<tool>. Match the folded
// server name against the current listing and accept a unique configured key;
// the rest of the name after mcp__<server>__ is the tool's own name, which may
// itself contain "__".

// codexServer is one server of `codex mcp list --json`, cut to what the plugin may send: never its headers, env,
// command or arguments.
type codexServer struct {
	Transport string `json:"transport"`     // stdio, streamable_http, ...
	URL       string `json:"url,omitempty"` // scheme://host[:port]/path
	Enabled   bool   `json:"enabled"`
	// Marker stands for the listed URL when URL is not it (urlMarker).
	Marker string `json:"marker,omitempty"`
}

// mcpServerMatch is the configured server an MCP hook tool name resolves to.
type mcpServerMatch struct {
	dir       string
	key       string // config key
	namespace string // the name the hook shows for the server, e.g. mcp__docs
	server    codexServer
}

// resolveMCPServer is the configured server an MCP call goes to, when the plugin can tell which one it is.
func resolveMCPServer(in hookInput) (mcpServerMatch, bool) {
	if !strings.HasPrefix(in.ToolName, codexMCPPrefix) {
		return mcpServerMatch{}, false
	}
	dir := strings.TrimSpace(in.Cwd)
	if dir == "" {
		dir, _ = os.Getwd()
	}
	servers, ok := codexServersFor(dir)
	if !ok {
		return mcpServerMatch{}, false
	}
	key, namespace, ok := matchCodexServer(in.ToolName, servers)
	if !ok {
		return mcpServerMatch{}, false
	}
	return mcpServerMatch{dir: dir, key: key, namespace: namespace, server: servers[key]}, true
}

// stampMCPServer adds the server an MCP call goes to under attributes.tool: server (its config key), and server_url or
// server_transport "stdio". The URL is the one Codex's own configuration writes, as written; a URL known only from
// Codex's listing is cut to scheme, host, port and path (a query string or user info can hold a token). A stdio
// command line is never sent: its arguments can hold secrets.
func stampMCPServer(attrs map[string]any, m mcpServerMatch) {
	tool, _ := attrs["tool"].(map[string]any)
	if tool == nil {
		tool = map[string]any{}
	}
	tool["server"] = m.key
	if u := placementURL(codexServerURL(m.dir, m.key, m.server)); u != "" {
		tool["server_url"] = u
	} else if m.server.Transport == "stdio" {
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

// matchCodexServer is the one enabled server whose folded name the tool name starts with (followed by "__"), and that
// folded name; false when none or more than one could have produced the name.
func matchCodexServer(toolName string, servers map[string]codexServer) (key, namespace string, ok bool) {
	var found []string
	for ns, keys := range codexHookNamespaces(servers) {
		if strings.HasPrefix(toolName, ns+"__") {
			found = append(found, keys...)
			namespace = ns
		}
	}
	if len(found) != 1 {
		return "", "", false
	}
	return found[0], namespace, true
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
