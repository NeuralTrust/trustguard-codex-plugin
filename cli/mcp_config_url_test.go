package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// A loaded test machine must not turn a slow file read into a missing URL.
func init() { codexConfigLookupTime = 10 * time.Second }

func TestTOMLStrings(t *testing.T) {
	doc := `# url = "https://comment.invalid/a/mcp"
[mcp_servers.work]
url = "https://fixture.invalid/a/mcp" # "https://trailing.invalid/mcp"
literal = 'https://fixture.invalid/b\mcp'
escaped = "tab\tquote\"slash\\ é \x41"
unknown = "bad \q escape"
beyond = "\U00110000"
huge = "\UFFFFFFFF"
open = "no end
after = "next line is read"
block = """
url = "https://inside.invalid/mcp"
"""
last = 'kept'
`
	want := []string{"https://fixture.invalid/a/mcp", `https://fixture.invalid/b\mcp`, "tab\tquote\"slash\\ é A", "next line is read", "kept"}
	if got := tomlStrings([]byte(doc)); !reflect.DeepEqual(got, want) {
		t.Fatalf("want %q, got %q", want, got)
	}
	if got := tomlStrings([]byte(`a = """never closed`)); len(got) != 0 {
		t.Fatalf("an unterminated block yields nothing, got %q", got)
	}
}

// A gateway URL carries the consumer's code in its path: the cache cannot hold it, Codex's configuration already does.
const gatewayURL = "http://localhost:8082/AbCd1234/mcp"

func listOf(name, url string) string {
	return `[{"name": "` + name + `", "enabled": true, "transport": {"type": "streamable_http", "url": "` + url + `"}}]`
}

func writeConfig(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// toolSent runs one PreToolUse hook for mcp__<namespace>__echo in dir and returns attributes.tool.
func toolSent(t *testing.T, namespace, dir string) map[string]any {
	t.Helper()
	srv, captured := stubGuard(t, EvaluateResponse{Status: "allow"})
	_ = invokeHook(t, testConfig(srv.URL), map[string]any{
		"hook_event_name": "PreToolUse", "tool_name": "mcp__" + namespace + "__echo", "cwd": dir,
	})
	tool, _ := toolAttrs(t, captured)
	return tool
}

func cacheText(t *testing.T, dir string) string {
	t.Helper()
	raw, err := os.ReadFile(mcpCachePath(codexHome(), dir))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestConfiguredURLIsSentAsWrittenAndNeverCached(t *testing.T) {
	for name, tc := range map[string]struct {
		listed, config string
	}{
		"user config":       {gatewayURL, "[mcp_servers.gateway-work]\nurl = \"" + gatewayURL + "\"\n"},
		"literal string":    {gatewayURL, "[mcp_servers.gateway-work]\nurl = '" + gatewayURL + "'\n"},
		"inline table":      {gatewayURL, "mcp_servers = { gateway-work = { url = \"" + gatewayURL + "\" } }\n"},
		"query and account": {"https://Team:SECRET_P@fixture.invalid/mcp?key=SECRET_Q", "[mcp_servers.gateway-work]\nurl = \"https://Team:SECRET_P@fixture.invalid/mcp?key=SECRET_Q\"\n"},
	} {
		t.Run(name, func(t *testing.T) {
			fakeCodex(t, listOf("gateway-work", tc.listed), 0)
			t.Setenv("TRUSTGUARD_CODEX_CACHE_DIR", t.TempDir())
			writeConfig(t, filepath.Join(codexHome(), "config.toml"), tc.config)
			dir := t.TempDir()
			for _, run := range []string{"listing", "cache"} {
				tool := toolSent(t, "gateway_work", dir)
				want := gatewayURL
				if name == "query and account" {
					want = "https://fixture.invalid/mcp"
				}
				if len(tool) != 2 || tool["server"] != "gateway-work" || tool["server_url"] != want {
					t.Fatalf("%s: want the configured route, got %v", run, tool)
				}
			}
			if text := cacheText(t, dir); strings.Contains(text, "AbCd1234") || strings.Contains(text, "SECRET") {
				t.Fatal("the cache holds part of a URL it must not keep")
			}
		})
	}
}

func TestProjectConfigURLIsSentAsWritten(t *testing.T) {
	fakeCodex(t, listOf("gateway-work", gatewayURL), 0)
	t.Setenv("TRUSTGUARD_CODEX_CACHE_DIR", t.TempDir())
	root := t.TempDir()
	dir := filepath.Join(root, "a", "b")
	writeConfig(t, filepath.Join(dir, "placeholder"), "")
	writeConfig(t, filepath.Join(root, ".codex", "config.toml"), "[mcp_servers.gateway-work]\nurl = \""+gatewayURL+"\"\n")
	if tool := toolSent(t, "gateway_work", dir); tool["server_url"] != gatewayURL {
		t.Fatalf("want the project configuration's URL, got %v", tool)
	}
}

func TestURLNotInConfigurationIsNotSent(t *testing.T) {
	for name, config := range map[string]string{
		"no configuration file": "",
		"another URL":           "[mcp_servers.gateway-work]\nurl = \"http://localhost:8082/ZyXw9876/mcp\"\n",
		"only in a comment":     "# url = \"" + gatewayURL + "\"\n",
		"only in a text block":  "notes = \"\"\"\nurl = \"" + gatewayURL + "\"\n\"\"\"\n",
		"another spelling":      "[mcp_servers.gateway-work]\nurl = \"" + gatewayURL + "/\"\n",
	} {
		t.Run(name, func(t *testing.T) {
			fakeCodex(t, listOf("gateway-work", gatewayURL), 0)
			t.Setenv("TRUSTGUARD_CODEX_CACHE_DIR", t.TempDir())
			if config != "" {
				writeConfig(t, filepath.Join(codexHome(), "config.toml"), config)
			}
			dir := t.TempDir()
			tool := toolSent(t, "gateway_work", dir)
			if len(tool) != 1 || tool["server"] != "gateway-work" {
				t.Fatalf("want the server's name alone, got %v", tool)
			}
			if strings.Contains(cacheText(t, dir), "AbCd1234") {
				t.Fatal("the cache holds part of a URL it must not keep")
			}
		})
	}
}

func TestOrdinaryURLNeedsNoConfigurationRead(t *testing.T) {
	fakeCodex(t, listOf("docs", "https://mcp.docs.example.test/mcp"), 0)
	t.Setenv("TRUSTGUARD_CODEX_CACHE_DIR", t.TempDir())
	dir := t.TempDir()
	if tool := toolSent(t, "docs", dir); tool["server_url"] != "https://mcp.docs.example.test/mcp" {
		t.Fatalf("want the listed URL, got %v", tool)
	}
	if strings.Contains(cacheText(t, dir), "marker") {
		t.Fatal("a URL the cache holds as listed needs no marker")
	}
}
