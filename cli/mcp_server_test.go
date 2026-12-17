package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestMain keeps every test away from the real Codex CLI and the real cache: no Codex binary unless a test installs a
// fake one, no detached refresh, a temporary cache folder.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "trustguard-codex-test-cache-")
	if err != nil {
		panic(err)
	}
	os.Setenv("TRUSTGUARD_CODEX_CACHE_DIR", dir)
	codexBinary = func() string { return "" }
	startMCPRefresh = func(string) error { return nil }
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

// fakeListJSON is what `codex mcp list --json` prints, with secrets where the real output can carry them.
const fakeListJSON = `[
  {"name": "docs", "enabled": true, "transport": {"type": "streamable_http",
    "url": "https://User:SECRET_P@mcp.docs.example.test/mcp?token=SECRET_Q#frag",
    "http_headers": {"Authorization": "Bearer SECRET_H"}, "bearer_token_env_var": null}},
  {"name": "probe-stdio", "enabled": true, "transport": {"type": "stdio", "command": "python3",
    "args": ["--api-key", "SECRET_ARG"], "env": {"K": "SECRET_ENV"}}},
  {"name": "off", "enabled": false, "transport": {"type": "streamable_http", "url": "https://off.example/mcp"}}
]`

// fakeCodex installs a fake `codex` that prints out after sleeping, counting its runs in the returned file. It also
// points CODEX_HOME at a temporary folder, so the config stamps are the test's own.
func fakeCodex(t *testing.T, out string, sleep time.Duration) (runs string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fake codex is a shell script")
	}
	dir := t.TempDir()
	runs = filepath.Join(dir, "runs")
	script := fmt.Sprintf("#!/bin/sh\necho run >> %q\nsleep %.3f\ncat <<'JSON'\n%s\nJSON\n", runs, sleep.Seconds(), out)
	bin := filepath.Join(dir, "codex")
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	// The budget is TestSlowListSendsNoServerAndRefreshesInBackground's subject; elsewhere a fake that macOS scans on
	// its first run must not miss it.
	prev, prevBudget := codexBinary, mcpListBudget
	codexBinary = func() string { return bin }
	mcpListBudget = 10 * time.Second
	t.Cleanup(func() { codexBinary, mcpListBudget = prev, prevBudget })
	t.Setenv("CODEX_HOME", t.TempDir())
	return runs
}

func countRuns(t *testing.T, runs string) int {
	t.Helper()
	raw, err := os.ReadFile(runs)
	if err != nil {
		return 0
	}
	return strings.Count(string(raw), "run\n")
}

func toolAttrs(t *testing.T, captured *map[string]any) (map[string]any, bool) {
	t.Helper()
	attrs, _ := (*captured)["attributes"].(map[string]any)
	tool, ok := attrs["tool"].(map[string]any)
	return tool, ok
}

func noSecrets(t *testing.T, v any) {
	t.Helper()
	raw, _ := json.Marshal(v)
	if strings.Contains(string(raw), "SECRET") {
		t.Fatalf("a secret reached the request or cache: %s", raw)
	}
}

func TestCodexHookNamespaces(t *testing.T) {
	cases := map[string]string{
		"github":    "mcp__github",
		"my-server": "mcp__my_server",
		"foo-":      "mcp__foo",
		"a.b/c":     "mcp__a_b_c",
		"mcp__x":    "mcp__x",
		"café":      "mcp__caf",
	}
	for key, want := range cases {
		got := codexHookNamespaces(map[string]codexServer{key: {Enabled: true}})
		if keys := got[want]; len(got) != 1 || len(keys) != 1 || keys[0] != key {
			t.Errorf("%q: want namespace %q, got %v", key, want, got)
		}
	}
}

func TestMatchCodexServer(t *testing.T) {
	servers := map[string]codexServer{
		"github":     {Enabled: true},
		"a":          {Enabled: true},
		"a__b":       {Enabled: true},
		"off":        {Enabled: false},
		"codex_apps": {Enabled: true},
		"probe-x":    {Enabled: true},
		"probe_x":    {Enabled: true},
	}
	ns := codexHookNamespaces(servers)
	var suffixed string
	for n, keys := range ns {
		if strings.HasPrefix(n, "mcp__probe_x_") && len(keys) == 1 && keys[0] == "probe-x" {
			suffixed = n
		}
	}
	cases := []struct {
		tool, want string
	}{
		{"mcp__github__create_issue", "github"},
		{"mcp__a__x", "a"},
		{"mcp__a__b__c", ""},                // server a's tool b__c, or server a__b's tool c
		{"mcp__off__t", ""},                 // disabled: Codex exposes none of its tools
		{"mcp__codex_apps__mail__list", ""}, // ChatGPT's apps: Codex's own server, not the config's
		{"mcp__probe_x__echo", ""},          // two keys fold to probe_x
		{suffixed + "__echo", "probe-x"},    // Codex's collision suffix tells them apart
		{"mcp__unknown__t", ""},             // not in the current listing
	}
	for _, c := range cases {
		got, namespace, ok := matchCodexServer(c.tool, servers)
		if (c.want == "") == ok || got != c.want {
			t.Errorf("%s: want %q, got %q (%v)", c.tool, c.want, got, ok)
		}
		if ok && !strings.HasPrefix(c.tool, namespace+"__") {
			t.Errorf("%s: namespace %q is not the name's prefix", c.tool, namespace)
		}
	}
}

func TestServerURL(t *testing.T) {
	cases := map[string]string{
		"https://User:SECRET@MCP.Example.test:8443/api/mcp?token=SECRET#fragment": "https://mcp.example.test:8443/api/mcp",
		"https://fixture.invalid/mcp;SECRET/echo":                                 "https://fixture.invalid/mcp/echo",
		"https://fixture.invalid/;SECRET/mcp":                                     "",
		"https://fixture.invalid/mcp/opaque-marker":                               "",
		"https://fixture.invalid/%2f/mcp":                                         "",
		"ftp://fixture.invalid/mcp":                                               "",
		"not a url":                                                               "",
	}
	for raw, want := range cases {
		if got := serverURL(raw, "echo"); got != want {
			t.Errorf("unexpected projection for fixture: want %q, got %q", want, got)
		}
	}
}

func TestPersistedMCPURLs(t *testing.T) {
	home, dir := t.TempDir(), t.TempDir()
	t.Setenv("TRUSTGUARD_CODEX_CACHE_DIR", t.TempDir())
	fixture := func() codexServerCache {
		return codexServerCache{CodexHome: home, Dir: dir, Servers: map[string]codexServer{
			"echo":  {Transport: "streamable_http", Enabled: true, URL: "https://fixture.invalid/mcp;SECRET/echo?token=SECRET"},
			"other": {Transport: "streamable_http", Enabled: true, URL: "https://fixture.invalid/mcp/SECRET"},
		}}
	}
	check := func() {
		t.Helper()
		c, ok := loadMCPCache(home, dir)
		if !ok || c.Servers["other"].URL != "" || c.Servers["echo"].URL != "https://fixture.invalid/mcp/echo" {
			t.Fatal("cached server endpoints were not projected")
		}
		raw, err := os.ReadFile(mcpCachePath(home, dir))
		if err != nil || strings.Contains(string(raw), "SECRET") {
			t.Fatal("unexpected contents of cache file")
		}
	}
	legacy := cacheFilePath(home, dir, "codex-mcp-servers-")
	raw, err := json.Marshal(fixture())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacy, raw, 0600); err != nil {
		t.Fatal(err)
	}
	check()
	if _, err := os.Stat(legacy); !os.IsNotExist(err) {
		t.Fatal("legacy cache was not retired")
	}
	if err := storeMCPCache(fixture()); err != nil {
		t.Fatal(err)
	}
	check()
	newer := fixture()
	delete(newer.Servers, "other")
	if err := storeMCPCache(newer); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacy, raw, 0600); err != nil {
		t.Fatal(err)
	}
	got, ok := loadMCPCache(home, dir)
	if _, present := got.Servers["other"]; !ok || present {
		t.Fatal("an older listing replaced the current cache")
	}

}

func TestPreToolUseStampsResolvedServer(t *testing.T) {
	fakeCodex(t, fakeListJSON, 0)
	srv, captured := stubGuard(t, EvaluateResponse{Status: "allow"})
	dir := t.TempDir()

	_ = invokeHook(t, testConfig(srv.URL), map[string]any{
		"hook_event_name": "PreToolUse", "tool_name": "mcp__docs__ask_question", "cwd": dir,
		"tool_input": map[string]any{"q": "x"},
	})
	tool, _ := toolAttrs(t, captured)
	if len(tool) != 2 || tool["server"] != "docs" || tool["server_url"] != "https://mcp.docs.example.test/mcp" {
		t.Fatalf("want docs and its URL without user info, query or fragment, got %v", tool)
	}
	noSecrets(t, *captured)

	_ = invokeHook(t, testConfig(srv.URL), map[string]any{
		"hook_event_name": "PreToolUse", "tool_name": "mcp__probe_stdio__echo", "cwd": dir,
		"tool_input": map[string]any{"text": "a"},
	})
	tool, _ = toolAttrs(t, captured)
	if len(tool) != 2 || tool["server"] != "probe-stdio" || tool["server_transport"] != "stdio" {
		t.Fatalf("want probe-stdio as stdio, got %v", tool)
	}
	noSecrets(t, *captured)
}

func TestPostToolUseStampsResolvedServer(t *testing.T) {
	fakeCodex(t, fakeListJSON, 0)
	srv, captured := stubGuard(t, EvaluateResponse{Status: "allow"})
	_ = invokeHook(t, testConfig(srv.URL), map[string]any{
		"hook_event_name": "PostToolUse", "tool_name": "mcp__docs__ask_question", "cwd": t.TempDir(),
		"tool_response": "an answer",
	})
	tool, _ := toolAttrs(t, captured)
	if tool["name"] != "ask_question" || tool["server"] != "docs" || tool["server_url"] != "https://mcp.docs.example.test/mcp" {
		t.Fatalf("want tool name and server, got %v", tool)
	}
}

// demoListJSON lists one server whose tools have "__" in their own names.
const demoListJSON = `[
  {"name": "demo", "enabled": true, "transport": {"type": "streamable_http", "url": "https://demo.example.test/mcp"}}
]`

func TestToolNamesWithDoubleUnderscoreKeepTheirName(t *testing.T) {
	fakeCodex(t, demoListJSON, 0)
	srv, captured := stubGuard(t, EvaluateResponse{Status: "allow"})
	for hook, want := range map[string]string{
		"mcp__demo__read__notes":  "read__notes",
		"mcp__demo__write__notes": "write__notes",
		"mcp__demo__notes":        "notes",
	} {
		_ = invokeHook(t, testConfig(srv.URL), map[string]any{
			"hook_event_name": "PreToolUse", "tool_name": hook, "cwd": t.TempDir(),
			"tool_input": map[string]any{"q": "x"},
		})
		params := (*captured)["payload"].(map[string]any)["params"].(map[string]any)
		if params["name"] != want {
			t.Errorf("PreToolUse %s: params.name = %v, want %s", hook, params["name"], want)
		}
		if tool, _ := toolAttrs(t, captured); tool["server"] != "demo" {
			t.Errorf("PreToolUse %s: want server demo, got %v", hook, tool)
		}

		_ = invokeHook(t, testConfig(srv.URL), map[string]any{
			"hook_event_name": "PostToolUse", "tool_name": hook, "cwd": t.TempDir(),
			"tool_response": "an answer",
		})
		if tool, _ := toolAttrs(t, captured); tool["name"] != want || tool["server"] != "demo" {
			t.Errorf("PostToolUse %s: want name %s and server demo, got %v", hook, want, tool)
		}
	}
}

func TestUnresolvedServerKeepsToolNameAfterFirstSeparator(t *testing.T) {
	fakeCodex(t, demoListJSON, 0)
	srv, captured := stubGuard(t, EvaluateResponse{Status: "allow"})
	_ = invokeHook(t, testConfig(srv.URL), map[string]any{
		"hook_event_name": "PostToolUse", "tool_name": "mcp__unknown__read__notes", "cwd": t.TempDir(),
		"tool_response": "an answer",
	})
	if tool, _ := toolAttrs(t, captured); len(tool) != 1 || tool["name"] != "read__notes" {
		t.Fatalf("want only name read__notes, got %v", tool)
	}
}

func TestUnresolvedServerAddsNothing(t *testing.T) {
	fakeCodex(t, fakeListJSON, 0)
	srv, captured := stubGuard(t, EvaluateResponse{Status: "allow"})
	for _, name := range []string{"mcp__probe_dyn__echo", "mcp__codex_apps__mail__list_labels", "mcp__off__t"} {
		_ = invokeHook(t, testConfig(srv.URL), map[string]any{
			"hook_event_name": "PreToolUse", "tool_name": name, "cwd": t.TempDir(),
		})
		if tool, ok := toolAttrs(t, captured); ok {
			t.Fatalf("%s: an unresolved MCP call must not stamp attributes.tool, got %v", name, tool)
		}
	}
}

func TestCacheReusedUntilConfigChanges(t *testing.T) {
	runs := fakeCodex(t, fakeListJSON, 0)
	srv, captured := stubGuard(t, EvaluateResponse{Status: "allow"})
	dir := t.TempDir()
	call := func() {
		_ = invokeHook(t, testConfig(srv.URL), map[string]any{
			"hook_event_name": "PreToolUse", "tool_name": "mcp__docs__ask_question", "cwd": dir,
		})
		if tool, _ := toolAttrs(t, captured); tool["server"] != "docs" {
			t.Fatalf("want docs, got %v", tool)
		}
	}
	call()
	call()
	if n := countRuns(t, runs); n != 1 {
		t.Fatalf("second call must use the cache: %d runs", n)
	}
	cache, ok := loadMCPCache(codexHome(), dir)
	if !ok {
		t.Fatal("no cache written")
	}
	noSecrets(t, cache)

	// A project config appears in the folder: the cache is stale.
	if err := os.MkdirAll(filepath.Join(dir, ".codex"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".codex", "config.toml"), []byte("# x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	call()
	if n := countRuns(t, runs); n != 2 {
		t.Fatalf("a new project config must refresh the cache: %d runs", n)
	}

	// The user config changes: stale again.
	user := filepath.Join(codexHome(), "config.toml")
	if err := os.WriteFile(user, []byte("# y\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	call()
	if n := countRuns(t, runs); n != 3 {
		t.Fatalf("a user config change must refresh the cache: %d runs", n)
	}
}

func TestSlowListSendsNoServerAndRefreshesInBackground(t *testing.T) {
	fakeCodex(t, fakeListJSON, 2*time.Second)
	prevBudget, prevStart := mcpListBudget, startMCPRefresh
	mcpListBudget = 100 * time.Millisecond
	var started []string
	startMCPRefresh = func(dir string) error { started = append(started, dir); return nil }
	t.Cleanup(func() { mcpListBudget, startMCPRefresh = prevBudget, prevStart })

	srv, captured := stubGuard(t, EvaluateResponse{Status: "allow"})
	dir := t.TempDir()
	begin := time.Now()
	_ = invokeHook(t, testConfig(srv.URL), map[string]any{
		"hook_event_name": "PreToolUse", "tool_name": "mcp__docs__ask_question", "cwd": dir,
	})
	if took := time.Since(begin); took > time.Second {
		t.Fatalf("the hook waited %s for a slow list", took)
	}
	if tool, ok := toolAttrs(t, captured); ok {
		t.Fatalf("want no server on a timeout, got %v", tool)
	}
	if len(started) != 1 || started[0] != dir {
		t.Fatalf("want one background refresh of %s, got %v", dir, started)
	}
}

// recordRefreshes replaces the detached refresh with a recorder of the folders it was started for.
func recordRefreshes(t *testing.T) *[]string {
	t.Helper()
	started := &[]string{}
	prev := startMCPRefresh
	startMCPRefresh = func(dir string) error { *started = append(*started, dir); return nil }
	t.Cleanup(func() { startMCPRefresh = prev })
	return started
}

func sessionStart(t *testing.T, srvURL, dir string) {
	t.Helper()
	_ = invokeHook(t, testConfig(srvURL), map[string]any{"hook_event_name": "SessionStart", "source": "startup", "cwd": dir})
}

func TestSessionStartWaitsForAFirstCache(t *testing.T) {
	t.Setenv("CI", "") // SessionStart never waits under CI, which GitHub Actions sets
	runs := fakeCodex(t, fakeListJSON, 0)
	started := recordRefreshes(t)
	srv, captured := stubGuard(t, EvaluateResponse{Status: "allow"})
	dir := t.TempDir()

	sessionStart(t, srv.URL, dir)
	if len(*captured) != 0 {
		t.Fatalf("SessionStart must not call TrustGuard, sent %v", *captured)
	}
	if c, ok := loadMCPCache(codexHome(), dir); !ok || c.Servers["docs"].URL == "" {
		t.Fatalf("want the cache written before SessionStart returns, got %+v", c)
	}
	if n := countRuns(t, runs); n != 1 || len(*started) != 0 {
		t.Fatalf("want one list run in the hook and no background refresh: %d runs, refreshes %v", n, *started)
	}
}

func TestSessionStartWithAFreshCacheRefreshesInBackground(t *testing.T) {
	t.Setenv("CI", "")
	runs := fakeCodex(t, fakeListJSON, 0)
	started := recordRefreshes(t)
	srv, _ := stubGuard(t, EvaluateResponse{Status: "allow"})
	dir := t.TempDir()

	sessionStart(t, srv.URL, dir) // first cache
	sessionStart(t, srv.URL, dir)
	if n := countRuns(t, runs); n != 1 {
		t.Fatalf("with a fresh cache SessionStart must not run list itself: %d runs", n)
	}
	if len(*started) != 1 || (*started)[0] != dir {
		t.Fatalf("want one background refresh of %s, got %v", dir, *started)
	}
}

func TestSessionStartInCINeverWaits(t *testing.T) {
	t.Setenv("CI", "true")
	runs := fakeCodex(t, fakeListJSON, 0)
	started := recordRefreshes(t)
	srv, _ := stubGuard(t, EvaluateResponse{Status: "allow"})
	dir := t.TempDir()

	sessionStart(t, srv.URL, dir)
	if n := countRuns(t, runs); n != 0 {
		t.Fatalf("in CI SessionStart must not wait for list: %d runs", n)
	}
	if len(*started) != 1 || (*started)[0] != dir {
		t.Fatalf("want one background refresh of %s, got %v", dir, *started)
	}
}

func TestRefreshSubcommand(t *testing.T) {
	runs := fakeCodex(t, fakeListJSON, 0)
	dir := t.TempDir()
	if err := runMCPRefresh([]string{dir}); err != nil {
		t.Fatal(err)
	}
	cache, ok := loadMCPCache(codexHome(), dir)
	if !ok || cache.Servers["docs"].URL != "https://mcp.docs.example.test/mcp" || cache.Servers["probe-stdio"].Transport != "stdio" {
		t.Fatalf("want the listed servers cached, got %+v", cache)
	}
	noSecrets(t, cache)
	if _, err := os.Stat(mcpLockPath(codexHome(), dir)); !os.IsNotExist(err) {
		t.Fatalf("lock left behind: %v", err)
	}

	// Another refresh of the folder holds the lock: this one does nothing.
	unlock, ok := lockMCPRefresh(codexHome(), dir)
	if !ok {
		t.Fatal("lock not taken")
	}
	defer unlock()
	if err := runMCPRefresh([]string{dir}); err != nil {
		t.Fatal(err)
	}
	if n := countRuns(t, runs); n != 1 {
		t.Fatalf("a locked refresh must not run list: %d runs", n)
	}
}

// Under CI, SessionStart never waits: with no cache, it leaves the list to a background refresh.
func TestSessionStartUnderCIRefreshesInBackground(t *testing.T) {
	t.Setenv("CI", "true")
	runs := fakeCodex(t, fakeListJSON, 0)
	started := recordRefreshes(t)
	srv, _ := stubGuard(t, EvaluateResponse{Status: "allow"})
	dir := t.TempDir()

	sessionStart(t, srv.URL, dir)
	if n := countRuns(t, runs); n != 0 {
		t.Fatalf("under CI SessionStart must not run list itself: %d runs", n)
	}
	if len(*started) != 1 || (*started)[0] != dir {
		t.Fatalf("want one background refresh of %s, got %v", dir, *started)
	}
}
