package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// The servers Codex loads in a folder come from `codex mcp list --json` run there: it resolves Codex's config layers
// (user, project, plugins, managed) without connecting to the servers. The plugin keeps the result per CODEX_HOME and
// folder. At session start, with no fresh copy, the plugin waits for list (Codex runs SessionStart before the session's
// first turn, so the first MCP call finds it); with one, it refreshes in the background. A tool hook reads it; with no
// fresh copy (SessionStart hook not approved yet, a config file changed since) it runs list itself within
// mcpListBudget, and on timeout sends the call without the server and leaves a background refresh to fill the cache.

// codexServerCache is the cache file of one CODEX_HOME and folder.
type codexServerCache struct {
	CodexHome   string                 `json:"codex_home"`
	Dir         string                 `json:"dir"`
	RefreshedAt time.Time              `json:"refreshed_at"`
	Stamps      map[string]int64       `json:"stamps"` // Codex config file -> mod time (unix ns), 0 when absent
	Servers     map[string]codexServer `json:"servers"`
}

var (
	// mcpListBudget bounds `codex mcp list` inside a tool hook (0.02–0.04 s measured; up to 5 s per HTTP server with
	// no token, while list checks its sign-in status).
	mcpListBudget = 300 * time.Millisecond
	// mcpSessionStartWait bounds how long SessionStart waits for list when there is no fresh cache.
	mcpSessionStartWait = 15 * time.Second
	// mcpListTimeout bounds one background refresh.
	mcpListTimeout = 60 * time.Second
	// mcpCacheMaxAge is the oldest cache a tool hook uses even when no config file changed.
	mcpCacheMaxAge = 24 * time.Hour
	// mcpCacheDropAge is when a refresh deletes another folder's cache file.
	mcpCacheDropAge = 7 * 24 * time.Hour
	// mcpLockStale is when a refresh's lock is taken for a crashed run's leftover.
	mcpLockStale = 2 * time.Minute
	// codexBinary and startMCPRefresh are variables so tests can replace them.
	codexBinary     = findCodexBinary
	startMCPRefresh = startDetachedMCPRefresh
)

// onSessionStart updates the folder's cache at every session start (startup, resume, /clear, compaction, fork). With a
// fresh cache it refreshes in the background and returns. Without one it waits for list, at most mcpSessionStartWait
// and never when CI is set: Codex runs SessionStart before the session's first turn, so the first MCP call then finds
// the servers instead of racing a background run.
func onSessionStart(in hookInput) {
	dir := strings.TrimSpace(in.Cwd)
	if dir == "" {
		return
	}
	home := codexHome()
	if c, ok := loadMCPCache(home, dir); (ok && mcpCacheFresh(c)) || os.Getenv("CI") != "" {
		if err := startMCPRefresh(dir); err != nil {
			logf("MCP servers: refresh not started: %v", err)
		}
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), mcpSessionStartWait)
	defer cancel()
	c, err := listCodexServers(ctx, home, dir)
	if err != nil {
		if !errors.Is(err, errNoCodexBinary) {
			logf("MCP servers: %v; the first MCP calls look the servers up themselves", err)
		}
		return
	}
	if err := storeMCPCache(c); err != nil {
		logf("MCP servers: cache not written: %v", err)
	}
}

// codexServersFor is the servers Codex loads in dir: the cache when it is fresh, else one bounded `codex mcp list`.
func codexServersFor(dir string) (map[string]codexServer, bool) {
	home := codexHome()
	if c, ok := loadMCPCache(home, dir); ok && mcpCacheFresh(c) {
		return c.Servers, true
	}
	ctx, cancel := context.WithTimeout(context.Background(), mcpListBudget)
	defer cancel()
	c, err := listCodexServers(ctx, home, dir)
	if err != nil {
		if !errors.Is(err, errNoCodexBinary) {
			logf("MCP servers: %v; sending the call without its server", err)
			if !mcpRefreshRunning(home, dir) {
				if err := startMCPRefresh(dir); err != nil {
					logf("MCP servers: refresh not started: %v", err)
				}
			}
		}
		return nil, false
	}
	if err := storeMCPCache(c); err != nil {
		logf("MCP servers: cache not written: %v", err)
	}
	return c.Servers, true
}

// runMCPRefresh is the refresh-mcp-servers subcommand: one `codex mcp list` for the folder given, under a lock so
// parallel session starts run it once.
func runMCPRefresh(args []string) error {
	if len(args) != 1 || strings.TrimSpace(args[0]) == "" {
		return errors.New("usage: trustguard-codex refresh-mcp-servers <folder>")
	}
	dir := args[0]
	home := codexHome()
	unlock, ok := lockMCPRefresh(home, dir)
	if !ok {
		return nil // another refresh of this folder is running
	}
	defer unlock()
	ctx, cancel := context.WithTimeout(context.Background(), mcpListTimeout)
	defer cancel()
	c, err := listCodexServers(ctx, home, dir)
	if err != nil {
		return err
	}
	dropOldMCPCaches()
	return storeMCPCache(c)
}

var errNoCodexBinary = errors.New("codex CLI not found")

// listCodexServers runs `codex mcp list --json` in dir. The stamps are taken first, so a config change during the run
// makes the result stale rather than look current.
func listCodexServers(ctx context.Context, home, dir string) (codexServerCache, error) {
	bin := codexBinary()
	if bin == "" {
		return codexServerCache{}, errNoCodexBinary
	}
	stamps := mcpConfigStamps(home, dir)
	cmd := exec.CommandContext(ctx, bin, "mcp", "list", "--json")
	cmd.Dir = dir
	cmd.WaitDelay = 100 * time.Millisecond
	out, err := cmd.Output()
	if err != nil {
		if ctx.Err() != nil {
			return codexServerCache{}, fmt.Errorf("codex mcp list: %w", ctx.Err())
		}
		return codexServerCache{}, fmt.Errorf("codex mcp list: %w", err)
	}
	servers, err := parseCodexServers(out)
	if err != nil {
		return codexServerCache{}, err
	}
	return codexServerCache{CodexHome: home, Dir: dir, RefreshedAt: time.Now().UTC(), Stamps: stamps, Servers: servers}, nil
}

// parseCodexServers keeps each server's name, whether it is enabled, its transport and its URL cut to scheme, host, port
// and path, with a marker of the listed URL when the cut one differs. Everything else list prints (headers, env,
// command, arguments) is dropped here, before anything is stored.
func parseCodexServers(raw []byte) (map[string]codexServer, error) {
	var list []struct {
		Name      string `json:"name"`
		Enabled   *bool  `json:"enabled"`
		Transport struct {
			Type string `json:"type"`
			URL  string `json:"url"`
		} `json:"transport"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("codex mcp list --json: %w", err)
	}
	servers := map[string]codexServer{}
	for _, s := range list {
		if strings.TrimSpace(s.Name) == "" {
			continue
		}
		cached := serverURL(s.Transport.URL, s.Name)
		servers[s.Name] = codexServer{
			Transport: s.Transport.Type,
			URL:       cached,
			Enabled:   s.Enabled == nil || *s.Enabled,
			Marker:    markerFor(s.Name, s.Transport.URL, cached),
		}
	}
	return servers, nil
}

// mcpConfigStamps are the mod times of the files that decide which servers Codex loads in dir: the user, system and
// legacy managed config, and .codex/config.toml in dir and every folder above it. Enabling or disabling a plugin is a
// config change too; a plugin's own update shows up within mcpCacheMaxAge.
func mcpConfigStamps(home, dir string) map[string]int64 {
	files := mcpConfigFiles(home, dir)
	stamps := make(map[string]int64, len(files))
	for _, f := range files {
		if info, err := os.Stat(f); err == nil {
			stamps[f] = info.ModTime().UnixNano()
		} else {
			stamps[f] = 0
		}
	}
	return stamps
}

func mcpConfigFiles(home, dir string) []string {
	files := []string{
		filepath.Join(home, "config.toml"),
		filepath.Join(home, "managed_config.toml"),
	}
	if runtime.GOOS != "windows" {
		files = append(files, "/etc/codex/config.toml", "/etc/codex/managed_config.toml")
	}
	for d := dir; d != ""; d = parentDir(d) {
		files = append(files, filepath.Join(d, ".codex", "config.toml"))
	}
	return files
}

func mcpCacheFresh(c codexServerCache) bool {
	if time.Since(c.RefreshedAt) > mcpCacheMaxAge {
		return false
	}
	now := mcpConfigStamps(c.CodexHome, c.Dir)
	if len(now) != len(c.Stamps) {
		return false
	}
	for f, t := range now {
		if c.Stamps[f] != t {
			return false
		}
	}
	return true
}

// findCodexBinary is the first Codex CLI found: the app server the desktop app runs, the standalone install, codex on
// PATH, then the CLI bundled in ChatGPT.app. Codex passes its hooks no path to itself.
func findCodexBinary() string {
	home := codexHome()
	var candidates []string
	if runtime.GOOS == "windows" {
		candidates = []string{
			filepath.Join(home, "packages", "app-server-daemon", "current", "codex.exe"),
			filepath.Join(home, "packages", "standalone", "current", "codex.exe"),
		}
	} else {
		candidates = []string{
			filepath.Join(home, "packages", "app-server-daemon", "current", "bin", "codex"),
			filepath.Join(home, "packages", "standalone", "current", "bin", "codex"),
		}
	}
	if p, err := exec.LookPath("codex"); err == nil {
		candidates = append(candidates, p)
	}
	if runtime.GOOS == "darwin" {
		candidates = append(candidates, "/Applications/ChatGPT.app/Contents/Resources/codex-cli/bin/codex")
	}
	for _, c := range candidates {
		if info, err := os.Stat(c); err == nil && !info.IsDir() && (runtime.GOOS == "windows" || info.Mode()&0o111 != 0) {
			return c
		}
	}
	return ""
}

// codexHome is CODEX_HOME, else ~/.codex.
func codexHome() string {
	if dir := strings.TrimSpace(os.Getenv("CODEX_HOME")); dir != "" {
		return dir
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".codex")
}

// mcpCacheDir is TRUSTGUARD_CODEX_CACHE_DIR, else ~/.trustguard/cache.
func mcpCacheDir() string {
	if dir := strings.TrimSpace(os.Getenv("TRUSTGUARD_CODEX_CACHE_DIR")); dir != "" {
		return dir
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".trustguard", "cache")
}

func mcpCachePath(home, dir string) string {
	return cacheFilePath(home, dir, "codex-mcp-servers-v2-")
}

func cacheFilePath(home, dir, prefix string) string {
	sum := sha256.Sum256([]byte(home + "\x00" + dir))
	return filepath.Join(mcpCacheDir(), prefix+hex.EncodeToString(sum[:8])+".json")
}

func loadMCPCache(home, dir string) (codexServerCache, bool) {
	path := mcpCachePath(home, dir)
	legacy := cacheFilePath(home, dir, "codex-mcp-servers-")
	raw, err := os.ReadFile(path)
	migrating := errors.Is(err, os.ErrNotExist)
	if migrating {
		raw, err = os.ReadFile(legacy)
	}
	if err != nil {
		return codexServerCache{}, false
	}
	var c codexServerCache
	if json.Unmarshal(raw, &c) != nil || c.CodexHome != home || c.Dir != dir {
		return codexServerCache{}, false
	}
	projectCacheURLs(c)
	if migrating {
		// Publish only if a concurrent refresh has not already written a newer listing.
		if err := writeMCPCache(c, path, false); err != nil && !errors.Is(err, os.ErrExist) {
			logf("MCP servers: cache upgrade could not be saved")
		}
	}
	_ = os.Remove(legacy)
	return c, true
}

func projectCacheURLs(c codexServerCache) {
	for name, server := range c.Servers {
		server.URL = serverURL(server.URL, name)
		c.Servers[name] = server
	}
}

func storeMCPCache(c codexServerCache) error {
	projectCacheURLs(c)
	return writeMCPCache(c, mcpCachePath(c.CodexHome, c.Dir), true)
}

func writeMCPCache(c codexServerCache, path string, replace bool) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".codex-mcp-servers-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if !replace {
		return os.Link(tmp.Name(), path)
	}
	return os.Rename(tmp.Name(), path)
}

// dropOldMCPCaches deletes cache files of folders not refreshed for mcpCacheDropAge.
func dropOldMCPCaches() {
	files, _ := filepath.Glob(filepath.Join(mcpCacheDir(), "codex-mcp-servers-*.json"))
	for _, f := range files {
		if info, err := os.Stat(f); err == nil && time.Since(info.ModTime()) > mcpCacheDropAge {
			os.Remove(f)
		}
	}
}

func mcpLockPath(home, dir string) string {
	return strings.TrimSuffix(mcpCachePath(home, dir), ".json") + ".lock"
}

// mcpRefreshRunning is true while a refresh of the folder holds its lock.
func mcpRefreshRunning(home, dir string) bool {
	info, err := os.Stat(mcpLockPath(home, dir))
	return err == nil && time.Since(info.ModTime()) < mcpLockStale
}

// lockMCPRefresh takes the folder's refresh lock; a lock older than mcpLockStale is a crashed run's.
func lockMCPRefresh(home, dir string) (func(), bool) {
	path := mcpLockPath(home, dir)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, false
	}
	for attempt := 0; attempt < 2; attempt++ {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			fmt.Fprintf(f, "%d\n", os.Getpid())
			f.Close()
			return func() { os.Remove(path) }, true
		}
		info, statErr := os.Stat(path)
		if statErr != nil || time.Since(info.ModTime()) < mcpLockStale {
			return nil, false
		}
		os.Remove(path)
	}
	return nil, false
}

// startDetachedMCPRefresh runs this binary's refresh-mcp-servers subcommand in its own session, with no pipe to the
// hook, so Codex doesn't wait for it.
func startDetachedMCPRefresh(dir string) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(self, "refresh-mcp-servers", dir)
	cmd.Dir = os.TempDir()
	detach(cmd)
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

func parentDir(dir string) string {
	parent := filepath.Dir(dir)
	if parent == dir {
		return ""
	}
	return parent
}
