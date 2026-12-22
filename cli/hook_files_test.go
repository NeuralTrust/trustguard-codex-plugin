package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

const enterpriseScriptsDir = "/Library/Application Support/TrustGuard/codex-hooks"

func TestPluginHooksRunFromAnyFolder(t *testing.T) {
	raw, err := os.ReadFile("../trustguard/hooks/hooks.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Hooks map[string][]struct {
			Hooks []struct {
				Command        string `json:"command"`
				CommandWindows string `json:"commandWindows"`
			} `json:"hooks"`
		} `json:"hooks"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	root := installFakeHook(t, "hooks")
	for _, event := range []string{"SessionStart", "UserPromptSubmit", "PreToolUse", "PostToolUse"} {
		groups := file.Hooks[event]
		if len(groups) != 1 || len(groups[0].Hooks) != 1 {
			t.Fatalf("%s: expected one hook, got %+v", event, groups)
		}
		hook := groups[0].Hooks[0]
		assertHookRuns(t, event, strings.ReplaceAll(hook.Command, "${PLUGIN_ROOT}", root))
		if want := `-File "${PLUGIN_ROOT}\hooks\trustguard-hook.ps1"`; !strings.HasSuffix(hook.CommandWindows, want) {
			t.Errorf("%s: commandWindows = %q, want suffix %q", event, hook.CommandWindows, want)
		}
	}
}

func TestEnterpriseRequirementsCommandsRun(t *testing.T) {
	raw, err := os.ReadFile("../docs/enterprise-requirements.toml")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)

	topLevel, _, _ := strings.Cut(doc, "\n[")
	if !strings.Contains(topLevel, "\nallow_managed_hooks_only = true") {
		t.Error("allow_managed_hooks_only must be a top-level key, before the first table")
	}

	root := installFakeHook(t, "")
	command := regexp.MustCompile(`(?m)^command = '(.*)'$`)
	windows := regexp.MustCompile(`(?m)^command_windows = '.*-File "C:\\ProgramData\\TrustGuard\\codex-hooks\\trustguard-hook\.ps1"'$`)
	for _, event := range []string{"SessionStart", "UserPromptSubmit", "PreToolUse", "PostToolUse"} {
		_, section, found := strings.Cut(doc, "[[hooks."+event+".hooks]]")
		if !found {
			t.Errorf("%s: no hook", event)
			continue
		}
		section, _, _ = strings.Cut(section, "\n[[")
		match := command.FindStringSubmatch(section)
		if match == nil {
			t.Errorf("%s: no command", event)
			continue
		}
		assertHookRuns(t, event, strings.ReplaceAll(match[1], enterpriseScriptsDir, root))
		if !windows.MatchString(section) {
			t.Errorf("%s: no command_windows for the managed script", event)
		}
		blocks := strings.Contains(section, "\nonFailure = \"block\"")
		if wantBlocks := event != "SessionStart"; blocks != wantBlocks {
			t.Errorf("%s: onFailure block = %v, want %v", event, blocks, wantBlocks)
		}
	}
}

func installFakeHook(t *testing.T, subdir string) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "path with spaces")
	dir := filepath.Join(root, subdir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "trustguard-hook.sh"), []byte("#!/bin/sh\necho ran\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return root
}

func assertHookRuns(t *testing.T, event, command string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		return
	}
	cmd := exec.Command("/bin/sh", "-c", command)
	cmd.Dir = t.TempDir()
	out, err := cmd.CombinedOutput()
	if err != nil || string(out) != "ran\n" {
		t.Errorf("%s: %q gave %q, %v", event, command, out, err)
	}
}
