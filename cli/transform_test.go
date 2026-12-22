package main

import "testing"

func TestTransformAction(t *testing.T) {
	events := map[string]map[string]any{
		"prompt":  {"hook_event_name": "UserPromptSubmit", "prompt": "key sk-test"},
		"command": {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "echo sk-test"}},
		"mcp":     {"hook_event_name": "PreToolUse", "tool_name": "mcp__probe__send", "tool_input": map[string]any{"q": "sk-test"}},
		"result":  {"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_response": "sk-test"},
	}
	for _, tc := range []struct {
		name        string
		action      string
		blocksInput bool
		blocksTool  bool
	}{
		{"not set", "", true, true},
		{"unknown value", "mask", true, true},
		{"deny", "deny", true, true},
		{"ask", "ask", false, true},
		{"allow", "allow", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, _ := stubGuard(t, EvaluateResponse{Status: "transform"})
			cfg := testConfig(srv.URL)
			cfg.TransformAction = tc.action
			cfg.applyDefaults()
			for name, event := range events {
				want := tc.blocksInput
				if name == "result" {
					want = tc.blocksTool
				}
				out := invokeHook(t, cfg, event)
				if got := out.Decision == "block"; got != want {
					t.Errorf("%s: blocked = %v, want %v (%+v)", name, got, want, out)
				}
			}
		})
	}
}
