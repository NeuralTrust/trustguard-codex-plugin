package main

import (
	"maps"
	"testing"
)

func TestModelAttributes(t *testing.T) {
	for _, tc := range []struct {
		name  string
		model string
		want  map[string]any
	}{
		{"gpt", "gpt-5.4", map[string]any{"name": "gpt-5.4", "provider": "openai"}},
		{"codex", "codex-mini-latest", map[string]any{"name": "codex-mini-latest", "provider": "openai"}},
		{"reasoning", "o4-mini", map[string]any{"name": "o4-mini", "provider": "openai"}},
		{"upper case and spaces", " GPT-5.4 ", map[string]any{"name": "GPT-5.4", "provider": "openai"}},
		{"vendor in the name", "anthropic/claude-opus-5", map[string]any{"name": "anthropic/claude-opus-5"}},
		{"unknown vendor", "olmo-3", map[string]any{"name": "olmo-3"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, captured := stubGuard(t, EvaluateResponse{Status: "allow"})
			for _, event := range []map[string]any{
				{"hook_event_name": "UserPromptSubmit", "prompt": "hi"},
				{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "ls"}},
				{"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_response": "ok"},
			} {
				event["model"] = tc.model
				invokeHook(t, testConfig(srv.URL), event)
				got, _ := (*captured)["attributes"].(map[string]any)["model"].(map[string]any)
				if !maps.Equal(got, tc.want) {
					t.Errorf("%s: attributes.model = %v, want %v", event["hook_event_name"], got, tc.want)
				}
			}
		})
	}
}

func TestModelAttributesOmittedWithoutModel(t *testing.T) {
	srv, captured := stubGuard(t, EvaluateResponse{Status: "allow"})
	invokeHook(t, testConfig(srv.URL), map[string]any{"hook_event_name": "UserPromptSubmit", "prompt": "hi", "model": " "})
	if got, ok := (*captured)["attributes"].(map[string]any)["model"]; ok {
		t.Fatalf("attributes.model = %v, want none", got)
	}
}
