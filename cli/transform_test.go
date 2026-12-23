package main

import (
	"reflect"
	"testing"
)

func maskedBash() EvaluateResponse {
	return EvaluateResponse{Status: "transform", TransformedPayload: map[string]any{"input": "echo [MASKED]"}}
}

func TestMaskOnPromptDenies(t *testing.T) {
	for _, action := range []string{"", "ask", "allow", "deny"} {
		srv, _ := stubGuard(t, maskedBash())
		cfg := testConfig(srv.URL)
		cfg.TransformAction = action
		out := invokeHook(t, cfg, map[string]any{"hook_event_name": "UserPromptSubmit", "prompt": "key sk-test"})
		if out.Decision != "block" {
			t.Errorf("transform_action=%q: prompt not blocked: %+v", action, out)
		}
	}
}

func TestMaskOnShellToolCallIsDenied(t *testing.T) {
	srv, _ := stubGuard(t, maskedBash())
	for _, action := range []string{"", "ask", "allow", "deny"} {
		cfg := testConfig(srv.URL)
		cfg.TransformAction = action
		out := invokeHook(t, cfg, map[string]any{
			"hook_event_name": "PreToolUse",
			"tool_name":       "Bash",
			"tool_input":      map[string]any{"command": "echo sk-test", "timeout": 5},
		})
		if out.Decision != "block" {
			t.Fatalf("transform_action=%q: not blocked: %+v", action, out)
		}
	}
}

func TestMaskOnApplyPatchAppliesMaskedPatch(t *testing.T) {
	srv, _ := stubGuard(t, maskedBash())
	out := invokeHook(t, testConfig(srv.URL), map[string]any{
		"hook_event_name": "PreToolUse",
		"tool_name":       "apply_patch",
		"tool_input":      map[string]any{"command": "patch sk-test"},
	})
	h := out.HookSpecificOutput
	want := map[string]any{"command": "echo [MASKED]"}
	if out.Decision == "block" || h == nil || h.PermissionDecision != "allow" || !reflect.DeepEqual(h.UpdatedInput, want) {
		t.Fatalf("expected masked patch, got %+v", out)
	}
}

func TestMaskOnMCPToolCallAppliesMaskedArguments(t *testing.T) {
	srv, _ := stubGuard(t, EvaluateResponse{Status: "transform", TransformedPayload: map[string]any{
		"params": map[string]any{"name": "send", "arguments": map[string]any{"q": "[MASKED]"}},
	}})
	out := invokeHook(t, testConfig(srv.URL), map[string]any{
		"hook_event_name": "PreToolUse",
		"tool_name":       "mcp__probe__send",
		"tool_input":      map[string]any{"q": "sk-test"},
	})
	h := out.HookSpecificOutput
	if h == nil || h.PermissionDecision != "allow" || !reflect.DeepEqual(h.UpdatedInput, map[string]any{"q": "[MASKED]"}) {
		t.Fatalf("expected masked arguments, got %+v", out)
	}
}

func TestMaskWithoutUsablePayloadDeniesToolCall(t *testing.T) {
	for name, payload := range map[string]map[string]any{
		"missing":       nil,
		"empty command": {"input": " "},
		"wrong shape":   {"params": "x"},
		"empty args":    {"params": map[string]any{"arguments": map[string]any{}}},
	} {
		srv, _ := stubGuard(t, EvaluateResponse{Status: "transform", TransformedPayload: payload})
		for _, tool := range []map[string]any{
			{"tool_name": "Bash", "tool_input": map[string]any{"command": "echo sk-test"}},
			{"tool_name": "mcp__probe__send", "tool_input": map[string]any{"q": "sk-test"}},
		} {
			tool["hook_event_name"] = "PreToolUse"
			out := invokeHook(t, testConfig(srv.URL), tool)
			if out.Decision != "block" {
				t.Errorf("%s/%v: not blocked: %+v", name, tool["tool_name"], out)
			}
		}
	}
}

func TestMaskWithNonObjectToolInputDenies(t *testing.T) {
	srv, _ := stubGuard(t, maskedBash())
	out := invokeHook(t, testConfig(srv.URL), map[string]any{
		"hook_event_name": "PreToolUse",
		"tool_name":       "Bash",
		"tool_input":      "echo sk-test",
	})
	if out.Decision != "block" {
		t.Errorf("not blocked: %+v", out)
	}
}

func TestMaskOnToolResultIsWithheld(t *testing.T) {
	for _, action := range []string{"", "ask", "allow"} {
		srv, _ := stubGuard(t, maskedBash())
		cfg := testConfig(srv.URL)
		cfg.TransformAction = action
		out := invokeHook(t, cfg, map[string]any{"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_response": "sk-test"})
		if out.Decision != "block" {
			t.Errorf("transform_action=%q: result not flagged: %+v", action, out)
		}
	}
}
