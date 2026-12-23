package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const controlReason = "the rule matched the tool call Bash, past its limit of 5 per hour"

func reasonFinding(action string, evidence map[string]any) Finding {
	return Finding{
		Source:   FindingSource{Kind: "control", Plugin: "custom_rule"},
		Signal:   &FindingSignal{Type: "custom_rule", Confidence: 1},
		Outcome:  &FindingOutcome{Action: action},
		Evidence: evidence,
	}
}

func bashPreToolUse() map[string]any {
	return map[string]any{
		"hook_event_name": "PreToolUse",
		"tool_name":       "Bash",
		"tool_input":      map[string]any{"command": "false"},
		"session_id":      "thr_1",
	}
}

func TestAskMessageReachesThePersonAndTheModel(t *testing.T) {
	prompt := map[string]any{"hook_event_name": "UserPromptSubmit", "prompt": "hello"}
	cases := []struct {
		name  string
		event map[string]any
		want  string
	}{
		{"prompt", prompt, "A TrustGuard policy needs your approval to continue."},
		{"tool call", bashPreToolUse(), askApprovalMessage},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, _ := stubGuard(t, EvaluateResponse{Status: "ask", Findings: []Finding{reasonFinding("ask", nil)}})
			out := invokeHook(t, testConfig(srv.URL), tc.event)
			if out.Decision != "" || out.HookSpecificOutput == nil || out.HookSpecificOutput.AdditionalContext != tc.want {
				t.Fatalf("expected allow with context %q, got %+v", tc.want, out)
			}
			if got := out.HookSpecificOutput.HookEventName; got != tc.event["hook_event_name"] {
				t.Fatalf("hookEventName = %q, want %v", got, tc.event["hook_event_name"])
			}
			if out.SystemMessage != tc.want {
				t.Fatalf("the person must see %q, got %q", tc.want, out.SystemMessage)
			}
		})
	}
}

func TestMonitorTellsTheModelNothing(t *testing.T) {
	disabled := false
	events := map[string]map[string]any{
		"UserPromptSubmit": {"hook_event_name": "UserPromptSubmit", "prompt": "hello"},
		"PreToolUse":       bashPreToolUse(),
		"PostToolUse":      {"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_response": "ok"},
	}
	const notice = "TrustGuard flagged (report-only): custom rule (custom_rule)"
	cases := []struct {
		name, event, status string
		reportNotice        *bool
		wantNotice          string
	}{
		{"report on a prompt", "UserPromptSubmit", "report", nil, notice},
		{"report on a tool call", "PreToolUse", "report", nil, notice},
		{"report on a tool result", "PostToolUse", "report", nil, ""},
		{"report with the notice off", "PreToolUse", "report", &disabled, ""},
		{"allow on a prompt", "UserPromptSubmit", "allow", nil, ""},
		{"allow on a tool call", "PreToolUse", "allow", nil, ""},
		{"allow on a tool result", "PostToolUse", "allow", nil, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, _ := stubGuard(t, EvaluateResponse{Status: tc.status, Findings: []Finding{
				reasonFinding("report", map[string]any{"reason": controlReason}),
			}})
			cfg := testConfig(srv.URL)
			cfg.ReportNotice = tc.reportNotice
			out := invokeHook(t, cfg, events[tc.event])
			if out.HookSpecificOutput != nil || out.Decision != "" || out.Reason != "" {
				t.Fatalf("nothing may reach the model, got %+v", out)
			}
			if out.SystemMessage != tc.wantNotice {
				t.Fatalf("notice = %q, want %q", out.SystemMessage, tc.wantNotice)
			}
		})
	}
}

// Codex fails a PreToolUse hook that answers continue:false and runs the tool,
// so stop_agent must leave the deny as it is.
func TestStopAgentIsIgnored(t *testing.T) {
	assertRawDeny(t, `{"status":"block","stop_agent":true,"findings":[{"outcome":{"action":"block"},"evidence":{"reason":"matched"}}]}`)
}

// assertRawDeny checks the exact deny of a tool call.
// response is raw JSON to pin TrustGuard's wire names.
func assertRawDeny(t *testing.T, response string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, response)
	}))
	t.Cleanup(srv.Close)
	var out bytes.Buffer
	in := strings.NewReader(`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"false"}}`)
	if err := runHook(in, &out, testConfig(srv.URL)); err != nil {
		t.Fatalf("runHook: %v", err)
	}
	const want = `{"decision":"block","reason":"TrustGuard blocked this action","hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"TrustGuard blocked this action"}}`
	if got := strings.TrimSpace(out.String()); got != want {
		t.Fatalf("output = %s, want %s", got, want)
	}
}

func TestEvaluateStampsPluginInfoAndAgent(t *testing.T) {
	isolateConfig(t)
	cases := []struct {
		ci   string
		want any
	}{
		{"true", "true"},
		{"TRUE", "true"},
		{"1", "true"},
		{" true ", "true"},
		{"false", nil},
		{"0", nil},
		{"", nil},
		{"not-a-bool", nil},
	}
	for _, tc := range cases {
		t.Run("CI="+tc.ci, func(t *testing.T) {
			t.Setenv("CI", tc.ci)
			srv, captured := stubGuard(t, EvaluateResponse{Status: "allow"})
			t.Setenv("TRUSTGUARD_DATA_URL", srv.URL)
			in := bashPreToolUse()
			in["agent_id"] = "agent-1"
			in["agent_type"] = "default"
			in["plugin_version"] = "9.9.9"
			in["ci"] = "from the event"
			_ = invokeHook(t, loadConfig(), in)

			codex := hookAttr(t, captured, "codex")
			if codex["plugin_version"] != integrationVersion {
				t.Errorf("plugin_version = %v, want %s", codex["plugin_version"], integrationVersion)
			}
			if codex["ci"] != tc.want {
				t.Errorf("ci = %v, want %v", codex["ci"], tc.want)
			}
			if codex["agent_id"] != "agent-1" || codex["agent_type"] != "default" {
				t.Errorf("a subagent's agent_id and agent_type must be kept, got %v", codex)
			}
		})
	}
}

func TestManagedConfigKeepsCI(t *testing.T) {
	isolateConfig(t)
	t.Setenv("CI", "true")
	if err := os.WriteFile(os.Getenv("TRUSTGUARD_CODEX_SYSTEM_CONFIG"), []byte(`{"api_key":"tgk_managed"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if cfg := loadConfig(); !cfg.managed || !cfg.ci {
		t.Fatalf("managed = %v, ci = %v, want both true", cfg.managed, cfg.ci)
	}
}

// A null event has no fields, and the plugin still stamps its own.
func TestNullEventIsAllowed(t *testing.T) {
	var out bytes.Buffer
	if err := runHook(strings.NewReader("null"), &out, testConfig("http://127.0.0.1:1")); err != nil {
		t.Fatalf("runHook: %v", err)
	}
	if got := strings.TrimSpace(out.String()); got != "{}" {
		t.Fatalf("output = %s, want {}", got)
	}
}

// isolateConfig keeps this machine's own TrustGuard and Codex setup out of
// loadConfig.
func isolateConfig(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("TRUSTGUARD_CODEX_SYSTEM_CONFIG", filepath.Join(dir, "system.json"))
	t.Setenv("TRUSTGUARD_CODEX_CONFIG", filepath.Join(dir, "user.json"))
	t.Setenv("CODEX_HOME", dir)
	t.Setenv("TRUSTGUARD_API_KEY", "tgk_test")
	t.Setenv("TRUSTGUARD_BROKER", "off")
	t.Setenv("TRUSTGUARD_TIMEOUT_MS", "")
}
