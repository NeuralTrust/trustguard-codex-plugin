package main

import "testing"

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
