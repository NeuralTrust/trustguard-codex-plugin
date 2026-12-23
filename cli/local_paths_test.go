package main

import (
	"encoding/json"
	"strings"
	"testing"
)

// Paths of Codex's own files name the person's home folder and nothing reads them.
func TestLocalPathsAreNotSent(t *testing.T) {
	attrs := hookAttributes(json.RawMessage(`{"hook_event_name":"PostToolUse","tool_name":"Bash","cwd":"/srv/app","model":"gpt-5",
		"transcript_path":"/Users/maria/x.jsonl","agent_transcript_path":"/Users/maria/y.jsonl"}`))
	raw, _ := json.Marshal(attrs)
	if strings.Contains(string(raw), "maria") {
		t.Fatalf("a local path is sent: %s", raw)
	}
	for _, field := range []string{"cwd", "tool_name", "model"} {
		if attrs[field] == nil {
			t.Fatalf("%s is missing: %s", field, raw)
		}
	}
}
