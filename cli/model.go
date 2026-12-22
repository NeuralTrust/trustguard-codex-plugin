package main

import (
	"regexp"
	"strings"
)

var openAIModel = regexp.MustCompile(`(?i)^(gpt-|chatgpt-|codex-|o[0-9])`)

// stampModel names the model the way TrustGuard compares it with a Control's
// Model scope: provider/name. Codex tells hooks the name only, so the provider
// is set for names that are OpenAI's; one with a "/" already carries its vendor.
func stampModel(attrs map[string]any, model string) {
	name := strings.TrimSpace(model)
	if name == "" {
		return
	}
	m := map[string]any{"name": name}
	if !strings.Contains(name, "/") && openAIModel.MatchString(name) {
		m["provider"] = "openai"
	}
	attrs["model"] = m
}
