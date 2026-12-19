package main

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
)

func TestManagedModeLocksKeyFields(t *testing.T) {
	dir := t.TempDir()
	system := filepath.Join(dir, "system.json")
	user := filepath.Join(dir, "user.json")
	if err := os.WriteFile(system, []byte(`{"api_key":"tgk_managed","data_url":"https://managed.example","fail_mode":"closed"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(user, []byte(`{"api_key":"tgk_user","data_url":"https://user.example","fail_mode":"open","timeout_ms":1234}`), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("TRUSTGUARD_CODEX_SYSTEM_CONFIG", system)
	t.Setenv("TRUSTGUARD_CODEX_CONFIG", user)
	t.Setenv("TRUSTGUARD_API_KEY", "tgk_env")
	t.Setenv("TRUSTGUARD_DATA_URL", "https://env.example")
	t.Setenv("TRUSTGUARD_FAIL_MODE", "open")

	cfg := loadConfig()
	if !cfg.managed {
		t.Fatal("expected managed mode")
	}
	if cfg.APIKey != "tgk_managed" || cfg.DataURL != "https://managed.example" || cfg.FailMode != "closed" {
		t.Fatalf("locked fields overridden: %+v", cfg)
	}
	if cfg.TimeoutMS != 1234 {
		t.Fatalf("soft pref timeout_ms not applied, got %d", cfg.TimeoutMS)
	}
}

func TestAccountEmailReadsAuthJSON(t *testing.T) {
	home := t.TempDir()
	t.Setenv("CODEX_HOME", home)
	tok := unsignedJWT(`{"email":"joan@acme.com"}`)
	body := `{"tokens":{"id_token":"` + tok + `"}}`
	if err := os.WriteFile(filepath.Join(home, "auth.json"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	got := accountEmail(hookInput{})
	if got != "joan@acme.com" {
		t.Fatalf("got %q", got)
	}
}

func TestAccountEmailHookEmailBeatsAuthJSON(t *testing.T) {
	home := t.TempDir()
	t.Setenv("CODEX_HOME", home)
	tok := unsignedJWT(`{"email":"joan@acme.com"}`)
	body := `{"tokens":{"id_token":"` + tok + `"}}`
	if err := os.WriteFile(filepath.Join(home, "auth.json"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	got := accountEmail(hookInput{UserEmail: "alice@acme.com"})
	if got != "alice@acme.com" {
		t.Fatalf("got %q", got)
	}
}

func unsignedJWT(payload string) string {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
	body := base64.RawURLEncoding.EncodeToString([]byte(payload))
	return header + "." + body + ".x"
}

func TestManagedBrokerSettingLocksIt(t *testing.T) {
	dir := t.TempDir()
	system := filepath.Join(dir, "system.json")
	user := filepath.Join(dir, "user.json")
	if err := os.WriteFile(system, []byte(`{"broker":"auto","fail_mode":"closed"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(user, []byte(`{"broker":"off","broker_endpoint":"/tmp/user.sock"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TRUSTGUARD_CODEX_SYSTEM_CONFIG", system)
	t.Setenv("TRUSTGUARD_CODEX_CONFIG", user)
	t.Setenv("TRUSTGUARD_BROKER", "off")
	t.Setenv("TRUSTGUARD_FAIL_MODE", "open")

	cfg := loadConfig()
	if !cfg.managed || cfg.Broker != "auto" || cfg.BrokerEndpoint != "" || cfg.FailMode != "closed" {
		t.Fatalf("a managed broker setting must lock the broker and fail mode: %+v", cfg)
	}
	if cfg.brokerEndpoint() != defaultBrokerEndpoint() {
		t.Fatalf("want the agent's endpoint, got %q", cfg.brokerEndpoint())
	}
}

func TestBrokerDefaultsToAutoAndEnvTurnsItOff(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TRUSTGUARD_CODEX_SYSTEM_CONFIG", filepath.Join(dir, "missing-system.json"))
	t.Setenv("TRUSTGUARD_CODEX_CONFIG", filepath.Join(dir, "missing-user.json"))
	if cfg := loadConfig(); cfg.Broker != "auto" || cfg.brokerEndpoint() != defaultBrokerEndpoint() {
		t.Fatalf("want broker auto by default, got %+v", cfg)
	}
	t.Setenv("TRUSTGUARD_BROKER", "off")
	if cfg := loadConfig(); cfg.brokerEndpoint() != "" {
		t.Fatalf("TRUSTGUARD_BROKER=off must turn the broker off, got %+v", cfg)
	}
}
