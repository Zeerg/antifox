package policy

import (
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
)

func TestIsSecretEnvName(t *testing.T) {
	tests := map[string]bool{
		"ANTHROPIC_API_KEY":      true,
		"OPENAI_API_KEY":         true,
		"ANTIFOX_PG_DSN":         true,
		"ANTIFOX_ADMIN_PASSWORD": true,
		"MY_SERVICE_TOKEN":       true,
		"DB_SECRET":              true,
		"STRIPE_CREDENTIALS":     true,
		"aws_access_key_id":      true,
		"PATH":                   false,
		"HOME":                   false,
		"ANTIFOX_LANG":           false,
		"GIT_PAGER":              false,
	}
	for name, want := range tests {
		if got := IsSecretEnvName(name); got != want {
			t.Errorf("IsSecretEnvName(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestSecretEnvNamesIn(t *testing.T) {
	env := []string{
		"PATH=/bin",
		"OPENAI_API_KEY=do-not-return-this-value",
		"HOME=/root",
		"ANTIFOX_PG_DSN=postgres://user:password@db/prod",
		"MALFORMED",
	}
	got := SecretEnvNamesIn(env)
	if len(got) != 2 || got[0] != "OPENAI_API_KEY" || got[1] != "ANTIFOX_PG_DSN" {
		t.Fatalf("SecretEnvNamesIn() = %v", got)
	}
	for _, name := range got {
		if strings.Contains(name, "do-not-return") || strings.Contains(name, "password") {
			t.Fatalf("SecretEnvNamesIn returned a value: %q", name)
		}
	}
}

func TestLookupUsesCurrentEnvironmentFirst(t *testing.T) {
	t.Setenv("ANTIFOX_POLICY_TEST_TOKEN", "current")
	if got, ok := Lookup("ANTIFOX_POLICY_TEST_TOKEN"); !ok || got != "current" {
		t.Fatalf("Lookup() = %q, %v", got, ok)
	}
	t.Setenv("ANTIFOX_POLICY_TEST_TOKEN", "")
	if got, ok := Lookup("ANTIFOX_POLICY_TEST_TOKEN"); !ok || got != "" {
		t.Fatalf("Lookup() with empty value = %q, %v", got, ok)
	}
}

// TestIsolateCredentialsHidesSecretsFromChildProcesses verifies the process
// boundary used by Bash, custom tools, and stdio MCP: the application retains
// vaulted credentials, while a real child inherits neither values nor names.
func TestIsolateCredentialsHidesSecretsFromChildProcesses(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("test uses a POSIX shell")
	}
	const (
		apiKey = "sk-live-do-not-leak-0123456789"
		dsn    = "postgres://user:password@db/prod"
		token  = "custom-service-token-do-not-leak"
	)
	t.Setenv("ANTHROPIC_API_KEY", apiKey)
	t.Setenv("ANTIFOX_PG_DSN", dsn)
	t.Setenv("ANTIFOX_TEST_SERVICE_TOKEN", token)
	t.Setenv("ANTIFOX_LANG", "en")

	if err := IsolateCredentials(); err != nil {
		t.Fatalf("IsolateCredentials: %v", err)
	}

	for name, want := range map[string]string{
		"ANTHROPIC_API_KEY":          apiKey,
		"ANTIFOX_PG_DSN":             dsn,
		"ANTIFOX_TEST_SERVICE_TOKEN": token,
	} {
		if got := LookupNonEmpty(name); got != want {
			t.Errorf("LookupNonEmpty(%q) = %q, want vaulted value", name, got)
		}
		if _, ok := os.LookupEnv(name); ok {
			t.Errorf("%s remains in the process environment", name)
		}
	}
	if got := os.Getenv("ANTIFOX_LANG"); got != "en" {
		t.Fatalf("non-secret variable was removed: %q", got)
	}
	if names := SecretEnvNamesIn(os.Environ()); len(names) != 0 {
		t.Fatalf("credential names remain in os.Environ(): %v", names)
	}

	out, err := exec.Command("sh", "-c", `printf 'key=%s\ndsn=%s\ntoken=%s\n' "${ANTHROPIC_API_KEY:-}" "${ANTIFOX_PG_DSN:-}" "${ANTIFOX_TEST_SERVICE_TOKEN:-}"; env`).CombinedOutput()
	if err != nil {
		t.Fatalf("child process failed: %v\n%s", err, out)
	}
	child := string(out)
	for _, leaked := range []string{apiKey, dsn, token, "ANTHROPIC_API_KEY=", "ANTIFOX_PG_DSN=", "ANTIFOX_TEST_SERVICE_TOKEN="} {
		if strings.Contains(child, leaked) {
			t.Fatalf("child environment leaked %q:\n%s", leaked, child)
		}
	}
	if !strings.Contains(child, "key=\ndsn=\ntoken=\n") {
		t.Fatalf("child unexpectedly resolved vaulted variables:\n%s", child)
	}
	if !strings.Contains(child, "ANTIFOX_LANG=en") {
		t.Fatalf("child did not inherit non-secret configuration:\n%s", child)
	}
}
