package config

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"antifox/security/policy"
)

func TestPostgresDSNPrecedence(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	os.WriteFile(cfgPath, []byte(`{"database":{"host":"10.1.2.3","port":6000,"user":"u","password":"p","dbname":"d","sslmode":"require"}}`), 0o644)
	t.Setenv("ANTIFOX_CONFIG", cfgPath)

	// no env DSN → built from config file fields
	t.Setenv("ANTIFOX_PG_DSN", "")
	got, _, err := PostgresDSN()
	want := "postgres://u:p@10.1.2.3:6000/d?sslmode=require"
	if err != nil || got != want {
		t.Fatalf("from file: got %q err %v want %q", got, err, want)
	}

	// env wins over config file
	t.Setenv("ANTIFOX_PG_DSN", "postgres://envwins/x")
	if got, _, err := PostgresDSN(); err != nil || got != "postgres://envwins/x" {
		t.Fatalf("env should win, got %q err %v", got, err)
	}

	// no env, no file → error (no built-in default)
	t.Setenv("ANTIFOX_PG_DSN", "")
	t.Setenv("ANTIFOX_CONFIG", filepath.Join(dir, "nope.json"))
	if got, _, err := PostgresDSN(); err == nil {
		t.Fatalf("missing config should error, got %q", got)
	}

	// full dsn in config file is used verbatim
	os.WriteFile(cfgPath, []byte(`{"database":{"dsn":"postgres://full/dsn"}}`), 0o644)
	t.Setenv("ANTIFOX_CONFIG", cfgPath)
	if got, _, err := PostgresDSN(); err != nil || got != "postgres://full/dsn" {
		t.Fatalf("file dsn verbatim, got %q err %v", got, err)
	}
}

func TestPostgresDSNFromVault(t *testing.T) {
	const helperEnv = "ANTIFOX_CONFIG_VAULT_TEST_HELPER"
	if os.Getenv(helperEnv) == "1" {
		if err := policy.IsolateCredentials(); err != nil {
			t.Fatalf("IsolateCredentials: %v", err)
		}
		dsn, source, err := PostgresDSN()
		if err != nil {
			t.Fatalf("PostgresDSN: %v", err)
		}
		if dsn != "postgres://vaulted:password@db/prod" || source != "env var ANTIFOX_PG_DSN" {
			t.Fatalf("PostgresDSN = %q from %q", dsn, source)
		}
		if _, ok := os.LookupEnv("ANTIFOX_PG_DSN"); ok {
			t.Fatal("database DSN remains in the process environment")
		}
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestPostgresDSNFromVault$")
	cmd.Env = append(os.Environ(),
		helperEnv+"=1",
		"ANTIFOX_PG_DSN=postgres://vaulted:password@db/prod",
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("isolated config helper failed: %v\n%s", err, out)
	}
}
