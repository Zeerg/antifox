package server

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"antifox/notify"
)

func noSealedChannels() (bool, error) { return false, nil }

// plantDataDirKeyring writes a valid keyring where an agent shell could put one:
// inside the data directory.
func plantDataDirKeyring(t *testing.T, dataDir string) (*notify.Keyring, []byte) {
	t.Helper()
	planted := filepath.Join(dataDir, "secrets", "notification-keys.json")
	keys, err := notify.LoadKeyring(planted)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(planted)
	if err != nil {
		t.Fatal(err)
	}
	return keys, raw
}

func TestNotificationKeyringPathStaysOutsideDataDir(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	t.Setenv("ANTIFOX_SECRETS_DIR", "")
	if got, want := notificationKeyringPath(dataDir), filepath.Join(root, "antifox-secrets", "notification-keys.json"); got != want {
		t.Fatalf("default keyring path=%q, want %q", got, want)
	}
	custom := filepath.Join(root, "custom-secrets")
	t.Setenv("ANTIFOX_SECRETS_DIR", custom)
	if got, want := notificationKeyringPath(dataDir), filepath.Join(custom, "notification-keys.json"); got != want {
		t.Fatalf("configured keyring path=%q, want %q", got, want)
	}
}

func TestOpenNotificationKeyringRefusesCorruptKeyring(t *testing.T) {
	t.Setenv("ANTIFOX_SECRETS_DIR", "")
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	plantDataDirKeyring(t, dataDir)
	path := notificationKeyringPath(dataDir)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := openNotificationKeyring(path, noSealedChannels); err == nil {
		t.Fatal("corrupt keyring was accepted")
	}
	raw, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(raw, []byte("not-json")) {
		t.Fatalf("corrupt keyring was modified: %q (%v)", raw, err)
	}
}

func TestOpenNotificationKeyringRefusesUnreadableKeyring(t *testing.T) {
	path := filepath.Join(t.TempDir(), "antifox-secrets", "notification-keys.json")
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := openNotificationKeyring(path, noSealedChannels); err == nil {
		t.Fatal("unreadable keyring was accepted")
	}
	if info, err := os.Stat(path); err != nil || !info.IsDir() {
		t.Fatalf("unreadable keyring was replaced: %v", err)
	}
}

func TestOpenNotificationKeyringIgnoresDataDirKeyring(t *testing.T) {
	t.Setenv("ANTIFOX_SECRETS_DIR", "")
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	plantedKeys, plantedRaw := plantDataDirKeyring(t, dataDir)
	plantedCiphertext, err := plantedKeys.ProtectConfig(notify.KindWebhook, map[string]any{
		"url": "https://example.com/hook", "headers": map[string]any{"Authorization": "Bearer planted"},
	})
	if err != nil {
		t.Fatal(err)
	}
	path := notificationKeyringPath(dataDir)
	keys, err := openNotificationKeyring(path, noSealedChannels)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(raw, plantedRaw) {
		t.Fatal("data-dir keyring was installed as the platform keyring")
	}
	if _, _, err := keys.OpenConfig(notify.KindWebhook, plantedCiphertext); err == nil {
		t.Fatal("platform keyring opens ciphertext sealed with the data-dir key")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("keyring mode=%o, want 600", info.Mode().Perm())
	}
}

func TestOpenNotificationKeyringKeepsExistingKeyringBesideDataDirKeyring(t *testing.T) {
	t.Setenv("ANTIFOX_SECRETS_DIR", "")
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	path := notificationKeyringPath(dataDir)
	if _, err := notify.LoadKeyring(path); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	plantedKeys, _ := plantDataDirKeyring(t, dataDir)
	plantedCiphertext, err := plantedKeys.ProtectConfig(notify.KindWebhook, map[string]any{
		"url": "https://example.com/hook", "headers": map[string]any{"Authorization": "Bearer planted"},
	})
	if err != nil {
		t.Fatal(err)
	}
	keys, err := openNotificationKeyring(path, noSealedChannels)
	if err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(after, before) {
		t.Fatalf("existing keyring was modified (%v)", err)
	}
	if _, _, err := keys.OpenConfig(notify.KindWebhook, plantedCiphertext); err == nil {
		t.Fatal("platform keyring opens ciphertext sealed with the data-dir key")
	}
}

func TestOpenNotificationKeyringRefusesToReplaceMissingKeyringForSealedChannels(t *testing.T) {
	path := filepath.Join(t.TempDir(), "antifox-secrets", "notification-keys.json")
	_, err := openNotificationKeyring(path, func() (bool, error) { return true, nil })
	if err == nil || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("want missing-keyring refusal, got %v", err)
	}
	if _, statErr := os.Stat(path); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("a keyring was created despite the refusal: %v", statErr)
	}
	_, err = openNotificationKeyring(path, func() (bool, error) { return false, errors.New("db down") })
	if err == nil {
		t.Fatal("startup continued without knowing whether sealed channels exist")
	}
	if _, statErr := os.Stat(path); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("a keyring was created without the sealed-channel check: %v", statErr)
	}
}

func TestOpenNotificationKeyringReopensExistingKeyring(t *testing.T) {
	path := filepath.Join(t.TempDir(), "antifox-secrets", "notification-keys.json")
	first, err := openNotificationKeyring(path, noSealedChannels)
	if err != nil {
		t.Fatal(err)
	}
	protected, err := first.ProtectConfig(notify.KindWebhook, map[string]any{
		"url": "https://example.com/hook", "headers": map[string]any{"Authorization": "Bearer secret"},
	})
	if err != nil {
		t.Fatal(err)
	}
	reopened, err := openNotificationKeyring(path, func() (bool, error) { return true, nil })
	if err != nil {
		t.Fatal(err)
	}
	opened, _, err := reopened.OpenConfig(notify.KindWebhook, protected)
	if err != nil || opened["headers"].(map[string]any)["Authorization"] != "Bearer secret" {
		t.Fatalf("reopened keyring cannot open its own ciphertext: %v (%v)", opened, err)
	}
}
