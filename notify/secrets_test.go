package notify

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestKeyringProtectOpenLegacyAndPermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets", "notify-keys.json")
	keys, err := LoadKeyring(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("keyring mode = %o, want 600", info.Mode().Perm())
	}
	plain := map[string]any{"host": "smtp.example.com", "password": "secret-password", "port": float64(587)}
	opened, reseal, err := keys.OpenConfig(KindEmail, plain)
	if err != nil || !reseal || opened["password"] != "secret-password" {
		t.Fatalf("legacy passthrough opened=%v reseal=%v err=%v", opened, reseal, err)
	}
	protected, err := keys.ProtectConfig(KindEmail, plain)
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(protected)
	if strings.Contains(string(encoded), "secret-password") || !strings.HasPrefix(protected["password"].(string), encryptedValuePrefix+"v1:") {
		t.Fatalf("protected config is not versioned ciphertext: %s", encoded)
	}
	if protected["host"] != "smtp.example.com" {
		t.Fatal("non-credential configuration was modified")
	}
	opened, reseal, err = keys.OpenConfig(KindEmail, protected)
	if err != nil || reseal || opened["password"] != "secret-password" {
		t.Fatalf("ciphertext round trip opened=%v reseal=%v err=%v", opened, reseal, err)
	}
}

func TestKeyringRotationRetainsOldKeysAndReseals(t *testing.T) {
	keys, err := LoadKeyring(filepath.Join(t.TempDir(), "keys.json"))
	if err != nil {
		t.Fatal(err)
	}
	old, err := keys.ProtectConfig(KindWebhook, map[string]any{
		"url": "https://example.com/hook", "headers": map[string]any{"Authorization": "Bearer secret"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := keys.Rotate("v2"); err != nil {
		t.Fatal(err)
	}
	opened, reseal, err := keys.OpenConfig(KindWebhook, old)
	if err != nil || !reseal {
		t.Fatalf("old ciphertext did not request reseal: reseal=%v err=%v", reseal, err)
	}
	if opened["headers"].(map[string]any)["Authorization"] != "Bearer secret" {
		t.Fatal("old key could not decrypt after rotation")
	}
	resealed, err := keys.ProtectConfig(KindWebhook, old)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(resealed["url"].(string), encryptedValuePrefix+"v2:") {
		t.Fatalf("resealed value did not use current key: %v", resealed["url"])
	}
	current, versions := keys.Versions()
	if current != "v2" || len(versions) != 2 {
		t.Fatalf("key metadata current=%s versions=%v", current, versions)
	}
}

func TestKeyringRejectsTamperingWrongContextAndMalformedEnvelope(t *testing.T) {
	keys, err := LoadKeyring(filepath.Join(t.TempDir(), "keys.json"))
	if err != nil {
		t.Fatal(err)
	}
	protected, err := keys.ProtectConfig(KindEmail, map[string]any{"password": "secret"})
	if err != nil {
		t.Fatal(err)
	}
	ciphertext := protected["password"].(string)
	if _, _, err := keys.OpenConfig(KindWebhook, map[string]any{"url": ciphertext}); err == nil {
		t.Fatal("ciphertext was accepted under a different channel/field AAD")
	}
	tampered := map[string]any{"password": ciphertext[:len(ciphertext)-2] + "AA"}
	if _, _, err := keys.OpenConfig(KindEmail, tampered); err == nil {
		t.Fatal("tampered ciphertext was accepted")
	}
	if _, _, err := keys.OpenConfig(KindEmail, map[string]any{"password": encryptedValuePrefix + "broken"}); err == nil {
		t.Fatal("malformed encrypted envelope fell back to plaintext")
	}
}

func TestKeyringConcurrentUse(t *testing.T) {
	keys, err := LoadKeyring(filepath.Join(t.TempDir(), "keys.json"))
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 30; j++ {
				protected, err := keys.ProtectConfig(KindTelegram, map[string]any{"bot_token": "secret", "chat_id": "1"})
				if err != nil {
					t.Error(err)
					return
				}
				opened, _, err := keys.OpenConfig(KindTelegram, protected)
				if err != nil || opened["bot_token"] != "secret" {
					t.Errorf("concurrent round trip opened=%v err=%v", opened, err)
					return
				}
			}
		}()
	}
	wg.Wait()
}

func TestLoadKeyringReportsCreation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys.json")
	first, err := LoadKeyring(path)
	if err != nil {
		t.Fatal(err)
	}
	if !first.Created() {
		t.Fatal("new keyring was not marked created")
	}
	reopened, err := LoadKeyring(path)
	if err != nil {
		t.Fatal(err)
	}
	if reopened.Created() {
		t.Fatal("existing keyring was marked created")
	}
}
