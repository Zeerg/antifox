package resetdata

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"antifox/db"
	"antifox/notify"
	_ "github.com/jackc/pgx/v5/stdlib"
)

func TestResetPreservesNotificationChannelDecryptability(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("antifox_reset_roundtrip_%d", time.Now().UnixNano())
	u.Path = "/" + name
	d, err := db.Open(u.String())
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() {
		_ = d.Close()
		admin := *u
		admin.Path = "/postgres"
		conn, err := sql.Open("pgx", admin.String())
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = conn.Exec(`DROP DATABASE IF EXISTS ` + name + ` WITH (FORCE)`)
	})

	dataDir := t.TempDir()
	writeFiles(t, dataDir, "jwt.key", "secrets/agent-payload", "payload.txt")
	// A configured secrets dir inside the data dir must survive the wipe.
	keyringPath := filepath.Join(dataDir, "keys", "notification-keys.json")
	keys, err := notify.LoadKeyring(keyringPath)
	if err != nil {
		t.Fatal(err)
	}
	d.SetNotificationKeyring(keys)
	enabled := true
	channelID, err := d.SaveNotificationChannel(context.Background(), &db.NotificationChannel{
		Name: "roundtrip", Kind: notify.KindWebhook, Enabled: &enabled, Mode: db.NotifyModeRealtime,
		Config: json.RawMessage(`{"url":"https://example.com/hook","headers":{"Authorization":"Bearer secret-token"}}`),
		Filter: json.RawMessage(`{}`), RatePerMin: 0,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := WipeDataDir(dataDir, filepath.Join(dataDir, "skills"), keyringPath); err != nil {
		t.Fatal(err)
	}
	if err := d.WipeEngagementData(); err != nil {
		t.Fatal(err)
	}
	if exists(filepath.Join(dataDir, "secrets", "agent-payload")) {
		t.Fatal("agent-written secret survived reset")
	}
	reloaded, err := notify.LoadKeyring(keyringPath)
	if err != nil {
		t.Fatal(err)
	}
	d.SetNotificationKeyring(reloaded)
	channel, err := d.NotificationChannelByID(context.Background(), channelID)
	if err != nil {
		t.Fatal(err)
	}
	if channel.ConfigError != "" {
		t.Fatalf("channel config unreadable after reset: %s", channel.ConfigError)
	}
	var cfg map[string]any
	if err := json.Unmarshal(channel.Config, &cfg); err != nil {
		t.Fatal(err)
	}
	headers, _ := cfg["headers"].(map[string]any)
	if headers["Authorization"] != "Bearer secret-token" {
		t.Fatalf("channel credentials changed across reset: %v", cfg)
	}
}
