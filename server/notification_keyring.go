package server

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"antifox/notify"
)

// notificationKeyringPath places the notification keyring outside the
// agent-writable data directory: in ANTIFOX_SECRETS_DIR when set, otherwise in
// antifox-secrets next to the data dir.
func notificationKeyringPath(dataDir string) string {
	if dir := strings.TrimSpace(os.Getenv("ANTIFOX_SECRETS_DIR")); dir != "" {
		return filepath.Join(dir, "notification-keys.json")
	}
	return filepath.Join(filepath.Dir(filepath.Clean(dataDir)), "antifox-secrets", "notification-keys.json")
}

// openNotificationKeyring loads the keyring at path. A keyring that exists but
// cannot be read or parsed is a startup error and is left untouched for the
// operator to repair. A new key is generated only when the file is absent and
// hasSealedChannels reports no ciphertext that the lost key would orphan.
func openNotificationKeyring(path string, hasSealedChannels func() (bool, error)) (*notify.Keyring, error) {
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		sealed, err := hasSealedChannels()
		if err != nil {
			return nil, fmt.Errorf("check notification encryption state: %w", err)
		}
		if sealed {
			return nil, fmt.Errorf("notification encryption keyring is missing at %s; restore it from backup before starting (refusing to create a new key that cannot decrypt existing channels)", path)
		}
	}
	keys, err := notify.LoadKeyring(path)
	if err != nil {
		return nil, fmt.Errorf("initialize notification encryption: %w", err)
	}
	return keys, nil
}
