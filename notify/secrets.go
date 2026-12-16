package notify

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

const encryptedValuePrefix = "afenc1:"

type keyFile struct {
	Current string            `json:"current"`
	Keys    map[string]string `json:"keys"`
}

// Keyring keeps notification encryption keys in a mode-0600 JSON file outside
// PostgreSQL. Values carry a key version so rotation never makes old rows
// unreadable. The current version is used whenever configuration is resealed.
type Keyring struct {
	mu      sync.RWMutex
	path    string
	current string
	keys    map[string][]byte
	created bool
}

// LoadKeyring opens or creates a versioned AES-256-GCM keyring at path.
func LoadKeyring(path string) (*Keyring, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("notification keyring path is required")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create notification key directory: %w", err)
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		key := make([]byte, 32)
		if _, err := io.ReadFull(rand.Reader, key); err != nil {
			return nil, fmt.Errorf("generate notification key: %w", err)
		}
		k := &Keyring{path: path, current: "v1", keys: map[string][]byte{"v1": key}, created: true}
		if err := k.save(); err != nil {
			return nil, err
		}
		return k, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read notification keyring: %w", err)
	}
	var stored keyFile
	if err := json.Unmarshal(raw, &stored); err != nil {
		return nil, fmt.Errorf("parse notification keyring: %w", err)
	}
	if stored.Current == "" || len(stored.Keys) == 0 {
		return nil, errors.New("notification keyring has no current key")
	}
	k := &Keyring{path: path, current: stored.Current, keys: map[string][]byte{}}
	for version, encoded := range stored.Keys {
		key, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil || len(key) != 32 {
			return nil, fmt.Errorf("notification key %s is not 32-byte base64", version)
		}
		k.keys[version] = key
	}
	if _, ok := k.keys[k.current]; !ok {
		return nil, fmt.Errorf("notification current key %s is missing", k.current)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return nil, fmt.Errorf("restrict notification keyring permissions: %w", err)
	}
	return k, nil
}

func (k *Keyring) save() error {
	k.mu.RLock()
	defer k.mu.RUnlock()
	encoded := keyFile{Current: k.current, Keys: map[string]string{}}
	for version, key := range k.keys {
		encoded.Keys[version] = base64.StdEncoding.EncodeToString(key)
	}
	raw, err := json.Marshal(encoded)
	if err != nil {
		return fmt.Errorf("encode notification keyring: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(k.path), ".notify-keys-*")
	if err != nil {
		return fmt.Errorf("create temporary notification keyring: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fmt.Errorf("restrict temporary notification keyring: %w", err)
	}
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return fmt.Errorf("write notification keyring: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("sync notification keyring: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close notification keyring: %w", err)
	}
	if err := os.Rename(tmpName, k.path); err != nil {
		return fmt.Errorf("install notification keyring: %w", err)
	}
	return nil
}

// Created reports whether this call generated a new key identity. Startup uses
// it to detect a lost keyring instead of silently orphaning existing secrets.
func (k *Keyring) Created() bool {
	if k == nil {
		return false
	}
	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.created
}

// Rotate adds a new current key while retaining all prior decryption keys.
func (k *Keyring) Rotate(version string) error {
	version = strings.TrimSpace(version)
	if version == "" || strings.Contains(version, ":") {
		return errors.New("notification key version must be non-empty and contain no colon")
	}
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return fmt.Errorf("generate notification key: %w", err)
	}
	k.mu.Lock()
	if _, exists := k.keys[version]; exists {
		k.mu.Unlock()
		return fmt.Errorf("notification key version %s already exists", version)
	}
	k.keys[version] = key
	k.current = version
	k.mu.Unlock()
	if err := k.save(); err != nil {
		return fmt.Errorf("rotate notification keyring: %w", err)
	}
	return nil
}

// Versions returns stable key metadata without exposing key material.
func (k *Keyring) Versions() (current string, versions []string) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	for version := range k.keys {
		versions = append(versions, version)
	}
	sort.Strings(versions)
	return k.current, versions
}

func (k *Keyring) seal(kind, field string, value any) (string, error) {
	plain, err := json.Marshal(value)
	if err != nil {
		return "", fmt.Errorf("encode notification credential %s: %w", field, err)
	}
	k.mu.RLock()
	version := k.current
	key := append([]byte(nil), k.keys[version]...)
	k.mu.RUnlock()
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("initialize notification cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("initialize notification GCM: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("generate notification nonce: %w", err)
	}
	aad := []byte(kind + "\x00" + field + "\x00" + version)
	sealed := gcm.Seal(nonce, nonce, plain, aad)
	return encryptedValuePrefix + version + ":" + base64.RawStdEncoding.EncodeToString(sealed), nil
}

func (k *Keyring) open(kind, field, encoded string) (any, error) {
	rest := strings.TrimPrefix(encoded, encryptedValuePrefix)
	version, payload, ok := strings.Cut(rest, ":")
	if !ok || version == "" || payload == "" {
		return nil, fmt.Errorf("notification credential %s has malformed envelope", field)
	}
	k.mu.RLock()
	stored, exists := k.keys[version]
	key := append([]byte(nil), stored...)
	k.mu.RUnlock()
	if !exists {
		return nil, fmt.Errorf("notification credential %s uses unavailable key %s", field, version)
	}
	raw, err := base64.RawStdEncoding.DecodeString(payload)
	if err != nil {
		return nil, fmt.Errorf("decode notification credential %s: %w", field, err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("initialize notification cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("initialize notification GCM: %w", err)
	}
	if len(raw) < gcm.NonceSize()+gcm.Overhead() {
		return nil, fmt.Errorf("notification credential %s is truncated", field)
	}
	aad := []byte(kind + "\x00" + field + "\x00" + version)
	plain, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], aad)
	if err != nil {
		return nil, fmt.Errorf("decrypt notification credential %s: %w", field, err)
	}
	var value any
	if err := json.Unmarshal(plain, &value); err != nil {
		return nil, fmt.Errorf("decode notification credential %s value: %w", field, err)
	}
	return value, nil
}

// ProtectConfig seals every declared credential with the current key. It first
// accepts both encrypted and legacy plaintext input, so saving an old channel
// transparently migrates it. Malformed ciphertext is never treated as legacy.
func (k *Keyring) ProtectConfig(kind string, cfg map[string]any) (map[string]any, error) {
	plain, _, err := k.OpenConfig(kind, cfg)
	if err != nil {
		return nil, err
	}
	channel, ok := Get(kind)
	if !ok {
		return nil, fmt.Errorf("unregistered channel kind %q", kind)
	}
	out := cloneConfig(plain)
	for _, field := range channel.SecretKeys() {
		value, present := out[field]
		if !present || value == nil {
			continue
		}
		if text, ok := value.(string); ok && strings.TrimSpace(text) == "" {
			continue
		}
		sealed, err := k.seal(kind, field, value)
		if err != nil {
			return nil, err
		}
		out[field] = sealed
	}
	return out, nil
}

// OpenConfig returns a deep copy with credentials decrypted. reseal is true for
// legacy plaintext values or ciphertext written by a non-current key. Callers
// may use it for startup migration; ordinary reads have no write side effects.
func (k *Keyring) OpenConfig(kind string, cfg map[string]any) (opened map[string]any, reseal bool, err error) {
	channel, ok := Get(kind)
	if !ok {
		return nil, false, fmt.Errorf("unregistered channel kind %q", kind)
	}
	out := cloneConfig(cfg)
	current, _ := k.Versions()
	for _, field := range channel.SecretKeys() {
		value, present := out[field]
		if !present || value == nil {
			continue
		}
		text, isString := value.(string)
		if !isString || !strings.HasPrefix(text, encryptedValuePrefix) {
			reseal = true
			continue
		}
		plain, err := k.open(kind, field, text)
		if err != nil {
			return nil, false, err
		}
		out[field] = plain
		version := strings.TrimPrefix(text, encryptedValuePrefix)
		if keyVersion, _, ok := strings.Cut(version, ":"); ok && keyVersion != current {
			reseal = true
		}
	}
	return out, reseal, nil
}

func cloneConfig(cfg map[string]any) map[string]any {
	out := make(map[string]any, len(cfg))
	for key, value := range cfg {
		out[key] = value
	}
	return out
}
