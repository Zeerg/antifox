package policy

import (
	"fmt"
	"os"
	"strings"
	"sync"
)

var (
	vaultMu sync.RWMutex
	vault   = map[string]string{}
)

// IsolateCredentials removes every credential-bearing variable from the
// process environment and retains its value for application lookups. Call once,
// as early as possible in main, before configuration is read or children start.
//
// Bash, custom tools, and stdio MCP servers inherit os.Environ(). Scrubbing the
// parent environment therefore protects all of them without changing how their
// explicitly configured, non-inherited environment additions are handled.
func IsolateCredentials() error {
	vaultMu.Lock()
	defer vaultMu.Unlock()

	for _, kv := range os.Environ() {
		i := strings.IndexByte(kv, '=')
		if i <= 0 {
			continue
		}
		name, value := kv[:i], kv[i+1:]
		if !IsSecretEnvName(name) {
			continue
		}
		vault[strings.ToUpper(name)] = value
		if err := os.Unsetenv(name); err != nil {
			return fmt.Errorf("isolate credential environment variable %s: %w", name, err)
		}
	}
	return nil
}

// Lookup resolves a variable from the current environment first, then from
// values retained by IsolateCredentials. Environment-first lookup preserves the
// usual ability to override a value explicitly after startup.
func Lookup(name string) (string, bool) {
	if value, ok := os.LookupEnv(name); ok {
		return value, true
	}
	vaultMu.RLock()
	value, ok := vault[strings.ToUpper(name)]
	vaultMu.RUnlock()
	return value, ok
}

// LookupNonEmpty resolves a variable and trims surrounding whitespace. Empty
// values are returned as the empty string, matching os.Getenv callers.
func LookupNonEmpty(name string) string {
	value, _ := Lookup(name)
	return strings.TrimSpace(value)
}
