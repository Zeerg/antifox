// Package policy keeps process credentials available to AntiFox without
// exposing them to child processes through the inherited environment.
package policy

import "strings"

// secretEnvNames contains credentials and credential-bearing configuration
// that must not be inherited by agent-controlled subprocesses.
var secretEnvNames = map[string]bool{
	"ANTHROPIC_API_KEY":              true,
	"OPENAI_API_KEY":                 true,
	"ANTIFOX_PG_DSN":                 true,
	"ANTIFOX_ADMIN_PASSWORD":         true,
	"ANTIFOX_SETUP_TOKEN":            true,
	"AWS_ACCESS_KEY_ID":              true,
	"AWS_SECRET_ACCESS_KEY":          true,
	"AWS_SESSION_TOKEN":              true,
	"GITHUB_TOKEN":                   true,
	"GH_TOKEN":                       true,
	"GOOGLE_APPLICATION_CREDENTIALS": true,
	"AZURE_CLIENT_SECRET":            true,
	"NPM_TOKEN":                      true,
	"DOCKER_AUTH_CONFIG":             true,
}

// secretNameLooksSensitive catches project-specific credentials without
// requiring every variable name to be listed explicitly.
func secretNameLooksSensitive(name string) bool {
	u := strings.ToUpper(name)
	for _, suffix := range []string{"_KEY", "_TOKEN", "_SECRET", "_PASSWORD", "_PASSWD", "_CREDENTIALS"} {
		if strings.HasSuffix(u, suffix) {
			return true
		}
	}
	return false
}

// IsSecretEnvName reports whether name identifies a credential that must be
// removed before a child process inherits the environment.
func IsSecretEnvName(name string) bool {
	return secretEnvNames[strings.ToUpper(name)] || secretNameLooksSensitive(name)
}

// SecretEnvNamesIn returns only the names of credential-bearing entries in env.
// Values are deliberately excluded so callers can safely report the result.
func SecretEnvNamesIn(env []string) []string {
	out := make([]string, 0, 4)
	for _, kv := range env {
		i := strings.IndexByte(kv, '=')
		if i <= 0 {
			continue
		}
		name := kv[:i]
		if IsSecretEnvName(name) {
			out = append(out, name)
		}
	}
	return out
}
