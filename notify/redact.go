package notify

import (
	"fmt"
	"sort"
	"strings"
)

// RedactChannelError removes URLs and every declared credential value before
// an adapter error is persisted, logged, or returned by the test-send API.
// Remote services can reflect Authorization headers or tokens in response
// bodies, so URL-only redaction is insufficient.
func RedactChannelError(kind string, cfg map[string]any, err error) error {
	if err == nil {
		return nil
	}
	text := redactURLsInText(err.Error())
	channel, ok := Get(kind)
	if !ok {
		return fmt.Errorf("%s", text)
	}
	var secrets []string
	for _, key := range channel.SecretKeys() {
		collectSecretStrings(cfg[key], &secrets)
	}
	// Replace longer values first so a token that contains another token cannot
	// leave a recognizable suffix behind.
	sort.Slice(secrets, func(i, j int) bool { return len(secrets[i]) > len(secrets[j]) })
	for _, secret := range secrets {
		if len(secret) >= 4 {
			text = strings.ReplaceAll(text, secret, "[redacted]")
		}
	}
	return fmt.Errorf("%s", text)
}

func collectSecretStrings(value any, out *[]string) {
	switch typed := value.(type) {
	case string:
		if typed != "" {
			*out = append(*out, typed)
		}
	case map[string]string:
		for _, item := range typed {
			collectSecretStrings(item, out)
		}
	case map[string]any:
		for _, item := range typed {
			collectSecretStrings(item, out)
		}
	case []string:
		for _, item := range typed {
			collectSecretStrings(item, out)
		}
	case []any:
		for _, item := range typed {
			collectSecretStrings(item, out)
		}
	}
}
