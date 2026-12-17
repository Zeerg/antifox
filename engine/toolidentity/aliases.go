// Package toolidentity provides one canonical tool name for safety decisions.
// Alias tolerance is a dispatch convenience; it must never create a different
// security identity for guard, intercept, permission, or audit checks.
package toolidentity

import (
	"strings"
	"sync"
)

var (
	exact   sync.Map // official name -> struct{}
	aliases sync.Map // lower-case alias -> official name
)

func init() {
	builtins := []string{
		"Bash", "WebFetch", "WebSearch", "Write", "Edit", "MultiEdit",
		"Read", "LS", "Glob", "Grep", "TodoWrite", "Sleep", "NotebookEdit",
	}
	for _, name := range builtins {
		RegisterTool(name)
	}
	// Static aliases keep safety decisions canonical even in contexts that
	// build a guard without constructing an agent session first.
	for _, name := range builtins {
		for _, alias := range builtinAliases(name) {
			RegisterAlias(alias, name)
		}
	}
}

func builtinAliases(name string) []string {
	var snake strings.Builder
	runes := []rune(name)
	for i, r := range runes {
		if r >= 'A' && r <= 'Z' {
			if i > 0 {
				prev := runes[i-1]
				var next rune
				if i+1 < len(runes) {
					next = runes[i+1]
				}
				if (prev >= 'a' && prev <= 'z') || (next >= 'a' && next <= 'z') {
					snake.WriteByte('_')
				}
			}
			snake.WriteRune(r + ('a' - 'A'))
			continue
		}
		snake.WriteRune(r)
	}
	return []string{strings.ToLower(name), snake.String(), strings.ToUpper(name)}
}

// RegisterTool records an official tool name. Names that collide with a
// built-in alias are deliberately not allowed to replace the built-in security
// identity: a custom tool called "read" must not make later sessions treat an
// arbitrary tool as the trusted read-only built-in (or vice versa).
func RegisterTool(name string) {
	if name == "" {
		return
	}
	if _, reserved := aliases.Load(strings.ToLower(name)); reserved {
		return
	}
	exact.Store(name, struct{}{})
}

// RegisterAlias maps an alias spelling to its official tool name.
func RegisterAlias(alias, official string) {
	if alias == "" || official == "" || alias == official {
		return
	}
	if _, exists := exact.Load(alias); exists {
		return
	}
	aliases.Store(strings.ToLower(alias), official)
}

// IsReservedAlias reports whether name is a built-in alias spelling that a
// custom tool must not claim.
func IsReservedAlias(name string) bool {
	_, ok := aliases.Load(strings.ToLower(strings.TrimSpace(name)))
	return ok
}

// Canonical returns the official name for an alias, or name unchanged when the
// caller is using an official tool name.
func Canonical(name string) string {
	if _, ok := exact.Load(name); ok {
		return name
	}
	if canonical, ok := aliases.Load(strings.ToLower(name)); ok {
		return canonical.(string)
	}
	return name
}
