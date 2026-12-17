package tool

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"runtime/debug"
	"strings"

	"antifox/engine/toolidentity"
)

// aliasTool changes only the dispatch name. The handler, schema, description,
// permissions, and scheduling behavior remain those of the official tool.
type aliasTool struct {
	CoreTool
	name string
}

func (a *aliasTool) Name() string { return a.name }

// toolAliasNames returns common model spellings for a CamelCase tool name. The
// original spelling is never duplicated, and tools already named in lowercase
// need no aliases.
func toolAliasNames(name string) []string {
	if name == strings.ToLower(name) {
		return nil
	}
	candidates := []string{strings.ToLower(name), camelToSnake(name), strings.ToUpper(name)}
	out := make([]string, 0, len(candidates))
	seen := map[string]bool{name: true}
	for _, candidate := range candidates {
		if candidate == "" || seen[candidate] {
			continue
		}
		seen[candidate] = true
		out = append(out, candidate)
	}
	return out
}

// camelToSnake converts CamelCase to snake_case while keeping acronym runs
// together (WebFetch → web_fetch, LS → ls).
func camelToSnake(s string) string {
	runes := []rune(s)
	var b strings.Builder
	for i, r := range runes {
		if r >= 'A' && r <= 'Z' {
			if i > 0 {
				prev := runes[i-1]
				var next rune
				if i+1 < len(runes) {
					next = runes[i+1]
				}
				if (prev >= 'a' && prev <= 'z') || (next >= 'a' && next <= 'z') {
					b.WriteByte('_')
				}
			}
			b.WriteRune(r + ('a' - 'A'))
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// AddToolAliasesSeparate makes exact-match dispatch tolerant of model naming
// drift while keeping aliases out of the deferred-discovery surface. The
// returned alias names must be hidden from provider schemas separately from
// DeferredTools; otherwise the model sees duplicate tools and SearchExtraTools
// advertises aliases as if they were discoverable capabilities.
func AddToolAliasesSeparate(tools []CoreTool, deferred []string) (out []CoreTool, keptDeferred []string, aliases []string) {
	taken := make(map[string]bool, len(tools)+len(deferred))
	for _, t := range tools {
		taken[t.Name()] = true
	}
	for _, name := range deferred {
		taken[name] = true
	}
	out = append([]CoreTool(nil), tools...)
	keptDeferred = append([]string(nil), deferred...)
	// Register every official name before generating aliases so a custom tool
	// whose real name looks like an alias keeps its own identity.
	for _, t := range tools {
		toolidentity.RegisterTool(t.Name())
	}
	for _, t := range tools {
		for _, alias := range toolAliasNames(t.Name()) {
			if taken[alias] {
				continue
			}
			taken[alias] = true
			toolidentity.RegisterAlias(alias, t.Name())
			out = append(out, &aliasTool{CoreTool: t, name: alias})
			aliases = append(aliases, alias)
		}
	}
	return out, keptDeferred, aliases
}

// AddToolAliases retains the original API: aliases are appended to the
// deferred list. New code should use AddToolAliasesSeparate so aliases stay
// dispatch-only and do not become discoverable tools.
func AddToolAliases(tools []CoreTool, deferred []string) ([]CoreTool, []string) {
	out, keptDeferred, aliases := AddToolAliasesSeparate(tools, deferred)
	return out, append(keptDeferred, aliases...)
}

// GuardPanic converts a tool-handler panic into an ordinary tool error, allowing
// the model to correct the call instead of crashing the process and replaying the
// same panic after restart.
func GuardPanic(t CoreTool) CoreTool { return &guardedTool{CoreTool: t} }

type guardedTool struct{ CoreTool }

func (g *guardedTool) Call(ctx context.Context, in json.RawMessage, tc *ToolContext) (res Result, err error) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[tools] %s panic: %v\n%s", g.Name(), r, debug.Stack())
			res, err = Errorf(fmt.Sprintf("tool %s failed after an internal panic: %v; adjust the arguments or use another tool", g.Name(), r)), nil
		}
	}()
	return g.CoreTool.Call(ctx, in, tc)
}
