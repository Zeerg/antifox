package tool

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestToolAliasNames(t *testing.T) {
	tests := []struct {
		name string
		want []string
	}{
		{name: "Bash", want: []string{"bash", "BASH"}},
		{name: "WebFetch", want: []string{"webfetch", "web_fetch", "WEBFETCH"}},
		{name: "TodoWrite", want: []string{"todowrite", "todo_write", "TODOWRITE"}},
		{name: "LS", want: []string{"ls"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := toolAliasNames(tt.name)
			for _, want := range tt.want {
				if !slices.Contains(got, want) {
					t.Errorf("toolAliasNames(%q) = %v, missing %q", tt.name, got, want)
				}
			}
			if slices.Contains(got, tt.name) {
				t.Errorf("toolAliasNames(%q) duplicated the official name: %v", tt.name, got)
			}
		})
	}
	if got := toolAliasNames("web_fetch"); len(got) != 0 {
		t.Fatalf("lowercase tool should have no aliases, got %v", got)
	}
}

func TestAddToolAliasesDelegatesAndSkipsTaken(t *testing.T) {
	called := false
	official := Build(Spec{
		Name:        "Bash",
		Description: "run a shell command",
		Run: func(context.Context, json.RawMessage, *ToolContext) (Result, error) {
			called = true
			return Text("ok"), nil
		},
	})
	camel := Build(Spec{Name: "WebFetch"})
	lower := Build(Spec{Name: "webfetch"})
	base := []CoreTool{official, camel, lower}
	baseDeferred := []string{"BASH"}
	tools, deferred := AddToolAliases(base, baseDeferred)
	if len(base) != 3 || len(baseDeferred) != 1 {
		t.Fatal("AddToolAliases mutated its input slices")
	}
	byName := map[string]CoreTool{}
	for _, tool := range tools {
		byName[tool.Name()] = tool
	}
	alias := byName["bash"]
	if alias == nil {
		t.Fatalf("bash alias not registered: %v", byName)
	}
	if alias.Description() != official.Description() {
		t.Fatalf("alias description = %q, want %q", alias.Description(), official.Description())
	}
	if _, err := alias.Call(context.Background(), json.RawMessage(`{}`), nil); err != nil || !called {
		t.Fatalf("alias did not delegate to official handler: called=%v err=%v", called, err)
	}
	if !slices.Contains(deferred, "bash") || !slices.Contains(deferred, "web_fetch") {
		t.Fatalf("alias schemas were not deferred: %v", deferred)
	}
	if got := byName["webfetch"]; got != lower {
		t.Fatal("an alias shadowed an existing lowercase tool")
	}
	if _, exists := byName["BASH"]; exists {
		t.Fatal("deferred name should prevent BASH alias registration")
	}
}

func TestGuardPanicReturnsToolError(t *testing.T) {
	base := Build(Spec{
		Name: "Bash",
		Run: func(context.Context, json.RawMessage, *ToolContext) (Result, error) {
			panic("boom")
		},
	})
	res, err := GuardPanic(base).Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatalf("panic escaped as a Go error instead of a tool result: %v", err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "Bash") || !strings.Contains(res.Flatten(), "boom") {
		t.Fatalf("panic result = %+v (%q), want a named tool error", res, res.Flatten())
	}
}
