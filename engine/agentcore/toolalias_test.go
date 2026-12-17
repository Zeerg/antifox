package agentcore

import (
	"context"
	"errors"
	"iter"
	"strings"
	"testing"

	"antifox/engine/harness"
	"antifox/engine/llm"
	"antifox/engine/permission"
	"antifox/engine/tool"
)

type webFetchAliasProvider struct{ calls int }

func (p *webFetchAliasProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		p.calls++
		if p.calls == 1 {
			yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: "call-1", ToolName: "web_fetch"}, nil)
			yield(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: `{}`}, nil)
			yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "tool_use"}, nil)
			yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
			return
		}
		yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "done"}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (p *webFetchAliasProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "", llm.Usage{}, errors.New("unexpected non-streaming call")
}

func TestSessionDispatchesSDKInjectedToolAlias(t *testing.T) {
	prov := &webFetchAliasProvider{}
	unlock := tool.NewUnlockSet()
	s := NewSession(Options{
		Provider:               prov,
		Tools:                  []tool.CoreTool{},
		EnableWebFetch:         true,
		DisableBackgroundTasks: true,
		PermissionMode:         permission.ModeBypass,
		UnlockSet:              unlock,
	})
	defer s.Close()
	// ExecuteExtraTool runs its target without the hooks a direct call gets, so
	// an alias of a core tool must never become reachable through it.
	if unlock.Has("web_fetch") {
		t.Fatal("WebFetch alias was added to the deferred-tool unlock set")
	}
	var toolResult string
	for ev, err := range s.Prompt(context.Background(), "use the drifted tool name") {
		if err != nil {
			t.Fatal(err)
		}
		if ev.Kind == harness.KindToolResult && ev.ToolResult != nil {
			for _, block := range ev.ToolResult.Content {
				toolResult += block.Text
			}
		}
	}
	if prov.calls != 2 {
		t.Fatalf("provider calls = %d, want tool turn plus final answer", prov.calls)
	}
	if toolResult == "" || strings.Contains(toolResult, "unknown tool") {
		t.Fatalf("web_fetch dispatch result = %q, want the WebFetch handler's validation result", toolResult)
	}
}
