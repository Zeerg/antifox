package intercept

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestBuildReviewInputIncludesOnlyExplicitHumanBackground(t *testing.T) {
	arguments := json.RawMessage(`{"command":"cat report.md"}`)
	ctx := WithReviewContext(t.Context(), "/work/session", ReviewBackground{Source: BackgroundUserMessage, Text: "Read the report created in this session"})
	input, err := BuildReviewInput(ctx, "Bash", arguments)
	if err != nil {
		t.Fatal(err)
	}
	if input.Version != 4 || input.Tool != "Bash" || input.WorkingDir != "/work/session" || string(input.Arguments) != string(arguments) {
		t.Fatalf("unexpected review input: %+v", input)
	}
	if input.Background == nil || input.Background.Text != "Read the report created in this session" {
		t.Fatalf("explicit background was lost: %+v", input.Background)
	}
	encoded, _ := json.Marshal(input)
	for _, forbidden := range []string{"task_description", "goal", "history", "worker_intent", "scheduler"} {
		if strings.Contains(string(encoded), forbidden) {
			t.Fatalf("review input contains forbidden field %q: %s", forbidden, encoded)
		}
	}
}

func TestBuildReviewInputRejectsGeneratedOrEmptyBackground(t *testing.T) {
	for _, background := range []ReviewBackground{
		{Source: "worker_summary", Text: "generated direction"},
		{Source: BackgroundUserMessage, Text: "   "},
		{Text: "source is missing"},
	} {
		ctx := WithReviewContext(t.Context(), "", background)
		input, err := BuildReviewInput(ctx, "Read", json.RawMessage(`{}`))
		if err != nil {
			t.Fatal(err)
		}
		if input.Background != nil {
			t.Fatalf("untrusted background included: %+v", input.Background)
		}
	}
}

func TestBuildReviewInputBoundsBackgroundNotArguments(t *testing.T) {
	longArgument := strings.Repeat("x", reviewTextLimit+100)
	arguments, _ := json.Marshal(map[string]string{"text": longArgument})
	ctx := WithReviewContext(t.Context(), "", ReviewBackground{Source: BackgroundUserMessage, Text: strings.Repeat("🙂", reviewTextLimit)})
	input, err := BuildReviewInput(ctx, "Write", arguments)
	if err != nil {
		t.Fatal(err)
	}
	if input.Background == nil || !input.Background.Truncated || len(input.Background.Text) > reviewTextLimit {
		t.Fatalf("background was not safely bounded: %+v", input.Background)
	}
	if len(input.Arguments) != len(arguments) {
		t.Fatal("current tool arguments were truncated")
	}
}

func TestBuildReviewInputRejectsMalformedArguments(t *testing.T) {
	if _, err := BuildReviewInput(t.Context(), "Bash", json.RawMessage(`{"command":`)); err == nil {
		t.Fatal("malformed current arguments accepted")
	}
}

func TestWithReviewWorkingDirectoryDoesNotInventBackground(t *testing.T) {
	ctx := WithReviewWorkingDirectory(t.Context(), "/work")
	input, err := BuildReviewInput(ctx, "Read", json.RawMessage(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if input.WorkingDir != "/work" || input.Background != nil {
		t.Fatalf("working directory helper changed background: %+v", input)
	}
}
