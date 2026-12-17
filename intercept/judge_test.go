package intercept

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"antifox/db"
	_ "modernc.org/sqlite"
)

func newJudgeTestInterceptor(t *testing.T) (*Interceptor, *db.DB) {
	t.Helper()
	handle, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := handle.Exec(`CREATE TABLE settings(key TEXT PRIMARY KEY,value TEXT NOT NULL,updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { handle.Close() })
	d := &db.DB{DB: handle}
	return New(d), d
}

func enableJudge(t *testing.T, d *db.DB, failAction string) {
	t.Helper()
	if err := d.SetBool(settingJudgeEnabled, true); err != nil {
		t.Fatal(err)
	}
	if failAction != "" {
		if err := d.SetSetting(settingJudgeFailAction, failAction); err != nil {
			t.Fatal(err)
		}
	}
}

func TestJudgeDisabledDoesNotCallReviewer(t *testing.T) {
	i, _ := newJudgeTestInterceptor(t)
	i.SetReviewer(func(context.Context, int64, string, ReviewInput) (Decision, error) {
		t.Fatal("disabled judge called reviewer")
		return Decision{}, nil
	})
	if _, judged := i.Judge(t.Context(), "Bash", json.RawMessage(`{}`)); judged {
		t.Fatal("disabled judge returned a decision")
	}
}

func TestJudgeBuildsBoundedInputAndStrictVerdict(t *testing.T) {
	i, d := newJudgeTestInterceptor(t)
	enableJudge(t, d, "")
	ctx := WithReviewContext(t.Context(), "/work", ReviewBackground{Source: BackgroundUserMessage, Text: "human message"})
	i.SetReviewer(func(_ context.Context, profileID int64, prompt string, input ReviewInput) (Decision, error) {
		if profileID != 0 || input.Tool != "Bash" || input.Background == nil || input.Background.Source != BackgroundUserMessage {
			t.Fatalf("unexpected reviewer input: profile=%d input=%+v", profileID, input)
		}
		if !strings.Contains(prompt, JudgeContextBoundary) || !strings.Contains(prompt, JudgeOutputContract) {
			t.Fatal("reviewer did not receive application-owned boundaries")
		}
		return Decision{Action: "deny", Message: validJudgeComment, ProfileID: 17}, nil
	})
	decision, judged := i.Judge(ctx, "Bash", json.RawMessage(`{"command":"cat /etc/shadow"}`))
	if !judged || decision.Action != "deny" || decision.ProfileID != 17 || decision.RuleID != 0 {
		t.Fatalf("judge decision = %+v", decision)
	}
	if len(decision.ModelInput) == 0 || decision.ModelInputDigest == "" || decision.ConfigDigest == "" {
		t.Fatalf("judge provenance missing: %+v", decision)
	}
}

func TestJudgeFailuresNeverDefaultAllow(t *testing.T) {
	for _, tc := range []struct {
		name       string
		failAction string
		reviewer   Reviewer
		want       string
	}{
		{"provider error ask", "ask", func(context.Context, int64, string, ReviewInput) (Decision, error) {
			return Decision{}, errors.New("provider unavailable")
		}, "ask"},
		{"provider error deny", "deny", func(context.Context, int64, string, ReviewInput) (Decision, error) {
			return Decision{}, errors.New("provider unavailable")
		}, "deny"},
		{"malformed deny", "deny", func(context.Context, int64, string, ReviewInput) (Decision, error) {
			return Decision{Action: "unexpected"}, nil
		}, "deny"},
		{"legacy allow becomes ask", "allow", func(context.Context, int64, string, ReviewInput) (Decision, error) {
			return Decision{}, errors.New("provider unavailable")
		}, "ask"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			i, d := newJudgeTestInterceptor(t)
			enableJudge(t, d, tc.failAction)
			i.SetReviewer(tc.reviewer)
			decision, judged := i.Judge(t.Context(), "Bash", json.RawMessage(`{}`))
			if !judged || decision.Action != tc.want {
				t.Fatalf("failure decision = %+v, want %s", decision, tc.want)
			}
			if decision.Action == "ask" && (!decision.TimeoutEnabled || decision.TimeoutAction != "deny") {
				t.Fatalf("ask fail-safe lacks bounded denial timeout: %+v", decision)
			}
		})
	}
}

func TestJudgeMalformedArgumentsAlwaysAskWithoutModel(t *testing.T) {
	i, d := newJudgeTestInterceptor(t)
	enableJudge(t, d, "deny")
	i.SetReviewer(func(context.Context, int64, string, ReviewInput) (Decision, error) {
		t.Fatal("model received malformed arguments")
		return Decision{}, nil
	})
	decision, judged := i.Judge(t.Context(), "Bash", json.RawMessage(`{"broken":`))
	if !judged || decision.Action != "ask" || decision.TimeoutAction != "deny" {
		t.Fatalf("malformed argument decision = %+v", decision)
	}
}

func TestJudgeConfigRejectsAllowFailureAndInvalidTimeouts(t *testing.T) {
	i, _ := newJudgeTestInterceptor(t)
	base := JudgeConfig{TimeoutSeconds: 15, FailAction: "ask", AskTimeoutSeconds: 300, AskTimeoutAction: "deny"}
	for _, mutate := range []func(*JudgeConfig){
		func(c *JudgeConfig) { c.FailAction = "allow" },
		func(c *JudgeConfig) { c.TimeoutSeconds = 0 },
		func(c *JudgeConfig) { c.TimeoutSeconds = 301 },
		func(c *JudgeConfig) { c.AskTimeoutSeconds = 0 },
		func(c *JudgeConfig) { c.ProfileID = -1 },
		func(c *JudgeConfig) { c.AskTimeoutAction = "ask" },
		func(c *JudgeConfig) { c.AskTimeoutAction = "allow" },
	} {
		config := base
		mutate(&config)
		if err := i.SetJudgeConfig(config); err == nil {
			t.Fatalf("invalid judge config accepted: %+v", config)
		}
	}
	if err := i.SetJudgeConfig(base); err != nil {
		t.Fatal(err)
	}
	resolved := i.GetJudgeConfig()
	if resolved.Prompt != DefaultJudgePrompt || resolved.FailAction != "ask" {
		t.Fatalf("resolved config = %+v", resolved)
	}
}

func TestJudgeTimeoutUsesFailAction(t *testing.T) {
	i, d := newJudgeTestInterceptor(t)
	enableJudge(t, d, "deny")
	if err := d.SetSetting(settingJudgeTimeoutSecs, "1"); err != nil {
		t.Fatal(err)
	}
	i.SetReviewer(func(ctx context.Context, _ int64, _ string, _ ReviewInput) (Decision, error) {
		select {
		case <-ctx.Done():
			return Decision{}, ctx.Err()
		case <-time.After(2 * time.Second):
			return Decision{Action: "allow"}, nil
		}
	})
	decision, _ := i.Judge(t.Context(), "Bash", json.RawMessage(`{}`))
	if decision.Action != "deny" {
		t.Fatalf("timeout decision = %+v, want deny", decision)
	}
}
