package permission

import (
	"context"
	"encoding/json"
	"testing"
)

func TestAliasToolNamesKeepOfficialPermissionIdentity(t *testing.T) {
	for _, test := range []struct {
		official string
		aliases  []string
	}{
		{official: "Write", aliases: []string{"write", "WRITE"}},
		{official: "Edit", aliases: []string{"edit", "EDIT"}},
		{official: "MultiEdit", aliases: []string{"multi_edit", "MULTIEDIT"}},
	} {
		for _, alias := range test.aliases {
			dec := Evaluate(context.Background(), Request{
				ToolName: alias,
				Input:    json.RawMessage(`{}`),
				Ctx: Context{
					Mode:       ModeBypass,
					Disallowed: []string{test.official},
				},
			})
			if dec.Behavior != Deny {
				t.Errorf("%s alias %q bypassed the official deny rule: %+v", test.official, alias, dec)
			}
			dec = Evaluate(context.Background(), Request{
				ToolName: alias,
				Input:    json.RawMessage(`{}`),
				Ctx:      Context{Mode: ModeAcceptEdits},
			})
			if dec.Behavior != Allow {
				t.Errorf("%s alias %q lost acceptEdits behavior: %+v", test.official, alias, dec)
			}
		}
	}
}
