package toolidentity

import "testing"

func TestCanonicalAliases(t *testing.T) {
	for alias, want := range map[string]string{
		"write": "Write", "WRITE": "Write",
		"edit": "Edit", "EDIT": "Edit",
		"multi_edit": "MultiEdit", "MULTIEDIT": "MultiEdit",
		"web_fetch": "WebFetch", "BASH": "Bash",
	} {
		if got := Canonical(alias); got != want {
			t.Errorf("Canonical(%q)=%q, want %q", alias, got, want)
		}
	}
}

func TestReservedCustomToolNameCannotReplaceBuiltinIdentity(t *testing.T) {
	RegisterTool("write")
	if !IsReservedAlias("write") {
		t.Fatal("built-in alias was not marked reserved")
	}
	if got := Canonical("write"); got != "Write" {
		t.Fatalf("custom name replaced built-in security identity: %q", got)
	}
}
