package notify

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestFilterMatchingAndMalformedConfig(t *testing.T) {
	snapshot := Snapshot{
		Kind: EventFindingCreated, FindingID: 1, TaskID: 7, VulnClass: "SQL Injection",
		Severity: "high", AssetIDs: []int64{11, 12},
	}
	if !Match(ParseFilter([]byte(`not-json`)), snapshot) {
		t.Fatal("malformed stored filter must fail toward notifying")
	}
	for _, tc := range []struct {
		name   string
		filter Filter
		want   bool
	}{
		{"empty", Filter{}, true},
		{"severity pass", Filter{MinSeverity: "medium"}, true},
		{"severity reject", Filter{MinSeverity: "critical"}, false},
		{"task intersection", Filter{TaskIDs: []int64{7}}, true},
		{"task miss", Filter{TaskIDs: []int64{8}}, false},
		{"asset intersection", Filter{AssetIDs: []int64{12}}, true},
		{"asset miss", Filter{AssetIDs: []int64{13}}, false},
		{"include", Filter{VulnClassInclude: []string{"inject"}}, true},
		{"include miss", Filter{VulnClassInclude: []string{"xss"}}, false},
		{"exclude wins", Filter{VulnClassInclude: []string{"sql"}, VulnClassExclude: []string{"injection"}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := Match(tc.filter, snapshot); got != tc.want {
				t.Fatalf("Match() = %v, want %v", got, tc.want)
			}
		})
	}
	snapshot.Kind = EventFindingStatusChanged
	if Match(Filter{}, snapshot) || !Match(Filter{OnStatusChange: true}, snapshot) {
		t.Fatal("status-change opt-in was not enforced")
	}
	if err := (Filter{MinSeverity: "critical"}).Validate(); err != nil {
		t.Fatal(err)
	}
	if err := (Filter{MinSeverity: "HIGH"}).Validate(); err == nil {
		t.Fatal("invalid severity threshold accepted")
	}
}

func TestUTF8TruncationAndWholeItemPacking(t *testing.T) {
	input := strings.Repeat("a🙂b", 100)
	for _, limit := range []int{1, 2, 3, 4, 5, 17, 64} {
		got := TruncateBytes(input, limit)
		if len(got) > limit || !utf8.ValidString(got) {
			t.Fatalf("TruncateBytes(%d) length=%d valid=%v", limit, len(got), utf8.ValidString(got))
		}
	}
	if got := TruncateRunes(input, 5); utf8.RuneCountInString(got) != 5 {
		t.Fatalf("TruncateRunes returned %d runes", utf8.RuneCountInString(got))
	}
	html := TruncateHTML(`<b>title</b>&amp;<a href="https://example.com">link</a>`, 25)
	if strings.HasSuffix(html, "<") || strings.HasSuffix(html, "&amp") {
		t.Fatalf("HTML truncation left a malformed suffix: %q", html)
	}
	items := make([]Item, 30)
	for index := range items {
		items[index] = Item{Name: strings.Repeat("x", 100), Severity: "high"}
	}
	kept := packItemCount(items, 500, 0, "", byteSize, func(item Item, _ int) string { return item.Name })
	if kept <= 0 || kept >= len(items) {
		t.Fatalf("packItemCount = %d, want a partial nonempty batch", kept)
	}
	if got := OneLine("first\n\nsecond\t third", 0); got != "first second third" {
		t.Fatalf("OneLine = %q", got)
	}
}

func TestLabelsAndSeverityBoundary(t *testing.T) {
	if SeverityLabel("high") != "High" || StatusLabel("fixed") != "Fixed" {
		t.Fatal("English labels are not resolved")
	}
	if SeverityLabel("unknown") != "unknown" || StatusLabel("custom") != "custom" {
		t.Fatal("unknown labels must pass through")
	}
	if AtLeast("", "low") || !AtLeast("critical", "high") || !AtLeast("", "") {
		t.Fatal("severity threshold boundary is incorrect")
	}
}
