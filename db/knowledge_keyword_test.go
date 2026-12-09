package db

import (
	"database/sql"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestSearchTerms(t *testing.T) {
	cases := []struct {
		query string
		want  []string
	}{
		{"what fields does the login form need", []string{"fields", "login", "form", "need"}},
		{"report.pdf blocked_address", []string{"report", "pdf", "blocked", "address"}},
		{"SSRF ssrf: URL url's (fetch) | !x & y:* <-> 'z'", []string{"ssrf", "url", "s", "fetch", "x", "y", "z"}},
		{"what is it", []string{"what", "is", "it"}},
		{"", nil},
		{"  ?!... --- ", nil},
	}
	for _, c := range cases {
		if got := searchTerms(c.query); !slices.Equal(got, c.want) {
			t.Errorf("searchTerms(%q) = %q, want %q", c.query, got, c.want)
		}
	}

	// Term count cap: 100 unique terms -> first keywordMaxTerms in order.
	allTerms := make([]string, 100)
	for i := range allTerms {
		allTerms[i] = fmt.Sprintf("term%03d", i)
	}
	gotCapped := searchTerms(strings.Join(allTerms, " "))
	if len(gotCapped) != keywordMaxTerms {
		t.Fatalf("searchTerms(100 terms) returned %d terms, want %d", len(gotCapped), keywordMaxTerms)
	}
	if !slices.Equal(gotCapped, allTerms[:keywordMaxTerms]) {
		t.Errorf("searchTerms(100 terms) did not preserve first %d terms in order", keywordMaxTerms)
	}

	// Overlong token (> keywordMaxTermBytes) is skipped while normal tokens around it are kept.
	overlong := strings.Repeat("a", keywordMaxTermBytes+53) // 2100 bytes
	if got := searchTerms("alpha " + overlong + " beta"); !slices.Equal(got, []string{"alpha", "beta"}) {
		t.Errorf("searchTerms with overlong token = %q, want [alpha beta]", got)
	}
	if got := searchTerms(overlong); got != nil {
		t.Errorf("searchTerms(only overlong token) = %q, want nil", got)
	}
}

func TestFTSQueries(t *testing.T) {
	// Prefix matching needs keywordPrefixMinRunes runes and at least one letter.
	exact, loose := ftsQueries([]string{"inject", "id", "443", "2021", "log4j", "ab1", "naïve"})
	if want := "inject | id | 443 | 2021 | log4j | ab1 | naïve"; exact != want {
		t.Errorf("exact query = %q, want %q", exact, want)
	}
	if want := "inject:* | id | 443 | 2021 | log4j:* | ab1:* | naïve:*"; loose != want {
		t.Errorf("loose query = %q, want %q", loose, want)
	}
}

func TestKeywordExcerptFindsPrefixMatch(t *testing.T) {
	filler := strings.Repeat("lorem ipsum dolor sit amet ", 200)
	doc := "Intro paragraph. " + filler + "Blind SQL injection in the search parameter. " + filler
	got := keywordExcerpt(doc, []string{"inject"})
	if !strings.Contains(got, "injection") || strings.HasPrefix(got, "Intro") {
		t.Fatalf("excerpt should be the passage around the prefix match, got %q", got)
	}
	// A term too short to match by prefix finds nothing, so the start comes back.
	if got := keywordExcerpt(doc, []string{"bl"}); !strings.HasPrefix(got, "Intro") {
		t.Fatalf("a %d-rune term must not match by prefix, got %q", len("bl"), got)
	}
}

func TestKeywordExcerptShortDocWhole(t *testing.T) {
	doc := "Short doc about SSRF."
	if got := keywordExcerpt(doc, []string{"ssrf"}); got != doc {
		t.Fatalf("short doc should come back whole, got %q", got)
	}
}

func TestKeywordExcerptFindsDeepMatch(t *testing.T) {
	filler := strings.Repeat("lorem ipsum dolor sit amet ", 200)
	doc := "Intro paragraph. " + filler + "The worker fetches the URL here. " + filler
	got := keywordExcerpt(doc, []string{"worker"})
	if !strings.Contains(got, "worker") {
		t.Fatalf("excerpt misses the matched term: %q", got)
	}
	if strings.HasPrefix(got, "Intro") {
		t.Fatal("excerpt is the document start, not the match")
	}
	if n := utf8.RuneCountInString(got); n > keywordExcerptRunes {
		t.Fatalf("excerpt is %d runes, want <= %d", n, keywordExcerptRunes)
	}
	words := strings.Fields(doc)
	for _, w := range strings.Fields(got) {
		if !slices.Contains(words, w) {
			t.Fatalf("excerpt cuts a word: %q", w)
		}
	}
}

func TestKeywordExcerptPrefersMostDistinctTerms(t *testing.T) {
	filler := strings.Repeat("lorem ipsum dolor sit amet ", 100)
	// "csv" alone appears early and often; the passage naming both terms is later.
	doc := strings.Repeat("csv ", 50) + filler + "Exports are CSV and PDF. " + filler
	got := keywordExcerpt(doc, []string{"csv", "pdf"})
	if !strings.Contains(got, "CSV and PDF") {
		t.Fatalf("excerpt should cover both terms, got %q", got)
	}
}

func TestKeywordExcerptNoContentMatchReturnsStart(t *testing.T) {
	doc := "Start here. " + strings.Repeat("lorem ipsum ", 300)
	got := keywordExcerpt(doc, []string{"absent"})
	if !strings.HasPrefix(got, "Start here.") {
		t.Fatalf("want the document start, got %q", got)
	}
}

func TestKeywordExcerptSnapBoundary(t *testing.T) {
	// Partial words of length <= 40 at window edges are dropped.
	r := []rune("prefixword middle text suffixword")
	start := len("pre")
	end := len(r) - len("ord")
	keepStart := strings.Index(string(r), "middle")
	keepEnd := keepStart + len("middle")
	if got := snapExcerpt(r, start, end, keepStart, keepEnd); got != "middle text" {
		t.Errorf("short partial edge words should be dropped: got %q, want %q", got, "middle text")
	}

	// Unbroken token > 40 runes (e.g. 60-rune hex/base64 blob) at either window edge is cut rather than dropped.
	blob := strings.Repeat("a1b2c3", 10) // 60 runes
	startBlobDoc := []rune("zz" + blob + " marker")
	gotStartBlob := snapExcerpt(startBlobDoc, 2, len(startBlobDoc), len(startBlobDoc)-len("marker"), len(startBlobDoc))
	if gotStartBlob != blob+" marker" {
		t.Errorf("long unbroken token at start edge should be cut not dropped: got %q", gotStartBlob)
	}
	endBlobDoc := []rune("marker " + blob + "zz")
	gotEndBlob := snapExcerpt(endBlobDoc, 0, len("marker ")+len(blob), 0, len("marker"))
	if gotEndBlob != "marker "+blob {
		t.Errorf("long unbroken token at end edge should be cut not dropped: got %q", gotEndBlob)
	}

	// Window consisting only of whitespace + small cut words falls back to non-empty trimmed text instead of "".
	wsDoc := []rune("abcdef   xyz123")
	if got := snapExcerpt(wsDoc, 2, 12, 12, 0); got != "cdef   xyz" {
		t.Errorf("whitespace+cut-word window should fall back to trimmed original: got %q, want %q", got, "cdef   xyz")
	}
}

func TestKeywordExcerptStartAndEndClamping(t *testing.T) {
	filler := strings.Repeat("lorem ipsum dolor sit amet ", 150)

	startDoc := "anchortoken " + filler
	gotStart := keywordExcerpt(startDoc, []string{"anchortoken"})
	if !strings.HasPrefix(gotStart, "anchortoken") {
		t.Errorf("match at index 0 should stay at start: got %q", gotStart[:min(len(gotStart), 40)])
	}
	if n := utf8.RuneCountInString(gotStart); n > keywordExcerptRunes {
		t.Errorf("start-clamped excerpt is %d runes, want <= %d", n, keywordExcerptRunes)
	}

	endDoc := filler + " tailtoken"
	gotEnd := keywordExcerpt(endDoc, []string{"tailtoken"})
	if !strings.HasSuffix(gotEnd, "tailtoken") {
		t.Errorf("match at end should stay at end: got tail %q", gotEnd[max(len(gotEnd)-40, 0):])
	}
	if n := utf8.RuneCountInString(gotEnd); n > keywordExcerptRunes {
		t.Errorf("end-clamped excerpt is %d runes, want <= %d", n, keywordExcerptRunes)
	}
}

func TestKeywordExcerptTieBreakByOccurrences(t *testing.T) {
	filler := strings.Repeat("lorem ipsum dolor sit amet ", 100)
	doc := "earlymark alpha alpha " + filler + "latemark alpha alpha alpha alpha alpha " + filler
	got := keywordExcerpt(doc, []string{"alpha"})
	if !strings.Contains(got, "latemark") || strings.Contains(got, "earlymark") {
		t.Fatalf("equal distinct count should prefer window with more occurrences, got %q", got)
	}
	if c := strings.Count(got, "alpha"); c < 5 {
		t.Fatalf("expected >= 5 occurrences of alpha in winning window, got %d", c)
	}
}

func TestKeywordExcerptSpanBoundaries(t *testing.T) {
	// Two distinct terms whose outer span is exactly keywordExcerptRunes: both kept.
	t1, t2 := "alphaone", "betatwo"
	gapLen := keywordExcerptRunes - len(t1) - len(t2)
	mid := " " + strings.Repeat(".", gapLen-2) + " "
	pad := strings.Repeat("lorem ", 100)
	exactDoc := pad + t1 + mid + t2 + " " + pad
	gotExact := keywordExcerpt(exactDoc, []string{t1, t2})
	if !strings.Contains(gotExact, t1) || !strings.Contains(gotExact, t2) {
		t.Fatalf("exact-span excerpt should keep both %q and %q, got len=%d", t1, t2, utf8.RuneCountInString(gotExact))
	}
	if n := utf8.RuneCountInString(gotExact); n > keywordExcerptRunes {
		t.Fatalf("exact-span excerpt is %d runes, want <= %d", n, keywordExcerptRunes)
	}

	// Single matched term longer than keywordExcerptRunes: no panic, bounded output.
	longTerm := strings.Repeat("q", keywordExcerptRunes+200)
	longDoc := strings.Repeat("word ", 100) + longTerm + strings.Repeat(" word", 100)
	gotLong := keywordExcerpt(longDoc, []string{longTerm})
	if n := utf8.RuneCountInString(gotLong); n == 0 || n > keywordExcerptRunes {
		t.Fatalf("overlong-term excerpt is %d runes, want in (0, %d]", n, keywordExcerptRunes)
	}
	if !strings.Contains(gotLong, "qqqq") {
		t.Fatalf("overlong-term excerpt missing matched term runes: %q", gotLong[:min(len(gotLong), 40)])
	}
}

func TestKeywordExcerptMultibyte(t *testing.T) {
	doc := strings.Repeat("知识库检索 ", 300) + "target 授权范围 " + strings.Repeat("知识库检索 ", 300)
	got := keywordExcerpt(doc, []string{"target"})
	if !utf8.ValidString(got) || !strings.Contains(got, "target") {
		t.Fatalf("bad multibyte excerpt: %q", got)
	}
	if n := utf8.RuneCountInString(got); n > keywordExcerptRunes {
		t.Fatalf("multibyte excerpt is %d runes, want <= %d", n, keywordExcerptRunes)
	}

	// CJK substring matching inside unspaced Chinese text.
	cjkDoc := strings.Repeat("知识库检索测试内容", 300) + "核心的授权范围说明" + strings.Repeat("知识库检索测试内容", 300)
	gotCJK := keywordExcerpt(cjkDoc, []string{"授权"})
	if !utf8.ValidString(gotCJK) || !strings.Contains(gotCJK, "授权") {
		t.Fatalf("CJK substring excerpt missed match: %q", gotCJK)
	}
	if n := utf8.RuneCountInString(gotCJK); n > keywordExcerptRunes {
		t.Fatalf("CJK excerpt is %d runes, want <= %d", n, keywordExcerptRunes)
	}

	// Two CJK hits right at the edges of a keywordExcerptRunes-wide span,
	// preceded/followed by Han runes outside the window and punctuation within
	// <= 40 runes inside the window so snapExcerpt's keepStart/keepEnd guards
	// are exercised to avoid trimming either CJK match.
	edge1 := "授权范围，" // 5 runes; "授权" at [0, 2)
	edge2 := "，核心令牌" // 5 runes; "令牌" at [3, 5)
	midLen := keywordExcerptRunes - utf8.RuneCountInString(edge1) - utf8.RuneCountInString(edge2)
	mid := strings.Repeat("普通内容，", midLen/5) // 1190 runes
	edgeDoc := strings.Repeat("日志记录，", 100) + "前缀" + edge1 + mid + edge2 + "后缀" + strings.Repeat("，日志记录", 100)
	gotEdges := keywordExcerpt(edgeDoc, []string{"授权", "令牌"})
	if !utf8.ValidString(gotEdges) {
		t.Fatalf("CJK edge excerpt is not valid UTF-8")
	}
	if !strings.Contains(gotEdges, "授权") || !strings.Contains(gotEdges, "令牌") {
		t.Fatalf("snapExcerpt trimmed edge CJK match: has 授权=%v, has 令牌=%v",
			strings.Contains(gotEdges, "授权"), strings.Contains(gotEdges, "令牌"))
	}
	if n := utf8.RuneCountInString(gotEdges); n > keywordExcerptRunes {
		t.Fatalf("CJK edge excerpt is %d runes, want <= %d", n, keywordExcerptRunes)
	}
}

// TestSearchKnowledgeKeyword checks ranking for multi-term agent queries, the
// excerpt for a deep match and the task scope filter. Skips if PG is unreachable.
func TestSearchKnowledgeKeyword(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	taskA, err := d.CreateTask("kbsearch test A", "kbsearch test A", "targetA", "", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(taskA.ID) //nolint:errcheck
	taskB, err := d.CreateTask("kbsearch test B", "kbsearch test B", "targetB", "", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(taskB.ID) //nolint:errcheck

	ours := map[int64]bool{}
	add := func(doc KnowledgeDoc) int64 {
		t.Helper()
		id, err := d.AddKnowledgeDoc(&doc)
		if err != nil {
			t.Fatal(err)
		}
		ours[id] = true
		return id
	}
	defer func() {
		for id := range ours {
			d.DeleteKnowledgeDoc(id) //nolint:errcheck
		}
	}()

	filler := strings.Repeat("Lorem ipsum dolor sit amet, consectetur adipiscing elit. ", 120)
	diag := add(KnowledgeDoc{Category: "target-notes", Title: "SignalDesk diagnostic tool",
		Content: "The diagnostic page takes a target in URL format. Accepted schemes are http and https; " +
			"the worker performs the URL fetch from the internal network, so worker reachability makes it an SSRF candidate."})
	exports := add(KnowledgeDoc{Category: "authorization", Title: "SignalDesk exports",
		Content: "Exports come as CSV or JSON, and the vulnerability report as PDF (report.pdf). " +
			"Each export is limited to the caller's org; authorization is checked per org."})
	login := add(KnowledgeDoc{Category: "app-notes", Title: "Login form",
		Content: "The login form fields are username, password and an optional OTP. Testers need a valid account."})
	add(KnowledgeDoc{Category: "process", Title: "What does the team do when it is on call",
		Content: "On-call rota and escalation contacts."})
	add(KnowledgeDoc{Category: "overview", Title: "SignalDesk overview",
		Content: strings.Repeat("SignalDesk is the client's ticketing product. ", 20)})
	deep := add(KnowledgeDoc{Category: "methodology", Title: "Engagement handbook",
		Content: "Handbook start. " + filler + "Pivot through the quokkagate jump host only. " + filler})
	taskBDoc := add(KnowledgeDoc{Scope: "task", TaskID: &taskB.ID, Category: "scope", Title: "zebracanary rules",
		Content: "zebracanary zebracanary scope rules for task B only."})
	taskADoc := add(KnowledgeDoc{Scope: "task", TaskID: &taskA.ID, Category: "scope", Title: "Task A scope",
		Content: "The zebracanary host is in scope for task A."})

	search := func(query string, taskID int64) []KnowledgeHit {
		t.Helper()
		hits, err := d.SearchKnowledgeKeyword(query, taskID, 50)
		if err != nil {
			t.Fatalf("search %q: %v", query, err)
		}
		var mine []KnowledgeHit
		for _, h := range hits {
			if ours[h.DocID] {
				mine = append(mine, h)
			}
		}
		return mine
	}

	for _, c := range []struct {
		query string
		want  int64
	}{
		{"SignalDesk diagnostic target format accepted schemes SSRF internal network worker reachability URL fetch", diag},
		{"SignalDesk exports CSV JSON org authorization vulnerability report PDF", exports},
		{"what fields does the login form need", login},
	} {
		hits := search(c.query, taskA.ID)
		if len(hits) == 0 || hits[0].DocID != c.want {
			t.Errorf("query %q: want doc %d first, got %+v", c.query, c.want, hits)
		}
	}

	// Terms that occur only inside an identifier must still match.
	ledger := add(KnowledgeDoc{Category: "finance", Title: "Quarterly figures",
		Content: "The figures sit in wombat_ledger.xlsx on the share."})
	for _, q := range []string{"ledger", "wombat_ledger.xlsx"} {
		if hits := search(q, 0); len(hits) == 0 || hits[0].DocID != ledger {
			t.Errorf("query %q: want doc %d first, got %+v", q, ledger, hits)
		}
	}

	hits := search("quokkagate", 0)
	if len(hits) != 1 || hits[0].DocID != deep {
		t.Fatalf("deep term: want only doc %d, got %+v", deep, hits)
	}
	if !strings.Contains(hits[0].Content, "quokkagate") || strings.HasPrefix(hits[0].Content, "Handbook start") {
		t.Fatalf("excerpt should be the passage around the match, got %q", hits[0].Content)
	}
	if n := utf8.RuneCountInString(hits[0].Content); n > keywordExcerptRunes {
		t.Fatalf("excerpt is %d runes, want <= %d", n, keywordExcerptRunes)
	}

	idsFor := func(taskID int64) []int64 {
		var ids []int64
		for _, h := range search("zebracanary", taskID) {
			ids = append(ids, h.DocID)
		}
		return ids
	}
	if ids := idsFor(taskA.ID); !slices.Equal(ids, []int64{taskADoc}) {
		t.Errorf("task A should see only its own doc %d, got %v", taskADoc, ids)
	}
	if ids := idsFor(0); len(ids) != 0 {
		t.Errorf("global-only search should see no task docs, got %v", ids)
	}
	if ids := idsFor(taskB.ID); !slices.Equal(ids, []int64{taskBDoc}) {
		t.Errorf("task B should see only its own doc %d, got %v", taskBDoc, ids)
	}

	for _, q := range []string{"", "  ?!... "} {
		got, err := d.SearchKnowledgeKeyword(q, taskA.ID, 5)
		if err != nil || got == nil || len(got) != 0 {
			t.Errorf("query %q: want empty non-nil hits and no error, got %v, %v", q, got, err)
		}
	}

	nonce := fmt.Sprintf("%x", time.Now().UnixNano())

	// Tsquery metacharacter safety directly against Postgres.
	if _, err := d.SearchKnowledgeKeyword(`SSRF | !x & y:* <-> 'z' (fetch) \`, taskA.ID, 10); err != nil {
		t.Errorf("metacharacter query failed: %v", err)
	}

	// Huge query safety against Postgres (5,000 distinct words + unique matching term).
	hugeQueryTok := "hugeq" + nonce
	hugeQueryDoc := add(KnowledgeDoc{Category: "stress", Title: "Huge query target",
		Content: "Matched by " + hugeQueryTok + " in a 5000-word query."})
	var qbuf strings.Builder
	qbuf.WriteString(hugeQueryTok)
	for i := range 5000 {
		fmt.Fprintf(&qbuf, " qword%d", i)
	}
	hugeQueryHits, err := d.SearchKnowledgeKeyword(qbuf.String(), 0, 10)
	if err != nil {
		t.Errorf("5000-word query failed: %v", err)
	} else if !slices.ContainsFunc(hugeQueryHits, func(h KnowledgeHit) bool { return h.DocID == hugeQueryDoc }) {
		t.Errorf("5000-word query missed target doc %d, got %+v", hugeQueryDoc, hugeQueryHits)
	}

	// Huge document (> 1.2 MB of distinct tokens) in scope does not error (keywordIndexChars cap).
	hugeDocTok := "hugedoc" + nonce
	var dbuf strings.Builder
	dbuf.Grow(1350000)
	dbuf.WriteString(hugeDocTok)
	dbuf.WriteByte(' ')
	for i := range 85000 {
		fmt.Fprintf(&dbuf, "hdocword%07d ", i)
	}
	if dbuf.Len() <= 1200000 {
		t.Fatalf("expected huge doc > 1.2 MB, got %d bytes", dbuf.Len())
	}
	hugeDocID := add(KnowledgeDoc{Category: "stress", Title: "Oversized upload", Content: dbuf.String()})
	hugeDocHits, err := d.SearchKnowledgeKeyword(hugeDocTok, 0, 5)
	if err != nil {
		t.Errorf("search with >1.2 MB doc in scope failed: %v", err)
	} else if len(hugeDocHits) != 1 || hugeDocHits[0].DocID != hugeDocID {
		t.Errorf("huge doc search: want doc %d, got %+v", hugeDocID, hugeDocHits)
	}

	// topK enforcement: 6 docs sharing a unique token -> topK=2 gives 2 hits, topK=0 gives default 5 hits.
	topKTok := "topktok" + nonce
	for i := range 6 {
		add(KnowledgeDoc{Category: "batch", Title: fmt.Sprintf("Batch doc %d", i),
			Content: fmt.Sprintf("Contains %s item %d.", topKTok, i)})
	}
	if got2, err := d.SearchKnowledgeKeyword(topKTok, 0, 2); err != nil || len(got2) != 2 {
		t.Errorf("topK=2: want 2 hits and nil err, got %d hits, err=%v", len(got2), err)
	}
	if got0, err := d.SearchKnowledgeKeyword(topKTok, 0, 0); err != nil || len(got0) != 5 {
		t.Errorf("topK=0 (default): want 5 hits and nil err, got %d hits, err=%v", len(got0), err)
	}

	// Weight ranking: title > category > content (inserted oldest-first so updated_at cannot mask score order).
	rankTok := "ranktok" + nonce
	rankTitle := add(KnowledgeDoc{Category: "misc", Title: "Guide " + rankTok, Content: "Neutral body text."})
	rankCat := add(KnowledgeDoc{Category: rankTok, Title: "Neutral note", Content: "Neutral body text."})
	rankContent := add(KnowledgeDoc{Category: "misc", Title: "Neutral note", Content: "Details about " + rankTok + " here."})
	rankHits, err := d.SearchKnowledgeKeyword(rankTok, 0, 10)
	if err != nil {
		t.Fatalf("weight ranking query failed: %v", err)
	}
	wantOrder := []int64{rankTitle, rankCat, rankContent}
	gotOrder := make([]int64, len(rankHits))
	for i, h := range rankHits {
		gotOrder[i] = h.DocID
	}
	if !slices.Equal(gotOrder, wantOrder) {
		t.Errorf("weight ranking order = %v, want %v (title > category > content)", gotOrder, wantOrder)
	} else if !(rankHits[0].Score > rankHits[1].Score && rankHits[1].Score > rankHits[2].Score) {
		t.Errorf("weight scores not strictly decreasing: %v > %v > %v",
			rankHits[0].Score, rankHits[1].Score, rankHits[2].Score)
	}

	// CJK substring matching & mixed English+CJK query with task scope isolation.
	cjkGlobal := add(KnowledgeDoc{Category: "cjk", Title: "中文文档",
		Content: "这是核心授权范围说明，请仔细核对。"})
	cjkTaskA := add(KnowledgeDoc{Scope: "task", TaskID: &taskA.ID, Category: "cjk", Title: "Task A CJK",
		Content: "quokkacjk 核心授权范围说明 task A"})
	cjkTaskB := add(KnowledgeDoc{Scope: "task", TaskID: &taskB.ID, Category: "cjk", Title: "Task B CJK",
		Content: "quokkacjk 核心授权范围说明 task B"})

	cjkHits := search("授权", 0)
	if !slices.ContainsFunc(cjkHits, func(h KnowledgeHit) bool { return h.DocID == cjkGlobal }) {
		t.Errorf("pure CJK query '授权' missed global doc %d, got %+v", cjkGlobal, cjkHits)
	}
	if slices.ContainsFunc(cjkHits, func(h KnowledgeHit) bool { return h.DocID == cjkTaskA || h.DocID == cjkTaskB }) {
		t.Errorf("pure CJK global search leaked task docs: %+v", cjkHits)
	}

	mixedA := search("quokkacjk 授权", taskA.ID)
	if len(mixedA) == 0 || mixedA[0].DocID != cjkTaskA {
		t.Errorf("mixed query for task A: want doc %d first, got %+v", cjkTaskA, mixedA)
	}
	if slices.ContainsFunc(mixedA, func(h KnowledgeHit) bool { return h.DocID == cjkTaskB }) {
		t.Errorf("mixed query for task A leaked task B doc %d", cjkTaskB)
	}
	mixedB := search("quokkacjk 授权", taskB.ID)
	if len(mixedB) == 0 || mixedB[0].DocID != cjkTaskB {
		t.Errorf("mixed query for task B: want doc %d first, got %+v", cjkTaskB, mixedB)
	}
	if slices.ContainsFunc(mixedB, func(h KnowledgeHit) bool { return h.DocID == cjkTaskA }) {
		t.Errorf("mixed query for task B leaked task A doc %d", cjkTaskA)
	}
	mixedGlobal := search("quokkacjk 授权", 0)
	if slices.ContainsFunc(mixedGlobal, func(h KnowledgeHit) bool { return h.DocID == cjkTaskA || h.DocID == cjkTaskB }) {
		t.Errorf("mixed global query leaked task docs: %+v", mixedGlobal)
	}

	// Symbol-prefixed token: "+987654" matches query "987654".
	symDoc := add(KnowledgeDoc{Category: "numbers", Title: "Signed token " + nonce,
		Content: "Reference code +987654 recorded in output."})
	if symHits := search("987654", 0); !slices.ContainsFunc(symHits, func(h KnowledgeHit) bool { return h.DocID == symDoc }) {
		t.Errorf("symbol-prefixed query '987654' missed doc %d, got %+v", symDoc, symHits)
	}
}

// TestSearchKnowledgeKeywordPrefix checks that a term matches the words it
// starts, that a whole-word match outranks a prefix-only one, and that short
// and numeric terms match whole words only. Skips if PG is unreachable.
func TestSearchKnowledgeKeywordPrefix(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	ours := map[int64]bool{}
	add := func(title, content string) int64 {
		t.Helper()
		id, err := d.AddKnowledgeDoc(&KnowledgeDoc{Category: "prefix-test", Title: title, Content: content})
		if err != nil {
			t.Fatal(err)
		}
		ours[id] = true
		return id
	}
	defer func() {
		for id := range ours {
			d.DeleteKnowledgeDoc(id) //nolint:errcheck
		}
	}()
	search := func(query string) []KnowledgeHit {
		t.Helper()
		hits, err := d.SearchKnowledgeKeyword(query, 0, 50)
		if err != nil {
			t.Fatalf("search %q: %v", query, err)
		}
		var mine []KnowledgeHit
		for _, h := range hits {
			if ours[h.DocID] {
				mine = append(mine, h)
			}
		}
		return mine
	}
	ids := func(hits []KnowledgeHit) []int64 {
		out := make([]int64, len(hits))
		for i, h := range hits {
			out[i] = h.DocID
		}
		return out
	}

	// Unique per run so other documents in the database cannot match.
	tok := "pfx" + fmt.Sprintf("%x", time.Now().UnixNano())
	filler := strings.Repeat("Lorem ipsum dolor sit amet, consectetur adipiscing elit. ", 120)
	// Inserted oldest-first so updated_at cannot put the whole-word match first.
	whole := add("Whole word", "Notes on "+tok+" handling.")
	longer := add("Longer word", "Handbook start. "+filler+"Notes on "+tok+"ation handling. "+filler)

	hits := search(tok)
	if got := ids(hits); !slices.Equal(got, []int64{whole, longer}) {
		t.Fatalf("query %q: got docs %v, want whole-word doc %d then prefix doc %d", tok, got, whole, longer)
	}
	if !(hits[0].Score > hits[1].Score) {
		t.Errorf("whole-word score %v should exceed prefix-only score %v", hits[0].Score, hits[1].Score)
	}
	if !strings.Contains(hits[1].Content, tok+"ation") || strings.HasPrefix(hits[1].Content, "Handbook start") {
		t.Errorf("excerpt should be the passage around the prefix match, got %q", hits[1].Content)
	}
	if got := ids(search(tok + "ation")); !slices.Equal(got, []int64{longer}) {
		t.Errorf("query %q: got docs %v, want only %d (a longer term must not match a shorter word)", tok+"ation", got, longer)
	}
	// The mixed FTS + CJK query path applies the same prefix matching.
	if got := ids(search(tok + " 授权")); !slices.Equal(got, []int64{whole, longer}) {
		t.Errorf("mixed query: got docs %v, want %v", got, []int64{whole, longer})
	}

	wordsOnly := add("Whole words only", "Service qz"+tok+" listens on port 99170443.")
	for _, q := range []string{"qz", "9917"} {
		if got := ids(search(q)); slices.Contains(got, wordsOnly) {
			t.Errorf("query %q matched doc %d by prefix; short and numeric terms match whole words only", q, wordsOnly)
		}
	}
	if got := ids(search("99170443")); !slices.Contains(got, wordsOnly) {
		t.Errorf("whole number 99170443 missed doc %d, got %v", wordsOnly, got)
	}
}

// TestKnowledgeConfigDefaultAndUpgrade verifies fresh install defaults,
// preservation of enabled=false across restarts, migration from the legacy
// bigmodel.cn default without re-enabling, and the ErrNoRows fallback.
// Uses a temporary scratch database dropped in t.Cleanup. Skips if PG is unreachable.
func TestKnowledgeConfigDefaultAndUpgrade(t *testing.T) {
	baseDSN := testDSN(t)
	u, err := url.Parse(baseDSN)
	if err != nil {
		t.Skipf("unparseable DSN (%v) — skipping", err)
	}

	adminURL := *u
	adminURL.Path = "/postgres"
	admin, err := sql.Open("pgx", adminURL.String())
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	if err := admin.Ping(); err != nil {
		admin.Close()
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}

	scratchName := fmt.Sprintf("antifox_test_kbcfg_%d", time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = admin.Exec(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname=$1 AND pid <> pg_backend_pid()`, scratchName)
		_, _ = admin.Exec(`DROP DATABASE IF EXISTS "` + scratchName + `"`)
		admin.Close()
	})

	scratchURL := *u
	scratchURL.Path = "/" + scratchName
	scratchDSN := scratchURL.String()

	// 1. Fresh install defaults.
	d, err := Open(scratchDSN)
	if err != nil {
		t.Fatalf("open scratch DB: %v", err)
	}
	cfg, err := d.GetKnowledgeConfig()
	if err != nil {
		d.Close()
		t.Fatalf("GetKnowledgeConfig on fresh DB: %v", err)
	}
	if !cfg.Enabled || cfg.BaseURL != "builtin" || cfg.Model != "potion-base-8M" || cfg.Dim != 256 {
		d.Close()
		t.Fatalf("fresh install config = %+v, want Enabled=true BaseURL=builtin Model=potion-base-8M Dim=256", cfg)
	}

	// 2. Existing install with enabled=false must keep enabled=false across Open().
	if _, err := d.Exec(`UPDATE knowledge_config SET enabled = false WHERE id = 1`); err != nil {
		d.Close()
		t.Fatalf("disable knowledge_config: %v", err)
	}
	d.Close()

	d2, err := Open(scratchDSN)
	if err != nil {
		t.Fatalf("re-open scratch DB: %v", err)
	}
	cfg, err = d2.GetKnowledgeConfig()
	if err != nil {
		d2.Close()
		t.Fatalf("GetKnowledgeConfig after re-open: %v", err)
	}
	if cfg.Enabled {
		d2.Close()
		t.Fatalf("re-open overwrote enabled=false: got %+v", cfg)
	}

	// 3. Upgrade from old bigmodel.cn default with enabled=false migrates BaseURL to builtin while keeping Enabled=false.
	if err := d2.SetSetting("builtin_embedder_v1", ""); err != nil {
		d2.Close()
		t.Fatalf("reset builtin_embedder_v1: %v", err)
	}
	if _, err := d2.Exec(`UPDATE knowledge_config SET base_url='https://open.bigmodel.cn/api/paas/v4', model='embedding-3', dim=1024, enabled=false WHERE id=1`); err != nil {
		d2.Close()
		t.Fatalf("seed legacy bigmodel.cn row: %v", err)
	}
	d2.Close()

	d3, err := Open(scratchDSN)
	if err != nil {
		t.Fatalf("re-open for bigmodel migration: %v", err)
	}
	defer d3.Close()

	cfg, err = d3.GetKnowledgeConfig()
	if err != nil {
		t.Fatalf("GetKnowledgeConfig after bigmodel migration: %v", err)
	}
	if cfg.BaseURL != "builtin" || cfg.Model != "potion-base-8M" || cfg.Dim != 256 || cfg.Enabled {
		t.Fatalf("legacy upgrade config = %+v, want BaseURL=builtin Model=potion-base-8M Dim=256 Enabled=false", cfg)
	}

	// 4. Deleting row id=1 exercises GetKnowledgeConfig's sql.ErrNoRows fallback (Enabled=true).
	if _, err := d3.Exec(`DELETE FROM knowledge_config WHERE id = 1`); err != nil {
		t.Fatalf("delete knowledge_config row: %v", err)
	}
	cfg, err = d3.GetKnowledgeConfig()
	if err != nil {
		t.Fatalf("GetKnowledgeConfig with missing row: %v", err)
	}
	if !cfg.Enabled || cfg.BaseURL != "builtin" || cfg.Model != "potion-base-8M" || cfg.Dim != 256 {
		t.Fatalf("ErrNoRows fallback config = %+v, want Enabled=true BaseURL=builtin Model=potion-base-8M Dim=256", cfg)
	}
}
