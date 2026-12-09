package db

import (
	"cmp"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// keywordExcerptRunes is the size of the passage a keyword hit returns.
	keywordExcerptRunes = 1200
	// keywordIndexChars caps how much of a document's content is indexed for
	// keyword search (both to_tsvector, which errors once a tsvector passes
	// 1 MB, and CJK substring matching); one huge upload would otherwise fail
	// every keyword search in its scope.
	keywordIndexChars = 200000
	// keywordTitleChars and keywordCategoryChars cap title and category before
	// vectorizing or CJK matching so oversized metadata stays within tsvector
	// limits.
	keywordTitleChars    = 2000
	keywordCategoryChars = 500
	// keywordMaxTerms caps the number of query terms passed to PostgreSQL so
	// to_tsquery cannot hit parser stack-depth or size limits.
	keywordMaxTerms = 64
	// keywordMaxTermBytes matches PostgreSQL's tsvector/tsquery MAXSTRLEN
	// (2047 bytes); longer lexemes are dropped by Postgres anyway.
	keywordMaxTermBytes = 2047
	// keywordPrefixMinRunes is the shortest term that also matches the words it
	// starts ("inject" finds "injection"). A shorter term matches whole words
	// only: "id" as a prefix would match "idle" and "identity".
	keywordPrefixMinRunes = 3
)

// keywordSplitPattern replaces punctuation and ASCII symbols (which ICU locales
// classify as Symbol rather than Punct) with spaces in Postgres ERE, while
// leaving non-ASCII letters untouched in C locale.
const keywordSplitPattern = "[[:punct:]+=$<>|~^`]+"

// keywordStopwords are dropped from queries because the 'simple' text-search
// configuration keeps them, and ts_rank has no IDF to discount them: without
// this, a title full of "what"/"does"/"the" outranks the document that
// actually answers the question.
var keywordStopwords = map[string]bool{
	"a": true, "an": true, "and": true, "are": true, "as": true, "at": true,
	"be": true, "by": true, "can": true, "do": true, "does": true, "for": true,
	"from": true, "how": true, "i": true, "if": true, "in": true, "is": true,
	"it": true, "of": true, "on": true, "or": true, "that": true, "the": true,
	"this": true, "to": true, "was": true, "what": true, "when": true,
	"where": true, "which": true, "who": true, "why": true, "with": true,
}

func isTermRune(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }

func hasCJK(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) || unicode.Is(unicode.Hiragana, r) || unicode.Is(unicode.Katakana, r) {
			return true
		}
	}
	return false
}

// searchTerms splits a query into lowercase letter/digit runs, deduplicated
// and without stopwords (unless that would leave nothing). Tokens longer than
// keywordMaxTermBytes are skipped and the result is bounded to keywordMaxTerms.
// Terms contain no tsquery operators, so joining them with " | " is safe to
// pass to to_tsquery.
func searchTerms(query string) []string {
	var all, kept []string
	seen := map[string]bool{}
	for _, t := range strings.FieldsFunc(strings.ToLower(query), func(r rune) bool { return !isTermRune(r) }) {
		if len(t) > keywordMaxTermBytes || seen[t] {
			continue
		}
		seen[t] = true
		if len(all) < keywordMaxTerms {
			all = append(all, t)
		}
		if !keywordStopwords[t] {
			kept = append(kept, t)
			if len(kept) >= keywordMaxTerms {
				break
			}
		}
	}
	if len(kept) == 0 {
		return all
	}
	return kept
}

// matchesAsPrefix reports whether a term also matches the words it starts.
// Short terms and numbers match whole words only: "443" must not find "4430".
func matchesAsPrefix(term string) bool {
	if utf8.RuneCountInString(term) < keywordPrefixMinRunes {
		return false
	}
	return strings.IndexFunc(term, unicode.IsLetter) >= 0
}

// ftsQueries builds the two to_tsquery inputs for terms: exact matches whole
// words, and loose also matches by prefix where matchesAsPrefix allows it.
func ftsQueries(terms []string) (exact, loose string) {
	prefixed := make([]string, len(terms))
	for i, t := range terms {
		prefixed[i] = t
		if matchesAsPrefix(t) {
			prefixed[i] += ":*"
		}
	}
	return strings.Join(terms, " | "), strings.Join(prefixed, " | ")
}

// ftsQueryCTE defines fts_query(exact, loose) from the two ftsQueries strings.
func ftsQueryCTE(exactArg, looseArg string) string {
	return `fts_query AS (
			SELECT to_tsquery('simple', ` + exactArg + `::text) AS exact,
			       to_tsquery('simple', ` + looseArg + `::text) AS loose
		)`
}

// ftsScoreExpr ranks docs.vec against fts_query as the mean of the whole-word
// rank and the prefix rank. A word matched only by prefix scores half of what
// the whole word would, and a document with no prefix-only matches keeps its
// plain ts_rank.
const ftsScoreExpr = `((ts_rank(docs.vec, fts_query.exact) + ts_rank(docs.vec, fts_query.loose)) / 2)::double precision`

// keywordDocVector mirrors searchTerms on the document side: punctuation and
// ASCII symbols become a space before parsing, so "report.pdf" or
// "blocked_address" yield the same lexemes the query terms do instead of one
// compound token. Title, category, and content are capped at keywordTitleChars,
// keywordCategoryChars, and keywordIndexChars respectively.
// Title outranks category, which outranks content (ts_rank weights A > B > D).
var keywordDocVector = `setweight(to_tsvector('simple', regexp_replace(left(title, ` + strconv.Itoa(keywordTitleChars) + `), '` + keywordSplitPattern + `', ' ', 'g')), 'A') ||
		setweight(to_tsvector('simple', regexp_replace(left(category, ` + strconv.Itoa(keywordCategoryChars) + `), '` + keywordSplitPattern + `', ' ', 'g')), 'B') ||
		to_tsvector('simple', regexp_replace(left(content, ` + strconv.Itoa(keywordIndexChars) + `), '` + keywordSplitPattern + `', ' ', 'g'))`

// cjkScoreExpr builds a correlated scalar subquery scoring CJK substring hits
// against txt.{lt,lc,lb} using weights matching ts_rank (title 1.0, category
// 0.4, content 0.1), averaged over the total query term count.
func cjkScoreExpr(termCount int) string {
	return `(
		SELECT COALESCE(SUM(
			(CASE WHEN strpos(txt.lt, t.term) > 0 THEN 1.0 ELSE 0.0 END) +
			(CASE WHEN strpos(txt.lc, t.term) > 0 THEN 0.4 ELSE 0.0 END) +
			(CASE WHEN strpos(txt.lb, t.term) > 0 THEN 0.1 ELSE 0.0 END)
		), 0.0)::double precision / ` + strconv.Itoa(termCount) + `
		FROM cjk_terms t
	)`
}

// SearchKnowledgeKeyword is the no-embedder fallback: full-text search (plus
// CJK substring matching when CJK terms are present) over title/category/content
// matching any query term, ranked by lexical score, scoped to global + the
// given task. A term also matches the words it starts (see matchesAsPrefix).
// Each hit's content is the passage around the matched terms.
func (d *DB) SearchKnowledgeKeyword(query string, taskID int64, topK int) ([]KnowledgeHit, error) {
	if topK <= 0 {
		topK = 5
	}
	terms := searchTerms(query)
	if len(terms) == 0 {
		return []KnowledgeHit{}, nil
	}
	var ftsTerms, cjkTerms []string
	for _, t := range terms {
		if hasCJK(t) {
			cjkTerms = append(cjkTerms, t)
		} else {
			ftsTerms = append(ftsTerms, t)
		}
	}

	var args []any
	addArg := func(v any) string {
		args = append(args, v)
		return "$" + strconv.Itoa(len(args))
	}

	scopeClause := "(scope='global'"
	if taskID > 0 {
		scopeClause += " OR (scope='task' AND task_id=" + addArg(taskID) + ")"
	}
	scopeClause += ")"

	var q string
	switch {
	case len(cjkTerms) == 0:
		exact, loose := ftsQueries(ftsTerms)
		// MATERIALIZED keeps Postgres from inlining the vector expression into
		// both the match and the rank, which would parse every document twice.
		// Only id, updated_at, and vec are materialized; full row columns are
		// joined back after LIMIT topK.
		q = `WITH ` + ftsQueryCTE(addArg(exact), addArg(loose)) + `,
		docs AS MATERIALIZED (
			SELECT id, updated_at,
			` + keywordDocVector + ` AS vec
			FROM knowledge_docs
			WHERE ` + scopeClause + `
		),
		ranked AS (
			SELECT docs.id, docs.updated_at, ` + ftsScoreExpr + ` AS score
			FROM docs, fts_query
			WHERE docs.vec @@ fts_query.loose
			ORDER BY score DESC, docs.updated_at DESC
			LIMIT ` + strconv.Itoa(topK) + `
		)
		SELECT d.id, d.title, d.category, d.scope, d.content, r.score
		FROM ranked r
		JOIN knowledge_docs d ON d.id = r.id
		ORDER BY r.score DESC, r.updated_at DESC`

	case len(ftsTerms) == 0:
		cjkJSON, err := json.Marshal(cjkTerms)
		if err != nil {
			return nil, err
		}
		cjkArg := addArg(string(cjkJSON))
		q = `WITH cjk_terms AS (
			SELECT t.term FROM jsonb_array_elements_text(` + cjkArg + `::jsonb) AS t(term)
		),
		scored AS MATERIALIZED (
			SELECT knowledge_docs.id, knowledge_docs.updated_at,
			` + cjkScoreExpr(len(terms)) + ` AS score
			FROM knowledge_docs
			CROSS JOIN LATERAL (
				SELECT lower(left(knowledge_docs.title, ` + strconv.Itoa(keywordTitleChars) + `)) AS lt,
				       lower(left(knowledge_docs.category, ` + strconv.Itoa(keywordCategoryChars) + `)) AS lc,
				       lower(left(knowledge_docs.content, ` + strconv.Itoa(keywordIndexChars) + `)) AS lb
			) txt
			WHERE ` + scopeClause + `
		),
		ranked AS (
			SELECT id, updated_at, score
			FROM scored
			WHERE score > 0
			ORDER BY score DESC, updated_at DESC
			LIMIT ` + strconv.Itoa(topK) + `
		)
		SELECT d.id, d.title, d.category, d.scope, d.content, r.score
		FROM ranked r
		JOIN knowledge_docs d ON d.id = r.id
		ORDER BY r.score DESC, r.updated_at DESC`

	default:
		exact, loose := ftsQueries(ftsTerms)
		cjkJSON, err := json.Marshal(cjkTerms)
		if err != nil {
			return nil, err
		}
		ftsCTE := ftsQueryCTE(addArg(exact), addArg(loose))
		cjkArg := addArg(string(cjkJSON))
		q = `WITH ` + ftsCTE + `,
		cjk_terms AS (
			SELECT t.term FROM jsonb_array_elements_text(` + cjkArg + `::jsonb) AS t(term)
		),
		docs AS MATERIALIZED (
			SELECT knowledge_docs.id, knowledge_docs.updated_at,
			` + keywordDocVector + ` AS vec,
			` + cjkScoreExpr(len(terms)) + ` AS cjk_score
			FROM knowledge_docs
			CROSS JOIN LATERAL (
				SELECT lower(left(knowledge_docs.title, ` + strconv.Itoa(keywordTitleChars) + `)) AS lt,
				       lower(left(knowledge_docs.category, ` + strconv.Itoa(keywordCategoryChars) + `)) AS lc,
				       lower(left(knowledge_docs.content, ` + strconv.Itoa(keywordIndexChars) + `)) AS lb
			) txt
			WHERE ` + scopeClause + `
		),
		ranked AS (
			SELECT docs.id, docs.updated_at,
			(CASE WHEN docs.vec @@ fts_query.loose THEN ` + ftsScoreExpr + ` ELSE 0.0 END) + docs.cjk_score AS score
			FROM docs, fts_query
			WHERE docs.vec @@ fts_query.loose OR docs.cjk_score > 0
			ORDER BY score DESC, docs.updated_at DESC
			LIMIT ` + strconv.Itoa(topK) + `
		)
		SELECT d.id, d.title, d.category, d.scope, d.content, r.score
		FROM ranked r
		JOIN knowledge_docs d ON d.id = r.id
		ORDER BY r.score DESC, r.updated_at DESC`
	}

	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	hits, err := scanKnowledgeHits(rows)
	if err != nil {
		return nil, err
	}
	for i := range hits {
		hits[i].Content = keywordExcerpt(hits[i].Content, terms)
	}
	return hits, nil
}

type termHit struct{ start, end, term int } // rune offsets, index into terms

// keywordExcerpt returns the keywordExcerptRunes-long window of content that
// covers the most distinct terms (then the most occurrences). A short
// document comes back whole; one whose match was only in the title or
// category comes back from the start.
func keywordExcerpt(content string, terms []string) string {
	runes := []rune(content)
	if len(runes) <= keywordExcerptRunes {
		return content
	}
	hits := findTermHits(runes, terms)
	if len(hits) == 0 {
		return snapExcerpt(runes, 0, keywordExcerptRunes, keywordExcerptRunes, 0)
	}
	counts := make([]int, len(terms))
	distinct, bestDistinct, bestCount, bestLo, bestHi := 0, 0, 0, 0, 0
	lo := 0
	for hi, h := range hits {
		if counts[h.term] == 0 {
			distinct++
		}
		counts[h.term]++
		for lo < hi && h.end-hits[lo].start > keywordExcerptRunes {
			counts[hits[lo].term]--
			if counts[hits[lo].term] == 0 {
				distinct--
			}
			lo++
		}
		if n := hi - lo + 1; distinct > bestDistinct || (distinct == bestDistinct && n > bestCount) {
			bestDistinct, bestCount, bestLo, bestHi = distinct, n, lo, hi
		}
	}
	// Centre the matched span so the passage carries context on both sides.
	keepStart, keepEnd := hits[bestLo].start, hits[bestHi].end
	for k := bestLo; k < bestHi; k++ {
		keepEnd = max(keepEnd, hits[k].end)
	}
	span := keepEnd - keepStart
	start := keepStart - max(keywordExcerptRunes-span, 0)/2
	start = min(max(start, 0), len(runes)-keywordExcerptRunes)
	return snapExcerpt(runes, start, start+keywordExcerptRunes, keepStart, keepEnd)
}

func findTermHits(runes []rune, terms []string) []termHit {
	type cjkTerm struct {
		runes []rune
		idx   int
	}
	type prefixTerm struct {
		text string
		idx  int
	}
	wordIndex := make(map[string]int, len(terms))
	var cjkTerms []cjkTerm
	var prefixTerms []prefixTerm
	for i, raw := range terms {
		if raw == "" {
			continue
		}
		if hasCJK(raw) {
			r := []rune(raw)
			for j, ch := range r {
				r[j] = unicode.ToLower(ch)
			}
			cjkTerms = append(cjkTerms, cjkTerm{runes: r, idx: i})
		} else {
			t := strings.ToLower(raw)
			if _, exists := wordIndex[t]; !exists {
				wordIndex[t] = i
				if matchesAsPrefix(t) {
					prefixTerms = append(prefixTerms, prefixTerm{text: t, idx: i})
				}
			}
		}
	}

	var hits []termHit
	if len(wordIndex) > 0 {
		for i := 0; i < len(runes); {
			if !isTermRune(runes[i]) {
				i++
				continue
			}
			j := i
			for j < len(runes) && isTermRune(runes[j]) {
				j++
			}
			word := strings.ToLower(string(runes[i:j]))
			if t, ok := wordIndex[word]; ok {
				hits = append(hits, termHit{i, j, t})
			} else {
				// Mirror the search itself: the first term that starts the word.
				for _, p := range prefixTerms {
					if strings.HasPrefix(word, p.text) {
						hits = append(hits, termHit{i, j, p.idx})
						break
					}
				}
			}
			i = j
		}
	}

	if len(cjkTerms) > 0 {
		lowerRunes := make([]rune, len(runes))
		for i, r := range runes {
			lowerRunes[i] = unicode.ToLower(r)
		}
		for _, ct := range cjkTerms {
			n := len(ct.runes)
			if n == 0 || n > len(lowerRunes) {
				continue
			}
			for i := 0; i <= len(lowerRunes)-n; {
				if slices.Equal(lowerRunes[i:i+n], ct.runes) {
					hits = append(hits, termHit{i, i + n, ct.idx})
					i += n
				} else {
					i++
				}
			}
		}
		slices.SortFunc(hits, func(a, b termHit) int {
			if c := cmp.Compare(a.start, b.start); c != 0 {
				return c
			}
			return cmp.Compare(a.end, b.end)
		})
	}
	return hits
}

// snapExcerpt drops the partial words a fixed-size window cuts at its edges.
// A run longer than maxSnap (a hash, a base64 blob) is cut rather than
// dropped, so it cannot swallow the passage. Snapping never advances start
// past keepStart or rewinds end before keepEnd, preserving matched spans
// (such as CJK substrings embedded inside continuous text).
func snapExcerpt(runes []rune, start, end, keepStart, keepEnd int) string {
	const maxSnap = 40
	origStart, origEnd := start, end
	if start > 0 && isTermRune(runes[start-1]) {
		s := start
		for s < end && s-start <= maxSnap && isTermRune(runes[s]) {
			s++
		}
		if s-start <= maxSnap && s <= keepStart {
			start = s
		}
	}
	if end < len(runes) && isTermRune(runes[end]) {
		e := end
		for e > start && end-e <= maxSnap && isTermRune(runes[e-1]) {
			e--
		}
		if end-e <= maxSnap && e >= keepEnd {
			end = e
		}
	}
	if out := strings.TrimSpace(string(runes[start:end])); out != "" {
		return out
	}
	return strings.TrimSpace(string(runes[origStart:origEnd]))
}
