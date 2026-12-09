package knowledge

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"antifox/db"
	"antifox/knowledge/embedmodel"
)

func openTestDB(t *testing.T) *db.DB {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

func saveAndRestoreKnowledgeConfig(t *testing.T, d *db.DB) {
	t.Helper()
	orig, err := d.GetKnowledgeConfig()
	if err != nil {
		t.Fatalf("read original knowledge_config: %v", err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(
			`UPDATE knowledge_config SET enabled=$1, base_url=$2, model=$3, api_key=$4, dim=$5, updated_at=now() WHERE id=1`,
			orig.Enabled, orig.BaseURL, orig.Model, orig.APIKey, orig.Dim,
		)
	})
}

func setKnowledgeConfig(t *testing.T, d *db.DB, enabled bool, baseURL, model, apiKey string, dim int) {
	t.Helper()
	if _, err := d.Exec(
		`UPDATE knowledge_config SET enabled=$1, base_url=$2, model=$3, api_key=$4, dim=$5, updated_at=now() WHERE id=1`,
		enabled, baseURL, model, apiKey, dim,
	); err != nil {
		t.Fatalf("update knowledge_config: %v", err)
	}
}

func TestEmbedTextsBuiltin(t *testing.T) {
	ctx := context.Background()

	for _, baseURL := range []string{BuiltinBaseURL, ""} {
		vecs, err := EmbedTexts(ctx, EmbedConfig{BaseURL: baseURL}, []string{"SQL injection test"})
		if err != nil {
			t.Fatalf("EmbedTexts(baseURL=%q) error: %v", baseURL, err)
		}
		if len(vecs) != 1 || len(vecs[0]) != embedmodel.Dim {
			t.Fatalf("EmbedTexts(baseURL=%q) shape: got %d x %d, want 1 x %d", baseURL, len(vecs), len(vecs[0]), embedmodel.Dim)
		}
	}

	if _, err := EmbedTexts(ctx, EmbedConfig{BaseURL: "https://api.example.com/v1", Model: "text-embedding-3-small"}, []string{"probe"}); err == nil {
		t.Fatal("expected error for remote embedder without api_key, got nil")
	}
}

func TestServiceTestEmbedder(t *testing.T) {
	d := openTestDB(t)
	saveAndRestoreKnowledgeConfig(t, d)

	svc := NewService(d)
	ctx := context.Background()

	// Builtin embedder needs no API key and returns embedmodel.Dim (256).
	for _, baseURL := range []string{BuiltinBaseURL, ""} {
		setKnowledgeConfig(t, d, true, baseURL, "potion-base-8M", "", embedmodel.Dim)
		dim, err := svc.TestEmbedder(ctx)
		if err != nil {
			t.Fatalf("TestEmbedder(baseURL=%q) unexpected error: %v", baseURL, err)
		}
		if dim != embedmodel.Dim {
			t.Fatalf("TestEmbedder(baseURL=%q) dim = %d, want %d", baseURL, dim, embedmodel.Dim)
		}
	}

	// Remote endpoints still require an API key.
	setKnowledgeConfig(t, d, true, "https://api.example.com/v1", "text-embedding-3-small", "", 1536)
	if _, err := svc.TestEmbedder(ctx); err == nil || !strings.Contains(err.Error(), "api_key not configured") {
		t.Fatalf("TestEmbedder(remote without key) err = %v, want api_key not configured", err)
	}
}

func TestServiceSearchFallbackThenSemantic(t *testing.T) {
	d := openTestDB(t)
	if !d.KnowledgeVectorAvailable() {
		t.Skip("pgvector unavailable — skipping semantic search test")
	}
	saveAndRestoreKnowledgeConfig(t, d)

	// Use an isolated embed_model tag with the builtin embedder so pre-existing
	// global chunks in the database do not mask the zero-chunks fallback case.
	suffix := time.Now().UnixNano()
	model := fmt.Sprintf("test-builtin-fallback-%d", suffix)
	token := fmt.Sprintf("kbsearchfallbacktoken%d", suffix)
	setKnowledgeConfig(t, d, true, BuiltinBaseURL, model, "", embedmodel.Dim)

	svc := NewService(d)
	if !svc.SemanticReady() {
		t.Fatal("expected SemanticReady() to be true with pgvector + builtin config")
	}

	docID, err := d.AddKnowledgeDoc(&db.KnowledgeDoc{
		Scope:    "global",
		Category: "testing",
		Title:    "Fallback verification " + token,
		Content:  "Exploitation notes for " + token + " covering authentication bypass and SQL injection.",
		Source:   "manual",
	})
	if err != nil {
		t.Fatalf("AddKnowledgeDoc: %v", err)
	}
	t.Cleanup(func() { _ = d.DeleteKnowledgeDoc(docID) })

	ctx := context.Background()

	// Before indexing: zero chunks exist for this model, so Search must fall back to keyword.
	hits, mode, err := svc.Search(ctx, token, 0, 5)
	if err != nil {
		t.Fatalf("Search (unindexed): %v", err)
	}
	if mode != "keyword" {
		t.Fatalf("Search (unindexed) mode = %q, want %q", mode, "keyword")
	}
	if !hasDocHit(hits, docID) {
		t.Fatalf("Search (unindexed) did not return doc %d; hits=%+v", docID, hits)
	}

	// After indexing: chunks exist for this model, so Search must use semantic mode.
	if err := svc.IndexDoc(ctx, docID); err != nil {
		t.Fatalf("IndexDoc: %v", err)
	}
	hits, mode, err = svc.Search(ctx, token, 0, 5)
	if err != nil {
		t.Fatalf("Search (indexed): %v", err)
	}
	if mode != "semantic" {
		t.Fatalf("Search (indexed) mode = %q, want %q", mode, "semantic")
	}
	if !hasDocHit(hits, docID) {
		t.Fatalf("Search (indexed) did not return doc %d; hits=%+v", docID, hits)
	}
}

func hasDocHit(hits []db.KnowledgeHit, docID int64) bool {
	for _, h := range hits {
		if h.DocID == docID {
			return true
		}
	}
	return false
}
