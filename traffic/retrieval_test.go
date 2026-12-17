package traffic

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	actool "antifox/engine/tool"
	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

var testBlobReferenceRE = regexp.MustCompile(`@blob sha256:([0-9a-f]{64})`)

type testBlobPage struct {
	Hash       string `json:"hash"`
	Offset     int64  `json:"offset"`
	Length     int    `json:"length"`
	Total      int64  `json:"total"`
	NextOffset int64  `json:"next_offset"`
	HasMore    bool   `json:"has_more"`
	Encoding   string `json:"encoding"`
	Data       string `json:"data"`
}

func recordRetrievalFlow(t *testing.T, tr *Traffic, path string, body []byte, contentEncoding string) {
	t.Helper()
	u, err := url.Parse("http://h" + path)
	if err != nil {
		t.Fatal(err)
	}
	header := http.Header{"Content-Type": {"text/plain"}}
	if contentEncoding != "" {
		header.Set("Content-Encoding", contentEncoding)
	}
	tr.record(&mproxy.Flow{
		Request: &mproxy.Request{
			Method: "GET",
			URL:    u,
			Proto:  "HTTP/1.1",
			Header: http.Header{},
		},
		Response: &mproxy.Response{
			StatusCode: 200,
			Header:     header,
			Body:       body,
		},
	})
}

func retrievalTools(t *testing.T, tr *Traffic) map[string]actool.CoreTool {
	t.Helper()
	out := make(map[string]actool.CoreTool)
	for _, tool := range tr.Tools() {
		out[tool.Name()] = tool
	}
	for _, name := range []string{"traffic_search", "traffic_get", "traffic_blob"} {
		if out[name] == nil {
			t.Fatalf("%s is not registered", name)
		}
	}
	return out
}

func callRetrievalTool(t *testing.T, tool actool.CoreTool, input any) actool.Result {
	t.Helper()
	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	result, err := tool.Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestOversizedBodySearchSnippetsResolveAndBlobPages(t *testing.T) {
	tr := newTestTraffic(t)
	const marker = "tokensecret"
	big := strings.Repeat("A", maxInlineBody+3*maxBlobRead) + marker
	recordRetrievalFlow(t, tr, "/backup.sql", []byte(big), "")
	recordRetrievalFlow(t, tr, "/backup.sql", []byte("unrelated response"), "")

	rows, err := tr.query("h", "", marker, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("body_contains matched %d rows, want 1", len(rows))
	}
	id := rows[0].ID

	// The agent-facing filter uses the same decoded trigram index as the UI.
	tools := retrievalTools(t, tr)
	search := callRetrievalTool(t, tools["traffic_search"], map[string]any{
		"host": "h", "body_contains": marker,
	})
	if search.IsError || !strings.Contains(search.Flatten(), id) {
		t.Fatalf("traffic_search did not return %s: %s", id, search.Flatten())
	}

	// Highlighting and reproduction-step correlation must continue to use the
	// enlarged index, including content beyond the old 64 KiB contribution cap.
	snippet := tr.BodyMatchSnippets([]string{id}, marker)[id]
	if !strings.Contains(snippet, "\x01"+marker+"\x02") {
		t.Fatalf("snippet does not highlight oversized-body match: %q", snippet)
	}
	step := StepRef{Request: "GET /backup.sql HTTP/1.1\nHost: h\n\n", Response: "HTTP 200\n\n" + marker}
	if resolved, ok := tr.ResolveStepExchange(step.Request, step.Response); !ok || resolved != id {
		t.Fatalf("ResolveStepExchange = %q, %v; want %q, true", resolved, ok, id)
	}
	if resolved := tr.ResolveSteps(rows[0].TS-1, rows[0].TS+1, []StepRef{step}); len(resolved) != 1 || resolved[0] != id {
		t.Fatalf("ResolveSteps = %v; want [%s]", resolved, id)
	}

	_, response, err := tr.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	match := testBlobReferenceRE.FindStringSubmatch(response)
	if match == nil {
		t.Fatalf("oversized response has no blob reference: %q", clip(response, 500))
	}
	hash := match[1]

	// Reconstruct the complete body through the actual agent tool. This checks
	// page bounds and cursor metadata as well as BlobRange's byte offsets.
	var reconstructed strings.Builder
	offset := int64(0)
	pages := 0
	for {
		pages++
		if pages > 100 {
			t.Fatal("blob paging did not terminate")
		}
		result := callRetrievalTool(t, tools["traffic_blob"], map[string]any{
			"hash": hash, "offset": offset, "length": maxBlobRead,
		})
		if result.IsError {
			t.Fatalf("traffic_blob offset %d: %s", offset, result.Flatten())
		}
		var page testBlobPage
		if err := json.Unmarshal([]byte(result.Flatten()), &page); err != nil {
			t.Fatalf("decode blob page: %v; output %q", err, result.Flatten())
		}
		if page.Hash != hash || page.Offset != offset || page.Total != int64(len(big)) {
			t.Fatalf("bad page metadata: %+v", page)
		}
		if page.Length != len(page.Data) || page.Length > maxBlobRead {
			t.Fatalf("bad page length: %+v", page)
		}
		if page.Encoding != "utf-8" {
			t.Fatalf("text page encoding = %q", page.Encoding)
		}
		reconstructed.WriteString(page.Data)
		if !page.HasMore {
			if page.NextOffset != page.Total {
				t.Fatalf("final next_offset = %d, total = %d", page.NextOffset, page.Total)
			}
			break
		}
		if page.NextOffset <= offset {
			t.Fatalf("cursor did not advance: offset %d, next %d", offset, page.NextOffset)
		}
		offset = page.NextOffset
	}
	if pages < 2 {
		t.Fatalf("test body was returned in %d page, want multiple pages", pages)
	}
	if reconstructed.String() != big {
		t.Fatalf("reconstructed body differs: got %d bytes, want %d", reconstructed.Len(), len(big))
	}
}

func TestOversizedEncodedBodiesDecodedForSearchAndView(t *testing.T) {
	brotliBytes := func(t *testing.T, s string) []byte {
		var out bytes.Buffer
		writer := brotli.NewWriter(&out)
		if _, err := writer.Write([]byte(s)); err != nil {
			t.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		return out.Bytes()
	}
	zstdBytes := func(t *testing.T, s string) []byte {
		var out bytes.Buffer
		writer, err := zstd.NewWriter(&out)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write([]byte(s)); err != nil {
			t.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		return out.Bytes()
	}
	for _, test := range []struct {
		name     string
		encoding string
		encode   func(*testing.T, string) []byte
	}{
		{name: "gzip", encoding: "gzip", encode: func(_ *testing.T, s string) []byte { return gzipBytes(s) }},
		{name: "brotli", encoding: "br", encode: brotliBytes},
		{name: "deflate", encoding: "deflate", encode: func(_ *testing.T, s string) []byte { return deflateBytes(s) }},
		{name: "zstd", encoding: "zstd", encode: zstdBytes},
	} {
		t.Run(test.name, func(t *testing.T) {
			tr := newTestTraffic(t)
			const marker = "decoded_marker_after_old_cap"
			plain := strings.Repeat("compressible-line\n", 5000) + marker
			if len(plain) <= 64*1024 {
				t.Fatal("test body must exceed the old index cap")
			}
			recordRetrievalFlow(t, tr, "/encoded.txt", test.encode(t, plain), test.encoding)

			rows, err := tr.query("h", "", marker, 0, 10)
			if err != nil {
				t.Fatal(err)
			}
			if len(rows) != 1 {
				t.Fatalf("decoded %s search matched %d rows, want 1", test.encoding, len(rows))
			}
			_, response, err := tr.Get(rows[0].ID)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(response, marker) || !strings.Contains(response, "Content-Encoding: "+test.encoding) {
				t.Fatalf("decoded %s view lost plaintext or original headers", test.encoding)
			}
		})
	}
}

func TestBlobRangeBoundsAndBinaryToolPages(t *testing.T) {
	tr := newTestTraffic(t)
	binary := append([]byte{0x00, 0x01, 0x02, 0xff}, bytes.Repeat([]byte{0x41}, maxInlineBody)...)
	reference := tr.bodyOrBlob(binary)
	match := testBlobReferenceRE.FindStringSubmatch(reference)
	if match == nil {
		t.Fatalf("bodyOrBlob returned %q", reference)
	}
	hash := match[1]

	data, total, err := tr.BlobRange(hash, 0, maxBlobRead+1)
	if err != nil {
		t.Fatal(err)
	}
	if total != int64(len(binary)) || len(data) != maxBlobRead {
		t.Fatalf("capped read returned %d/%d bytes, total %d", len(data), maxBlobRead, total)
	}
	for _, test := range []struct {
		name   string
		hash   string
		offset int64
		length int64
	}{
		{name: "negative offset", hash: hash, offset: -1, length: 1},
		{name: "negative length", hash: hash, offset: 0, length: -1},
		{name: "traversal hash", hash: "../../etc/passwd", offset: 0, length: 1},
		{name: "short hash", hash: "deadbeef", offset: 0, length: 1},
		{name: "missing blob", hash: strings.Repeat("0", 64), offset: 0, length: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, _, err := tr.BlobRange(test.hash, test.offset, test.length); err == nil {
				t.Fatal("expected an error")
			}
		})
	}

	// A huge offset must not overflow offset+length or cause an allocation.
	data, total, err = tr.BlobRange(hash, math.MaxInt64, maxBlobRead)
	if err != nil || len(data) != 0 || total != int64(len(binary)) {
		t.Fatalf("EOF read = %d bytes, total %d, err %v", len(data), total, err)
	}

	tools := retrievalTools(t, tr)
	result := callRetrievalTool(t, tools["traffic_blob"], map[string]any{
		"hash": hash, "offset": 0, "length": 4,
	})
	if result.IsError {
		t.Fatal(result.Flatten())
	}
	var page testBlobPage
	if err := json.Unmarshal([]byte(result.Flatten()), &page); err != nil {
		t.Fatal(err)
	}
	if page.Encoding != "hex" || page.Length != 4 || page.NextOffset != 4 || !page.HasMore {
		t.Fatalf("unexpected binary page: %+v", page)
	}
	decoded, err := hex.DecodeString(page.Data)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decoded, binary[:4]) {
		t.Fatalf("binary page = %x, want %x", decoded, binary[:4])
	}

	result = callRetrievalTool(t, tools["traffic_blob"], map[string]any{
		"hash": hash, "offset": -1,
	})
	if !result.IsError {
		t.Fatal("negative tool offset should return an error")
	}
	if _, err := tr.query("h", "", "ab", 0, 3); err == nil {
		t.Fatal("short body_contains term should return an error")
	}
}
