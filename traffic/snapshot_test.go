package traffic

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGetSnapshotMaterializesAndVerifiesSpilledBody(t *testing.T) {
	tr := newTestTraffic(t)
	const id = "snapshot-large"
	if err := os.MkdirAll(filepath.Join(tr.dir, id), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.db.Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
		VALUES(?,1,'target.example','POST','/upload','https://target.example/upload',200,'text/plain',1,1,?)`, id, id); err != nil {
		t.Fatal(err)
	}
	body := strings.Repeat("large-evidence-body", maxInlineBody/10)
	pointer := tr.bodyOrBlob([]byte(body))
	request := "POST /upload HTTP/1.1\nHost: target.example\n\n"
	if err := os.WriteFile(filepath.Join(tr.dir, id, "request.http"), []byte(request), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tr.dir, id, "response.http"), []byte("HTTP/1.1 200 OK\n\n"+pointer), 0o600); err != nil {
		t.Fatal(err)
	}
	gotRequest, gotResponse, err := tr.GetSnapshot(id, int64(len(body)+1024))
	if err != nil {
		t.Fatal(err)
	}
	if gotRequest != request || !strings.HasSuffix(gotResponse, body) {
		t.Fatal("snapshot did not materialize the exact raw request and spilled response")
	}

	matches := snapshotBlobRE.FindStringSubmatch(pointer)
	path, err := tr.blobPath(matches[1])
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(strings.Repeat("x", len(body))), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := tr.GetSnapshot(id, int64(len(body)+1024)); err == nil || !strings.Contains(err.Error(), "SHA256") {
		t.Fatalf("blob tampering error = %v, want SHA256 mismatch", err)
	}
}

func TestGetSnapshotRejectsMissingCapture(t *testing.T) {
	tr := newTestTraffic(t)
	if _, err := tr.db.Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
		VALUES('missing',1,'h','GET','/','http://h/',200,'text/plain',0,0,'missing')`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := tr.GetSnapshot("missing", 1024); err == nil {
		t.Fatal("missing capture files must fail strict snapshot binding")
	}
}
