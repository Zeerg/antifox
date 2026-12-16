package validation

import (
	"strings"
	"testing"
)

func TestParseCSVRecords(t *testing.T) {
	content := "case,observed,alert_ref,severity,latency_ms,evidence\n" +
		"credential dump,true,SIEM-1,high,120.5,edr-export\n" +
		"benign scan,false,,,,\n" +
		",true,,,,\n" +
		"missing observed,,,,,\n" +
		"bad latency,true,,,abc,\n"
	records, rejected, err := ParseRecords("csv", []byte(content))
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 2 || len(rejected) != 3 {
		t.Fatalf("records=%+v rejected=%+v", records, rejected)
	}
	if records[0].Case != "credential dump" || !records[0].Observed || records[0].LatencyMs != 120.5 {
		t.Fatalf("first record=%+v", records[0])
	}
	if records[1].LatencyMs != -1 {
		t.Fatalf("unknown latency became a sample: %+v", records[1])
	}
}

func TestParseJSONLRecords(t *testing.T) {
	content := `{"case":"credential dump","observed":true,"alert_ref":"SIEM-1","latency_ms":120}
not json
{"case":"benign scan","observed":"false"}
{"case":"missing observed"}
{"case":"fractional","observed":true,"latency_ms":1.25}`
	records, rejected, err := ParseRecords("jsonl", []byte(content))
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 3 || len(rejected) != 2 {
		t.Fatalf("records=%+v rejected=%+v", records, rejected)
	}
	if records[2].LatencyMs != 1.25 {
		t.Fatalf("fractional latency was not preserved: %+v", records[2])
	}
	if rejected[0].Line != 2 || rejected[1].Line != 4 {
		t.Fatalf("rejections=%+v", rejected)
	}
}

func TestParseSyslogRecords(t *testing.T) {
	content := `<34>1 2026-01-02T03:04:05Z host siem 1 ID47 [case="credential dump" observed="true" alert_ref="SIEM-1" latency_ms="120"] detected
<34>Jan  2 03:04:05 host siem: case=benign_scan observed=false
<34>1 2026-01-02T03:04:05Z host siem 1 ID47 - message without fields`
	records, rejected, err := ParseRecords("syslog", []byte(content))
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 2 || len(rejected) != 1 {
		t.Fatalf("records=%+v rejected=%+v", records, rejected)
	}
	if records[0].AlertRef != "SIEM-1" || records[1].Observed {
		t.Fatalf("records=%+v", records)
	}
}

func TestParseRecordsRejectsBadInput(t *testing.T) {
	if _, _, err := ParseRecords("xml", []byte("x")); err == nil {
		t.Fatal("unknown format must be rejected")
	}
	if _, _, err := ParseRecords("csv", nil); err == nil {
		t.Fatal("empty import must be rejected")
	}
	if _, _, err := ParseRecords("csv", []byte(strings.Repeat("a", MaxImportBytes+1))); err == nil {
		t.Fatal("oversized import must be rejected")
	}
	if _, _, err := ParseRecords("csv", []byte("observed\n true\n")); err == nil {
		t.Fatal("csv without a case column must be rejected")
	}
	if _, _, err := ParseRecords("csv", []byte("case\nfoo\n")); err == nil {
		t.Fatal("csv without an observed column must be rejected")
	}
}
