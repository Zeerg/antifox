package db

import "testing"

func TestLLMUsagePersistence(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	const taskID = "llm-usage-persistence-test"
	_, _ = d.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, taskID)
	_, _ = d.Exec(`DELETE FROM llm_records WHERE task_id=$1`, taskID)
	defer d.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, taskID)   //nolint:errcheck
	defer d.Exec(`DELETE FROM llm_records WHERE task_id=$1`, taskID) //nolint:errcheck

	for _, row := range []LLMUsage{
		{TaskID: taskID, Model: "model-a", ProfileName: "primary", Attempts: 2, InputTokens: 10, OutputTokens: 4, Status: "ok"},
		{TaskID: taskID, Model: "model-a", ProfileName: "primary", Attempts: 1, Status: "error"},
	} {
		row := row
		if err := d.InsertLLMUsage(&row); err != nil {
			t.Fatalf("InsertLLMUsage: %v", err)
		}
	}
	var calls, attempts, input, output int
	if err := d.QueryRow(`
SELECT COUNT(*), COALESCE(SUM(attempts),0), COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0)
FROM llm_usage WHERE task_id=$1`, taskID).Scan(&calls, &attempts, &input, &output); err != nil {
		t.Fatal(err)
	}
	if calls != 2 || attempts != 3 || input != 10 || output != 4 {
		t.Fatalf("persisted usage calls/attempts/input/output = %d/%d/%d/%d", calls, attempts, input, output)
	}

	record := &LLMRecord{
		TaskID: taskID, Model: "model-a", ProfileName: "primary", Attempts: 2,
		HTTPAttempts: `[{"status":429},{"status":200}]`, Status: "ok",
		RequestBody: `{"model":"model-a"}`, ResponseBody: `{"text":"ok"}`,
		RawRequest: `{"model":"model-a"}`, RawResponse: `rate limited
recovered`,
	}
	if err := d.InsertLLMRecord(record, 100000); err != nil {
		t.Fatalf("InsertLLMRecord: %v", err)
	}
	var rawResponse, attemptsJSON string
	if err := d.QueryRow(`SELECT raw_response,http_attempts FROM llm_records WHERE task_id=$1`, taskID).Scan(&rawResponse, &attemptsJSON); err != nil {
		t.Fatal(err)
	}
	if rawResponse != record.RawResponse || attemptsJSON != record.HTTPAttempts {
		t.Fatalf("wire data changed: response=%q attempts=%q", rawResponse, attemptsJSON)
	}

	firstPage, err := d.ListLLMUsage(taskID, 1, 0)
	if err != nil || len(firstPage) != 1 || firstPage[0].Status != "error" {
		t.Fatalf("first usage page = %+v err=%v", firstPage, err)
	}
	secondPage, err := d.ListLLMUsage(taskID, 1, firstPage[0].ID)
	if err != nil || len(secondPage) != 1 || secondPage[0].Status != "ok" {
		t.Fatalf("cursor did not advance to older usage: %+v err=%v", secondPage, err)
	}
	records, err := d.ListLLMRecords(taskID, 1, 0)
	if err != nil || len(records) != 1 || records[0].TaskID != taskID {
		t.Fatalf("record page = %+v err=%v", records, err)
	}
}
