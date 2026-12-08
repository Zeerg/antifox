package db

import (
	"encoding/json"
	"testing"
)

func TestBackfillDemoReportTemplateEnglish(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	const flag = "report_demo_template_en_v1"
	prevFlag, hadFlag, _ := d.GetSetting(flag)
	defer func() {
		if hadFlag {
			_ = d.SetSetting(flag, prevFlag)
		} else {
			d.Exec(`DELETE FROM settings WHERE key=$1`, flag) //nolint:errcheck
		}
	}()

	oldPersonnel := json.RawMessage(`[{"name":"张三","role":"项目负责人 / 安全工程师","contact":""},{"name":"李四","role":"红队评估","contact":""}]`)
	add := func(rt *ReportTemplate) int64 {
		t.Helper()
		id, err := d.AddReportTemplate(rt)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = d.DeleteReportTemplate(id) })
		return id
	}
	oldSeed := func() *ReportTemplate {
		return &ReportTemplate{Name: "标准中文交付（示例）", CompanyName: "示例安全服务团队",
			CompanyNameEn: "Example Security Team", Personnel: oldPersonnel, CVSSVersion: "3.1", Locale: "zh-CN"}
	}
	// The seed from the English translation until its locale was fixed.
	enSeed := func() *ReportTemplate {
		return &ReportTemplate{Name: "Standard English deliverable (sample)", CompanyName: "Example Security Services Team",
			CompanyNameEn: "Example Security Team",
			Personnel:     json.RawMessage(`[{"contact":"","name":"Alex Chen","role":"Project Lead / Security Engineer"},{"contact":"","name":"Jordan Lee","role":"Red Team Assessment"}]`),
			CVSSVersion:   "3.1", Locale: "zh-CN"}
	}
	untouched := add(oldSeed())
	edited := oldSeed()
	edited.CompanyName = "Acme 安全"
	editedID := add(edited)
	enUntouched := add(enSeed())
	enEdited := enSeed()
	enEdited.CompanyName = "Acme Security"
	enEditedID := add(enEdited)

	d.Exec(`DELETE FROM settings WHERE key=$1`, flag) //nolint:errcheck
	d.backfillDemoReportTemplateEnglish()

	got, err := d.GetReportTemplate(untouched)
	if err != nil || got == nil {
		t.Fatalf("get untouched: %v %v", got, err)
	}
	if got.Name != "Standard English deliverable (sample)" || got.CompanyName != "Example Security Services Team" || got.Locale != "en-US" {
		t.Errorf("untouched seed not rewritten: %+v", got)
	}
	var people []map[string]string
	if err := json.Unmarshal(got.Personnel, &people); err != nil || len(people) != 2 || people[0]["name"] != "Alex Chen" || people[1]["role"] != "Red Team Assessment" {
		t.Errorf("personnel not rewritten: %s (%v)", got.Personnel, err)
	}

	ed, _ := d.GetReportTemplate(editedID)
	if ed == nil || ed.Name != "标准中文交付（示例）" || ed.CompanyName != "Acme 安全" || ed.Locale != "zh-CN" {
		t.Errorf("edited template was changed: %+v", ed)
	}

	en, _ := d.GetReportTemplate(enUntouched)
	if en == nil || en.Name != "Standard English deliverable (sample)" || en.CompanyName != "Example Security Services Team" || en.Locale != "en-US" {
		t.Errorf("English seed with locale zh-CN not moved to en-US: %+v", en)
	}
	if ee, _ := d.GetReportTemplate(enEditedID); ee == nil || ee.CompanyName != "Acme Security" || ee.Locale != "zh-CN" {
		t.Errorf("edited English template was changed: %+v", ee)
	}

	// The flag makes it run once: a matching row added afterwards stays as is.
	later := add(oldSeed())
	d.backfillDemoReportTemplateEnglish()
	if lt, _ := d.GetReportTemplate(later); lt == nil || lt.Locale != "zh-CN" {
		t.Errorf("backfill ran again after the flag was set: %+v", lt)
	}
}
