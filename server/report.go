package server

// Human-grade .docx report: async pipeline (AI narrative + python-docx) layered
// on top of the existing Markdown quick-view. POST /generate kicks off generation,
// GET /status polls, GET /download serves the finished file. All per-task, in-memory.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"antifox/db"
	"antifox/llmrec"
	"antifox/report"
)

type reportJob struct {
	Status           string    `json:"status"` // generating | done | failed
	Filename         string    `json:"filename,omitempty"`
	Error            string    `json:"error,omitempty"`
	StartedAt        time.Time `json:"started_at"`
	path             string    // absolute path (not serialized)
	evidenceVersions map[int64]int64
}

// POST /api/report/generate?task=&company=&client=&title= — start async docx build.
func (s *Server) generateReport(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "no active task")
		return
	}
	in, err := s.buildReportInputChecked(t, r.URL.Query())
	if err != nil {
		status := 500
		if errors.Is(err, db.ErrStaleEvidenceReport) || errors.Is(err, db.ErrEvidenceTampered) {
			status = 409
		}
		writeErr(w, status, err.Error())
		return
	}
	s.reportMu.Lock()
	if j := s.reportJobs[t.ID]; j != nil && j.Status == "generating" {
		snap := *j // copy under lock; the goroutine mutates *j concurrently
		s.reportMu.Unlock()
		writeJSON(w, 200, snap)
		return
	}
	job := &reportJob{Status: "generating", StartedAt: time.Now(), evidenceVersions: reportEvidenceVersions(in)}
	s.reportJobs[t.ID] = job
	snap := *job
	s.reportMu.Unlock()

	taskID := t.ID
	taskDesc := t.Description
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format"))) // ""/docx | md
	go func() {
		// A panic in the builder must not leave the job stuck in "generating" forever.
		defer func() {
			if rec := recover(); rec != nil {
				s.reportMu.Lock()
				job.Status = "failed"
				job.Error = fmt.Sprintf("report generation panicked: %v", rec)
				s.reportMu.Unlock()
			}
		}()
		var outPath string
		var err error
		reportCtx := llmrec.WithTaskID(s.ctx, taskID)
		reportCtx = llmrec.WithWorker(reportCtx, "report")
		if format == "md" || format == "markdown" {
			outPath, err = report.GenerateMarkdownFile(reportCtx, s.m.pg, in, filepath.Join(s.dataDir, "reports"), taskID)
		} else {
			outPath, err = report.GenerateDocx(reportCtx, s.m.pg, in, filepath.Join(s.dataDir, "reports"), taskID)
		}
		if err == nil {
			versions := make(map[int64]int64)
			for _, finding := range in.Findings {
				if finding.EvidenceVersion > 0 {
					versions[finding.NodeID] = finding.EvidenceVersion
				}
			}
			if stampErr := s.m.pg.MarkFindingReportEvidenceVersions(versions); stampErr != nil {
				err = stampErr
				_ = os.Remove(outPath)
			}
		}
		s.reportMu.Lock()
		if err != nil {
			job.Status = "failed"
			job.Error = err.Error()
			s.reportMu.Unlock()
			return
		}
		job.Status = "done"
		job.path = outPath
		job.Filename = filepath.Base(outPath)
		s.reportMu.Unlock()
		// persist to the reports list (report management page)
		var size int64
		if fi, e := os.Stat(outPath); e == nil {
			size = fi.Size()
		}
		tid, _ := strconv.ParseInt(taskID, 10, 64)
		_, _ = s.m.pg.AddReportWithEvidence(tid, taskDesc, filepath.Base(outPath), outPath, size, in.CompanyName, reportEvidenceVersions(in))
	}()
	writeJSON(w, 202, snap)
}

// GET /api/report/status?task= — poll async generation state.
func (s *Server) reportStatus(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "no active task")
		return
	}
	s.reportMu.Lock()
	job := s.reportJobs[t.ID]
	if job == nil {
		s.reportMu.Unlock()
		writeJSON(w, 200, map[string]any{"status": "idle"})
		return
	}
	snap := *job // copy under lock; the goroutine may be mutating *job
	s.reportMu.Unlock()
	writeJSON(w, 200, snap)
}

// GET /api/report/download?task= — stream the finished .docx.
func (s *Server) downloadReport(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "no active task")
		return
	}
	s.reportMu.Lock()
	job := s.reportJobs[t.ID]
	var status, path, filename string
	if job != nil {
		status, path, filename = job.Status, job.path, job.Filename
	}
	s.reportMu.Unlock()
	if job == nil || status != "done" || path == "" {
		writeErr(w, 404, "report not generated yet")
		return
	}
	if err := s.validateStoredReportEvidence(job.evidenceVersions); err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	w.Header().Set("Content-Type", reportContentType(path))
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	http.ServeFile(w, r, path)
}

// reportContentType maps file extension to the report-download MIME (.docx / .md / .zip [MD deliverable bundle]).
func reportContentType(path string) string {
	switch {
	case strings.HasSuffix(strings.ToLower(path), ".zip"):
		return "application/zip"
	case strings.HasSuffix(strings.ToLower(path), ".md"):
		return "text/markdown; charset=utf-8"
	default:
		return "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
	}
}

func (s *Server) validateStoredReportEvidence(versions map[int64]int64) error {
	for nodeID, consumedVersion := range versions {
		currentVersion, _, err := s.m.pg.FindingEvidenceVersions(nodeID)
		if err != nil {
			return fmt.Errorf("validate report evidence for finding %d: %w", nodeID, err)
		}
		if currentVersion != consumedVersion {
			return fmt.Errorf("%w: report used finding node %d evidence version %d, current version is %d; regenerate the report",
				db.ErrStaleEvidenceReport, nodeID, consumedVersion, currentVersion)
		}
	}
	return nil
}

func reportEvidenceVersions(in *report.GenInput) map[int64]int64 {
	versions := make(map[int64]int64)
	for _, finding := range in.Findings {
		// Zero is meaningful: binding the first evidence snapshot later must make
		// a report generated without evidence stale too.
		versions[finding.NodeID] = finding.EvidenceVersion
	}
	return versions
}

// buildReportInputChecked flattens confirmed findings and rejects tampered or
// stale evidence before any AI/DOCX work starts.
func (s *Server) buildReportInputChecked(t *Task, q map[string][]string) (*report.GenInput, error) {
	get := func(k string) string {
		if v := q[k]; len(v) > 0 {
			return strings.TrimSpace(v[0])
		}
		return ""
	}
	// Optional named template: preset cover/org metadata + default language.
	var tmpl *db.ReportTemplate
	if tid, _ := strconv.ParseInt(get("template_id"), 10, 64); tid > 0 {
		tmpl, _ = s.m.pg.GetReportTemplate(tid)
	}
	locale := get("locale") // "" | zh-CN | zh-TW | en-US
	if locale == "" && tmpl != nil {
		locale = tmpl.Locale
	}
	// Only reuse the persisted (en-US) enrichment for en-US reports; for zh-CN/
	// zh-TW we regenerate per-finding so the whole report is in the target language.
	reuseEnrichment := locale == "" || strings.EqualFold(locale, "en-US")
	// Optional subset: ?finding_ids=12,15,18 selects specific findings (node IDs).
	idFilter := parseInt64Set(get("finding_ids"))

	nodes, _ := t.Store.ListByKind(db.KindFinding, 500)
	findings := make([]report.FindingInput, 0, len(nodes))
	for _, n := range nodes {
		if idFilter != nil && !idFilter[n.ID] {
			continue
		}
		var p struct {
			VulnClass string `json:"vulnclass"`
			Severity  string `json:"severity"`
			Summary   string `json:"summary"`
			Evidence  struct {
				PoC string `json:"poc"`
			} `json:"evidence"`
			Reproduction json.RawMessage `json:"reproduction"` // structured reproduction recorded in-place (nullable)
		}
		_ = json.Unmarshal(n.Payload, &p)
		fi := report.FindingInput{
			NodeID:    n.ID,
			VulnClass: p.VulnClass, Severity: p.Severity, Summary: p.Summary,
			PoC: p.Evidence.PoC, CreatedAt: n.CreatedAt,
			Reproduction: p.Reproduction, // authoritative test_process — rendered verbatim, AI skips rebuild
		}
		material, evidenceVersion, err := s.m.pg.FindingEvidenceSourceMaterial(n.ID)
		if err != nil {
			return nil, fmt.Errorf("load verified evidence for finding %d: %w", n.ID, err)
		}
		_, _, enrichmentVersion, err := s.m.pg.FindingEvidenceVersionState(n.ID)
		if err != nil {
			return nil, fmt.Errorf("load enrichment evidence version for finding %d: %w", n.ID, err)
		}
		fi.EvidenceSourceMaterial = material
		fi.EvidenceVersion = evidenceVersion
		// Reuse persisted enrichment only when it consumed the exact evidence
		// version being rendered. Report generation intentionally remains
		// possible after new evidence; the old report is stale, not the source
		// material, and regeneration stamps the new version atomically.
		enrichmentFresh := enrichmentVersion == evidenceVersion
		if enr, _ := s.m.pg.GetFindingEnrichment(n.ID); enr != nil && enrichmentFresh {
			if reuseEnrichment {
				fi.Enrichment = reportEnrichmentFromDB(enr)
			}
			if strings.TrimSpace(enr.Severity) != "" {
				fi.Severity = enr.Severity // honor human severity override (language-agnostic)
			}
		}
		// No persisted enrichment to reuse (fresh finding, or zh-TW/en-US
		// regeneration) → ground the on-the-fly narrative in the real work
		// transcript, same as the findings-page "AI analysis".
		if fi.Enrichment == nil {
			fi.Transcript = s.m.pg.FindingSourceTranscript(n.ID, 40000)
		}
		findings = append(findings, fi)
	}
	counts := map[string]int{}
	if a := s.m.Assets(); a != nil {
		if c, err := a.CountsByType(); err == nil {
			counts = c
		}
	}
	// The project name (cover/title) uses the SHORT task name — never the full
	// description. Otherwise a user who pastes a target-system list into the
	// description would flood the cover "project name" and blow up the layout. The
	// full description reaches the AI separately via Scope.
	project := defaultStrSrv(t.Name, "Penetration Test Project")
	if len([]rune(project)) > 40 { // abnormally long name (a pasted list) → fall back rather than blow up the cover
		project = "Penetration Test Project"
	}

	// Resolve org-level cover metadata. Precedence: explicit query param >
	// selected template > singleton report settings > built-in default.
	rs, _ := s.m.pg.GetReportSettings()
	var personnel []report.PersonInput
	companyName, companyEn, cvss, logoRel := "", "", "3.1", ""
	if rs != nil {
		_ = json.Unmarshal(rs.Personnel, &personnel)
		companyName, companyEn = rs.CompanyName, rs.CompanyNameEn
		cvss = defaultStrSrv(rs.CVSSVersion, "3.1")
		logoRel = rs.LogoPath
	}
	if tmpl != nil {
		if strings.TrimSpace(tmpl.CompanyName) != "" {
			companyName = tmpl.CompanyName
		}
		if strings.TrimSpace(tmpl.CompanyNameEn) != "" {
			companyEn = tmpl.CompanyNameEn
		}
		cvss = defaultStrSrv(tmpl.CVSSVersion, cvss)
		if strings.TrimSpace(tmpl.LogoPath) != "" {
			logoRel = tmpl.LogoPath
		}
		var tp []report.PersonInput
		if json.Unmarshal(tmpl.Personnel, &tp) == nil && len(tp) > 0 {
			personnel = tp
		}
	}
	logoPath := ""
	if strings.TrimSpace(logoRel) != "" {
		logoPath = filepath.Join(s.dataDir, logoRel) // stored relative → absolute for python
	}
	in := &report.GenInput{
		CompanyName:   defaultStrSrv(get("company"), companyName),
		CompanyNameEn: companyEn,
		ClientName:    get("client"),
		ProjectName:   defaultStrSrv(get("project"), project),
		Scope:         strings.TrimSpace(t.Description), // full target list/scope → feeds AI narrative, not the cover

		ReportTitle: get("title"), // empty → BuildDoc applies locale-aware "<project> <report-word>"
		Version:     defaultStrSrv(get("version"), "V1.0"),
		Locale:      defaultStrSrv(locale, "en-US"),
		CVSSVersion: cvss,
		LogoPath:    logoPath,
		Personnel:   personnel,
		Findings:    findings,
		AssetCounts: counts,
		SkillDir:    s.skillDir,
		DataDir:     s.dataDir, // used to scrub internal scratch paths from customer reports
	}
	return in, nil
}

func defaultStrSrv(v, d string) string {
	if strings.TrimSpace(v) == "" {
		return d
	}
	return v
}

// parseInt64Set parses "12,15,18" into a set. Returns nil when empty so callers
// treat "no filter" as "all findings".
func parseInt64Set(csv string) map[int64]bool {
	csv = strings.TrimSpace(csv)
	if csv == "" {
		return nil
	}
	set := map[int64]bool{}
	for _, p := range strings.Split(csv, ",") {
		if id, err := strconv.ParseInt(strings.TrimSpace(p), 10, 64); err == nil {
			set[id] = true
		}
	}
	if len(set) == 0 {
		return nil
	}
	return set
}
