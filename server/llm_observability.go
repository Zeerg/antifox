package server

import (
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"
)

const maxAPIRecordFieldBytes = 64 << 10

func parseLLMPage(r *http.Request, defaultLimit, maxLimit int) (limit int, before int64, err error) {
	limit = defaultLimit
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		n, parseErr := strconv.Atoi(raw)
		if parseErr != nil || n < 0 {
			return 0, 0, errInvalidLimit
		}
		if n > 0 {
			limit = n
		}
	}
	if limit > maxLimit {
		limit = maxLimit
	}
	if raw := strings.TrimSpace(r.URL.Query().Get("before")); raw != "" {
		n, parseErr := strconv.ParseInt(raw, 10, 64)
		if parseErr != nil || n < 0 {
			return 0, 0, errInvalidBefore
		}
		before = n
	}
	return limit, before, nil
}

var (
	errInvalidLimit  = &apiError{"limit must be a non-negative integer"}
	errInvalidBefore = &apiError{"before must be a non-negative cursor"}
)

type apiError struct{ message string }

func (e *apiError) Error() string { return e.message }

// GET /api/llm/usage?task=&limit=&before= returns recent per-call metering rows.
func (s *Server) getLLMUsage(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	limit, before, err := parseLLMPage(r, 200, 1000)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	rows, err := pg.ListLLMUsage(strings.TrimSpace(r.URL.Query().Get("task")), limit, before)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	var next int64
	if len(rows) == limit && len(rows) > 0 {
		next = rows[len(rows)-1].ID
	}
	writeJSON(w, http.StatusOK, map[string]any{"usage": rows, "next_before": next})
}

func truncateAPIField(value string) (string, bool) {
	if len(value) <= maxAPIRecordFieldBytes {
		return value, false
	}
	out := value[:maxAPIRecordFieldBytes]
	for !utf8.ValidString(out) && len(out) > 0 {
		out = out[:len(out)-1]
	}
	return out + "\n[API field truncated; use a narrower task/cursor to inspect the retained capture]", true
}

// GET /api/llm/records?task=&limit=&before= returns raw wire captures. Admin-only:
// request/response bodies can contain target credentials and operator secrets.
func (s *Server) getLLMRecords(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	limit, before, err := parseLLMPage(r, 50, 200)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	rows, err := pg.ListLLMRecords(strings.TrimSpace(r.URL.Query().Get("task")), limit, before)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	for _, row := range rows {
		var truncated bool
		if row.RequestBody, truncated = truncateAPIField(row.RequestBody); truncated {
			row.Truncated = true
		}
		if row.ResponseBody, truncated = truncateAPIField(row.ResponseBody); truncated {
			row.Truncated = true
		}
		if row.RawRequest, truncated = truncateAPIField(row.RawRequest); truncated {
			row.Truncated = true
		}
		if row.RawResponse, truncated = truncateAPIField(row.RawResponse); truncated {
			row.Truncated = true
		}
	}
	var next int64
	if len(rows) == limit && len(rows) > 0 {
		next = rows[len(rows)-1].ID
	}
	writeJSON(w, http.StatusOK, map[string]any{"records": rows, "next_before": next})
}
