package validation

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Detection results arrive from systems we do not control. The connector layer
// is the only place untrusted text becomes a typed record.
const (
	MaxImportBytes   = 4 << 20
	MaxImportRecords = 10000
)

// Record is one observed detection outcome. LatencyMs is -1 when the source did
// not provide a latency; zero is a valid, measured latency.
type Record struct {
	Case      string
	Observed  bool
	AlertRef  string
	Severity  string
	LatencyMs float64
	Evidence  string
}

// RecordRejection identifies an input line that could not be imported.
type RecordRejection struct {
	Line   int    `json:"line"`
	Reason string `json:"reason"`
}

// ParseRecords reads csv, jsonl or syslog content. The format is explicit so an
// ambiguous feed cannot be silently interpreted using the wrong schema.
func ParseRecords(format string, content []byte) ([]Record, []RecordRejection, error) {
	if len(content) == 0 {
		return nil, nil, errors.New("import is empty")
	}
	if len(content) > MaxImportBytes {
		return nil, nil, fmt.Errorf("import exceeds %d bytes", MaxImportBytes)
	}
	if !utf8.Valid(content) {
		return nil, nil, errors.New("import is not valid UTF-8")
	}
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "csv":
		return parseCSV(content)
	case "jsonl":
		return parseJSONL(content)
	case "syslog":
		return parseSyslog(content)
	default:
		return nil, nil, fmt.Errorf("unknown import format %q (csv, jsonl, syslog)", format)
	}
}

func parseCSV(content []byte) ([]Record, []RecordRejection, error) {
	r := csv.NewReader(bytes.NewReader(content))
	r.FieldsPerRecord = -1
	header, err := r.Read()
	if err == io.EOF {
		return nil, nil, errors.New("csv has no header")
	}
	if err != nil {
		return nil, nil, fmt.Errorf("csv header: %w", err)
	}
	index := map[string]int{}
	for i, name := range header {
		index[strings.ToLower(strings.TrimSpace(name))] = i
	}
	if _, ok := index["case"]; !ok {
		return nil, nil, errors.New(`csv needs a "case" column`)
	}
	if _, ok := index["observed"]; !ok {
		return nil, nil, errors.New(`csv needs an "observed" column`)
	}
	records := []Record{}
	rejected := []RecordRejection{}
	for line := 2; ; line++ {
		row, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			rejected = append(rejected, RecordRejection{Line: line, Reason: err.Error()})
			continue
		}
		rec, reason := recordFromFields(func(name string) string {
			i, ok := index[name]
			if !ok || i >= len(row) {
				return ""
			}
			return row[i]
		})
		if reason != "" {
			rejected = append(rejected, RecordRejection{Line: line, Reason: reason})
			continue
		}
		records = append(records, rec)
		if len(records) > MaxImportRecords {
			return nil, nil, fmt.Errorf("import exceeds %d records", MaxImportRecords)
		}
	}
	return records, rejected, nil
}

func parseJSONL(content []byte) ([]Record, []RecordRejection, error) {
	records := []Record{}
	rejected := []RecordRejection{}
	for i, raw := range strings.Split(string(content), "\n") {
		line := i + 1
		if strings.TrimSpace(raw) == "" {
			continue
		}
		decoder := json.NewDecoder(strings.NewReader(raw))
		decoder.UseNumber()
		var obj map[string]any
		if err := decoder.Decode(&obj); err != nil {
			rejected = append(rejected, RecordRejection{Line: line, Reason: "invalid JSON: " + err.Error()})
			continue
		}
		if err := decoder.Decode(new(any)); err != io.EOF {
			rejected = append(rejected, RecordRejection{Line: line, Reason: "invalid JSON: multiple values on one line"})
			continue
		}
		rec, reason := recordFromJSON(obj)
		if reason != "" {
			rejected = append(rejected, RecordRejection{Line: line, Reason: reason})
			continue
		}
		records = append(records, rec)
		if len(records) > MaxImportRecords {
			return nil, nil, fmt.Errorf("import exceeds %d records", MaxImportRecords)
		}
	}
	return records, rejected, nil
}

// parseSyslog accepts RFC5424 and RFC3164 lines. Case attribution must be
// explicit in structured data or key=value fields, never guessed from prose.
func parseSyslog(content []byte) ([]Record, []RecordRejection, error) {
	records := []Record{}
	rejected := []RecordRejection{}
	for i, raw := range strings.Split(string(content), "\n") {
		line := i + 1
		text := strings.TrimSpace(raw)
		if text == "" {
			continue
		}
		fields, err := syslogFields(text)
		if err != nil {
			rejected = append(rejected, RecordRejection{Line: line, Reason: err.Error()})
			continue
		}
		rec, reason := recordFromFields(func(name string) string { return fields[name] })
		if reason != "" {
			rejected = append(rejected, RecordRejection{Line: line, Reason: reason})
			continue
		}
		records = append(records, rec)
		if len(records) > MaxImportRecords {
			return nil, nil, fmt.Errorf("import exceeds %d records", MaxImportRecords)
		}
	}
	return records, rejected, nil
}

func syslogFields(line string) (map[string]string, error) {
	rest := line
	if !strings.HasPrefix(rest, "<") {
		return nil, errors.New("line is not syslog (no priority)")
	}
	end := strings.IndexByte(rest, '>')
	if end < 0 {
		return nil, errors.New("syslog priority is not closed")
	}
	if _, err := strconv.Atoi(rest[1:end]); err != nil {
		return nil, errors.New("syslog priority is not a number")
	}
	rest = rest[end+1:]
	// RFC5424: VERSION SP TIMESTAMP SP HOST SP APP SP PROCID SP MSGID SP SD [SP MSG]
	if strings.HasPrefix(rest, "1 ") {
		parts := strings.SplitN(rest, " ", 7)
		if len(parts) < 7 {
			return nil, errors.New("RFC5424 header is truncated")
		}
		rest = parts[6]
	}
	fields := map[string]string{}
	parseKeyValues(rest, fields)
	if len(fields) == 0 {
		return nil, errors.New("no key=value fields in syslog record")
	}
	return fields, nil
}

// parseKeyValues handles quoted and bare values, including escaped quotes and
// bracketed RFC5424 structured data.
func parseKeyValues(text string, out map[string]string) {
	for i := 0; i < len(text); i++ {
		start := i
		for i < len(text) && isKeyByte(text[i]) {
			i++
		}
		if i == start || i >= len(text) || text[i] != '=' {
			continue
		}
		key := strings.ToLower(text[start:i])
		i++
		if i >= len(text) {
			return
		}
		if text[i] == '"' {
			i++
			var b strings.Builder
			closed := false
			for i < len(text) {
				if text[i] == '\\' && i+1 < len(text) {
					i++
					b.WriteByte(text[i])
					i++
					continue
				}
				if text[i] == '"' {
					closed = true
					break
				}
				b.WriteByte(text[i])
				i++
			}
			if !closed {
				continue
			}
			if _, exists := out[key]; !exists {
				out[key] = b.String()
			}
			continue
		}
		valueStart := i
		for i < len(text) && text[i] != ' ' && text[i] != ']' && text[i] != ',' {
			i++
		}
		if _, exists := out[key]; !exists {
			out[key] = text[valueStart:i]
		}
	}
}

func isKeyByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.'
}

func recordFromJSON(obj map[string]any) (Record, string) {
	str := func(key string) string {
		v, _ := obj[key].(string)
		return strings.TrimSpace(v)
	}
	observed := ""
	switch v := obj["observed"].(type) {
	case bool:
		observed = strconv.FormatBool(v)
	case string:
		observed = strings.TrimSpace(v)
	case nil:
	default:
		return Record{}, `"observed" must be a boolean`
	}
	latency := ""
	switch n := obj["latency_ms"].(type) {
	case json.Number:
		latency = n.String()
	case string:
		latency = strings.TrimSpace(n)
	case nil:
	default:
		return Record{}, `"latency_ms" must be a number`
	}
	return recordFromFields(func(name string) string {
		switch name {
		case "observed":
			return observed
		case "latency_ms":
			return latency
		default:
			return str(name)
		}
	})
}

func recordFromFields(get func(string) string) (Record, string) {
	name := strings.TrimSpace(get("case"))
	if name == "" {
		return Record{}, `missing "case"`
	}
	rawObserved := strings.TrimSpace(get("observed"))
	if rawObserved == "" {
		return Record{}, `missing "observed"`
	}
	observed, err := strconv.ParseBool(rawObserved)
	if err != nil {
		return Record{}, `"observed" must be true or false`
	}
	rec := Record{
		Case:      name,
		Observed:  observed,
		AlertRef:  strings.TrimSpace(get("alert_ref")),
		Severity:  strings.TrimSpace(get("severity")),
		Evidence:  strings.TrimSpace(get("evidence")),
		LatencyMs: -1,
	}
	if rawLatency := strings.TrimSpace(get("latency_ms")); rawLatency != "" {
		latency, err := strconv.ParseFloat(rawLatency, 64)
		if err != nil || math.IsNaN(latency) || math.IsInf(latency, 0) || latency < 0 {
			return Record{}, `"latency_ms" must be a finite non-negative number`
		}
		rec.LatencyMs = latency
	}
	return rec, ""
}
