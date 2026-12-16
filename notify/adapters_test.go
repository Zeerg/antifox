package notify

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
)

func testMessage() Message {
	return Message{Items: []Item{{
		FindingID: 42, Name: `Login "SQL injection" <probe>`, VulnClass: "SQL injection",
		Severity: "high", Summary: "id parameter is injectable", Assets: []string{"api.example.com"},
		DetailURL: "https://antifox.example.com/findings/42",
	}}, HomeURL: "https://antifox.example.com"}
}

func jsonReceiver(t *testing.T, response string, check func(*http.Request, []byte)) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		check(r, body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(response))
	}))
}

func TestDingTalkAdapterSignsAndRendersActionCard(t *testing.T) {
	t.Setenv(AllowLocalTargetsEnv, "1")
	var query url.Values
	receiver := jsonReceiver(t, `{"errcode":0}`, func(r *http.Request, body []byte) {
		query = r.URL.Query()
		var payload map[string]any
		if err := json.Unmarshal(body, &payload); err != nil {
			t.Fatalf("invalid DingTalk JSON: %v", err)
		}
		if payload["msgtype"] != "actionCard" {
			t.Fatalf("message type = %v, want actionCard", payload["msgtype"])
		}
		card := payload["actionCard"].(map[string]any)
		if card["singleURL"] != testMessage().Items[0].DetailURL {
			t.Fatalf("detail URL = %v", card["singleURL"])
		}
	})
	defer receiver.Close()
	channel := dingTalkChannel{}
	kept, err := channel.Send(context.Background(), map[string]any{
		"webhook": receiver.URL + "/robot/send?access_token=token", "secret": "signing-secret",
	}, testMessage())
	if err != nil || kept != 1 {
		t.Fatalf("DingTalk send kept=%d err=%v", kept, err)
	}
	if query.Get("timestamp") == "" || query.Get("sign") == "" {
		t.Fatalf("missing signature query: %v", query)
	}
	if query.Get("access_token") != "token" {
		t.Fatalf("original query was lost: %v", query)
	}
}

func TestDingTalkBusinessErrorIsPermanent(t *testing.T) {
	t.Setenv(AllowLocalTargetsEnv, "1")
	receiver := jsonReceiver(t, `{"errcode":310000,"errmsg":"keyword mismatch"}`, func(*http.Request, []byte) {})
	defer receiver.Close()
	kept, err := (dingTalkChannel{}).Send(context.Background(), map[string]any{"webhook": receiver.URL}, testMessage())
	if kept != 0 || !IsPermanent(err) || !strings.Contains(err.Error(), "310000") {
		t.Fatalf("kept=%d permanent=%v err=%v", kept, IsPermanent(err), err)
	}
}

func TestFeishuAdapterUsesCardAndDistinctSignature(t *testing.T) {
	t.Setenv(AllowLocalTargetsEnv, "1")
	receiver := jsonReceiver(t, `{"code":0,"msg":"ok"}`, func(r *http.Request, body []byte) {
		var payload map[string]any
		if err := json.Unmarshal(body, &payload); err != nil {
			t.Fatal(err)
		}
		if payload["msg_type"] != "interactive" || payload["timestamp"] == "" || payload["sign"] == "" {
			t.Fatalf("unexpected Feishu payload: %v", payload)
		}
		card := payload["card"].(map[string]any)
		header := card["header"].(map[string]any)
		if header["template"] != "orange" {
			t.Fatalf("high severity color = %v", header["template"])
		}
	})
	defer receiver.Close()
	kept, err := (feishuChannel{}).Send(context.Background(), map[string]any{
		"webhook": receiver.URL + "/hook/id", "secret": "signing-secret",
	}, testMessage())
	if err != nil || kept != 1 {
		t.Fatalf("Feishu send kept=%d err=%v", kept, err)
	}
	if feishuSign("1700000000000", "same") == "" {
		t.Fatal("Feishu signature is empty")
	}
}

func TestWeComAdapterPacksWithinByteLimit(t *testing.T) {
	t.Setenv(AllowLocalTargetsEnv, "1")
	receiver := jsonReceiver(t, `{"errcode":0}`, func(r *http.Request, body []byte) {
		var payload map[string]any
		if err := json.Unmarshal(body, &payload); err != nil {
			t.Fatal(err)
		}
		text := payload["markdown"].(map[string]any)["content"].(string)
		if len(text) > weComMarkdownLimit || !utf8Valid(text) {
			t.Fatalf("invalid WeCom markdown length=%d valid=%v", len(text), utf8Valid(text))
		}
	})
	defer receiver.Close()
	message := Message{Batch: true, WindowMinutes: 30}
	for i := 0; i < 100; i++ {
		message.Items = append(message.Items, Item{Name: strings.Repeat("finding-", 20) + strconv.Itoa(i), Severity: "medium", Summary: strings.Repeat("🙂", 50)})
	}
	kept, err := (weComChannel{}).Send(context.Background(), map[string]any{"webhook": receiver.URL + "?key=secret"}, message)
	if err != nil || kept <= 0 || kept >= len(message.Items) {
		t.Fatalf("WeCom kept=%d err=%v", kept, err)
	}
}

func utf8Valid(s string) bool { return strings.ToValidUTF8(s, "invalid") == s }

func TestTelegramAdapterEscapesHTMLAndHandlesBusinessResult(t *testing.T) {
	t.Setenv(AllowLocalTargetsEnv, "1")
	receiver := jsonReceiver(t, `{"ok":true,"result":{}}`, func(r *http.Request, body []byte) {
		var payload map[string]any
		if err := json.Unmarshal(body, &payload); err != nil {
			t.Fatal(err)
		}
		if payload["parse_mode"] != "HTML" {
			t.Fatalf("parse mode = %v", payload["parse_mode"])
		}
		text := payload["text"].(string)
		if strings.Contains(text, "<probe>") || !strings.Contains(text, "&lt;probe&gt;") {
			t.Fatalf("Telegram HTML was not escaped: %q", text)
		}
	})
	defer receiver.Close()
	channel := telegramChannel{}
	kept, err := channel.Send(context.Background(), map[string]any{
		"bot_token": "token", "chat_id": "123", "base_url": receiver.URL,
	}, testMessage())
	if err != nil || kept != 1 {
		t.Fatalf("Telegram send kept=%d err=%v", kept, err)
	}
}

func TestTelegramBusinessErrorClassification(t *testing.T) {
	t.Setenv(AllowLocalTargetsEnv, "1")
	for _, tc := range []struct {
		code      int
		permanent bool
	}{{429, false}, {403, true}} {
		receiver := jsonReceiver(t, fmt.Sprintf(`{"ok":false,"error_code":%d,"description":"denied"}`, tc.code), func(*http.Request, []byte) {})
		_, err := (telegramChannel{}).Send(context.Background(), map[string]any{"bot_token": "token", "chat_id": "1", "base_url": receiver.URL}, testMessage())
		receiver.Close()
		if IsPermanent(err) != tc.permanent {
			t.Fatalf("Telegram %d permanent=%v err=%v", tc.code, IsPermanent(err), err)
		}
	}
}

func TestWebhookAdapterTemplateHeadersAndDefaultJSON(t *testing.T) {
	t.Setenv(AllowLocalTargetsEnv, "1")
	receiver := jsonReceiver(t, `{"ok":true}`, func(r *http.Request, body []byte) {
		if r.Header.Get("Authorization") != "Bearer secret" {
			t.Fatalf("authorization header = %q", r.Header.Get("Authorization"))
		}
		var payload map[string]any
		if err := json.Unmarshal(body, &payload); err != nil {
			t.Fatalf("webhook template produced invalid JSON: %v (%s)", err, body)
		}
		if payload["first"] != testMessage().Items[0].Name || payload["count"] != float64(1) {
			t.Fatalf("unexpected webhook body: %v", payload)
		}
	})
	defer receiver.Close()
	kept, err := (webhookChannel{}).Send(context.Background(), map[string]any{
		"url": receiver.URL, "method": "POST", "headers": map[string]any{"Authorization": "Bearer secret"},
		"body_template": `{"count":{{.Count}},"first":{{json (index .Items 0).Name}}}`,
	}, testMessage())
	if err != nil || kept != 1 {
		t.Fatalf("webhook send kept=%d err=%v", kept, err)
	}
	body, err := renderWebhookBody("", testMessage())
	if err != nil || !json.Valid([]byte(body)) {
		t.Fatalf("default webhook template invalid: %v (%s)", err, body)
	}
}

func TestWebhookRejectsNonJSONTemplateResult(t *testing.T) {
	_, err := (webhookChannel{}).Send(context.Background(), map[string]any{
		"url": "https://example.com", "body_template": `{{.Title}}`,
	}, testMessage())
	if !IsPermanent(err) {
		t.Fatalf("non-JSON template error = %v, want permanent", err)
	}
}

func TestEmailMessageAndSMTPClassification(t *testing.T) {
	raw, err := buildEmailMessage("sender@example.com", []string{"one@example.com", "two@example.com"}, testMessage())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(raw, "To: one@example.com, two@example.com") || !strings.Contains(raw, "Content-Transfer-Encoding: base64") {
		t.Fatalf("email headers are incomplete:\n%s", raw)
	}
	parts := strings.SplitN(raw, "\r\n\r\n", 2)
	if len(parts) != 2 {
		t.Fatal("email body separator missing")
	}
	if _, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(parts[1], "\r\n", "")); err != nil {
		t.Fatalf("email body is not base64: %v", err)
	}
	if !IsPermanent(smtpStageError("recipient", fmt.Errorf("550 user unknown"))) {
		t.Fatal("SMTP 5xx must be permanent")
	}
	if IsPermanent(smtpStageError("recipient", fmt.Errorf("450 greylisted"))) {
		t.Fatal("SMTP 4xx must be retryable")
	}
}

type smtpCapture struct {
	commands []string
	body     strings.Builder
	mu       sync.Mutex
}

func (c *smtpCapture) serve(t *testing.T, listener net.Listener) {
	conn, err := listener.Accept()
	if err != nil {
		return
	}
	defer conn.Close()
	reader := bufio.NewReader(conn)
	writer := bufio.NewWriter(conn)
	write := func(line string) {
		_, _ = writer.WriteString(line + "\r\n")
		_ = writer.Flush()
	}
	write("220 localhost ESMTP")
	inData := false
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		c.mu.Lock()
		if inData {
			if line == "." {
				inData = false
				write("250 queued")
			} else {
				c.body.WriteString(line + "\r\n")
			}
			c.mu.Unlock()
			continue
		}
		c.commands = append(c.commands, line)
		c.mu.Unlock()
		upper := strings.ToUpper(line)
		switch {
		case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
			write("250-localhost")
			write("250 OK")
		case strings.HasPrefix(upper, "MAIL FROM"), strings.HasPrefix(upper, "RCPT TO"):
			write("250 OK")
		case upper == "DATA":
			write("354 end with dot")
			c.mu.Lock()
			inData = true
			c.mu.Unlock()
		case upper == "QUIT":
			write("221 bye")
			return
		default:
			write("250 OK")
		}
	}
}

func TestEmailAdapterSendsThroughSMTP(t *testing.T) {
	t.Setenv(AllowLocalTargetsEnv, "1")
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	capture := &smtpCapture{}
	go capture.serve(t, listener)
	_, portText, _ := net.SplitHostPort(listener.Addr().String())
	port, _ := strconv.Atoi(portText)
	kept, err := (emailChannel{}).Send(context.Background(), map[string]any{
		"host": "127.0.0.1", "port": port, "from": "sender@example.com", "to": []any{"recipient@example.com"},
	}, testMessage())
	if err != nil || kept != 1 {
		t.Fatalf("SMTP send kept=%d err=%v", kept, err)
	}
	capture.mu.Lock()
	defer capture.mu.Unlock()
	joined := strings.Join(capture.commands, "\n")
	if !strings.Contains(joined, "MAIL FROM") || !strings.Contains(joined, "RCPT TO") || !strings.Contains(capture.body.String(), "MIME-Version: 1.0") {
		t.Fatalf("incomplete SMTP capture commands=%v body=%q", capture.commands, capture.body.String())
	}
}
