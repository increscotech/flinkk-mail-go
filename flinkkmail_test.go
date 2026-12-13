package flinkkmail

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type call struct {
	Method, Path, Query, Auth, Idem string
	Body                            map[string]any
}

func server(t *testing.T, handler func(w http.ResponseWriter, r *http.Request)) (*Client, *[]call) {
	var mu sync.Mutex
	calls := []call{}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(b, &body)
		mu.Lock()
		calls = append(calls, call{r.Method, r.URL.EscapedPath(), r.URL.RawQuery, r.Header.Get("Authorization"), r.Header.Get("Idempotency-Key"), body})
		mu.Unlock()
		handler(w, r)
	}))
	t.Cleanup(s.Close)
	c := New("k")
	c.BaseURL = s.URL
	return c, &calls
}

func okJSON(v string) func(http.ResponseWriter, *http.Request) {
	return func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte(v)) }
}

func TestSendAndSchedule(t *testing.T) {
	c, calls := server(t, okJSON(`{"id":"sch_1","status":"scheduled","scheduled_at":"2026-12-24T09:00:00.000Z"}`))
	at := time.Date(2026, 12, 24, 14, 30, 0, 0, time.FixedZone("IST", 19800))
	out, err := c.Emails.Send(context.Background(), &SendEmail{From: "a@x.test", To: []string{"b@x.test"}, Subject: "s", Text: "t", ScheduledAt: At(at)}, &SendOptions{IdempotencyKey: "abc"})
	if err != nil || out.ID != "sch_1" || out.Status != "scheduled" {
		t.Fatalf("send: %v %+v", err, out)
	}
	got := (*calls)[0]
	if got.Path != "/api/v1/emails" || got.Auth != "Bearer k" || got.Idem != "abc" || got.Body["scheduled_at"] != "2026-12-24T09:00:00Z" {
		t.Fatalf("request: %+v", got)
	}
	if _, ok := got.Body["cc"]; ok {
		t.Fatal("empty fields must be omitted")
	}
}

func TestPaths(t *testing.T) {
	c, calls := server(t, okJSON(`{}`))
	ctx := context.Background()
	c.Emails.Reschedule(ctx, "s 1", "in 2 hours")
	c.Emails.Cancel(ctx, "s1")
	c.Emails.ListScheduled(ctx, "scheduled")
	c.Emails.Get(ctx, "e1")
	c.Emails.Batch(ctx, []SendEmail{{From: "a@x.test", To: []string{"b@x.test"}, Subject: "s", Text: "t"}})
	c.Domains.List(ctx)
	c.Domains.Get(ctx, "d1")
	c.Domains.Health(ctx, "d1")
	c.Templates.List(ctx)
	c.Templates.Render(ctx, "welcome", map[string]any{"name": "Ana"})
	c.Webhooks.Create(ctx, "https://h.test", []string{"email.delivered"})
	c.AgentInboxes.Create(ctx, &AgentInboxInput{Name: "Support"})
	c.AgentInboxes.List(ctx)
	c.AgentInboxes.Delete(ctx, "i 1")
	want := []string{
		"PATCH /api/v1/emails/s%201", "POST /api/v1/emails/s1/cancel", "GET /api/v1/emails/scheduled?status=scheduled",
		"GET /api/v1/emails/e1", "POST /api/v1/emails/batch", "GET /api/v1/domains", "GET /api/v1/domains/d1",
		"GET /api/v1/domains/d1/health", "GET /api/v1/templates", "POST /api/v1/templates/render", "POST /api/v1/webhooks",
		"POST /api/v1/agent-inboxes", "GET /api/v1/agent-inboxes", "DELETE /api/v1/agent-inboxes/i%201",
	}
	for i, w := range want {
		got := (*calls)[i].Method + " " + (*calls)[i].Path
		if (*calls)[i].Query != "" {
			got += "?" + (*calls)[i].Query
		}
		if got != w {
			t.Errorf("call %d: got %q want %q", i, got, w)
		}
	}
}

func TestErrorsAndRetries(t *testing.T) {
	n := 0
	c, calls := server(t, func(w http.ResponseWriter, r *http.Request) {
		n++
		if n == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(429)
			w.Write([]byte(`{"error":{"code":"rate_limited","message":"slow"}}`))
			return
		}
		w.WriteHeader(400)
		w.Write([]byte(`{"error":{"code":"invalid_request","message":"to: nope"}}`))
	})
	// Without an idempotency key a send is never retried.
	_, err := c.Emails.Send(context.Background(), &SendEmail{From: "a@x.test", To: []string{"b"}, Subject: "s", Text: "t"}, nil)
	var e *Error
	if !errors.As(err, &e) || e.Status != 429 || e.Code != "rate_limited" || len(*calls) != 1 {
		t.Fatalf("want one 429, got %v after %d calls", err, len(*calls))
	}
	// A read is retried, then surfaces the final error.
	_, err = c.Domains.List(context.Background())
	if !errors.As(err, &e) || e.Status != 400 || len(*calls) != 2 {
		t.Fatalf("got %v after %d calls", err, len(*calls))
	}
}

func TestMissingKey(t *testing.T) {
	t.Setenv("FLINKK_API_KEY", "")
	if _, err := New("").Domains.List(context.Background()); err == nil {
		t.Fatal("want an error without a key")
	}
}

func TestAgentSignupNeedsNoKey(t *testing.T) {
	t.Setenv("FLINKK_API_KEY", "")
	_, calls := server(t, okJSON(`{"status":"code_sent","address":"bot@agents.test"}`))
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Errorf("unexpected Authorization header")
		}
		w.Write([]byte(`{"address":"bot@agents.test"}`))
	}))
	defer s.Close()
	_ = calls
	c := New("")
	c.BaseURL = s.URL
	if _, err := c.AgentSignup.Start(context.Background(), "a@x.test"); err != nil {
		t.Fatal(err)
	}
	r, err := c.AgentSignup.Verify(context.Background(), &AgentSignupInput{Email: "a@x.test", Code: "123456"})
	if err != nil || r.Address != "bot@agents.test" {
		t.Fatalf("got %v %v", r, err)
	}
	if _, err := c.Domains.List(context.Background()); err == nil {
		t.Fatal("other endpoints still need a key")
	}
}

func TestVerifyWebhook(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	body := []byte(`{"type":"email.delivered"}`)
	sign := func(ts int64, secret string) string {
		m := hmac.New(sha256.New, []byte(secret))
		fmt.Fprintf(m, "%d.%s", ts, body)
		return fmt.Sprintf("t=%d,v1=%s", ts, hex.EncodeToString(m.Sum(nil)))
	}
	if !VerifyWebhook(body, sign(now.Unix(), "whsec"), "whsec", 0, now) {
		t.Fatal("valid signature rejected")
	}
	if VerifyWebhook(body, sign(now.Unix(), "other"), "whsec", 0, now) {
		t.Fatal("wrong secret accepted")
	}
	if VerifyWebhook(body, sign(now.Unix()-3600, "whsec"), "whsec", 0, now) {
		t.Fatal("old timestamp accepted")
	}
	if VerifyWebhook([]byte(`{}`), sign(now.Unix(), "whsec"), "whsec", 0, now) {
		t.Fatal("changed body accepted")
	}
}

func TestAgentMailPaths(t *testing.T) {
	c, calls := server(t, okJSON(`{"status":"scheduled"}`))
	ctx := context.Background()
	if _, err := c.AgentMail.Reply(ctx, "e1", &AgentReply{Text: "ok", ReplyAll: true, SendAt: "in 2 hours", Attachments: []AgentAttachment{{URL: "https://files.example.org/a.pdf"}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.AgentMail.Forward(ctx, "m 1", &AgentForward{To: []string{"f@x.test"}, IncludeAttachments: true}); err != nil {
		t.Fatal(err)
	}
	at := "in 1 hour"
	if _, err := c.AgentMail.ScheduleDraft(ctx, "d1", &at); err != nil {
		t.Fatal(err)
	}
	if _, err := c.AgentMail.ScheduleDraft(ctx, "d1", nil); err != nil {
		t.Fatal(err)
	}
	got := *calls
	if got[0].Path != "/api/v1/threads/e1/reply" || got[0].Body["reply_all"] != true || got[0].Body["send_at"] != "in 2 hours" {
		t.Fatalf("reply: %+v", got[0])
	}
	if att := got[0].Body["attachments"].([]any)[0].(map[string]any); att["url"] != "https://files.example.org/a.pdf" || att["content"] != nil {
		t.Fatalf("attachment: %+v", att)
	}
	if got[1].Path != "/api/v1/messages/m%201/forward" || got[1].Body["include_attachments"] != true {
		t.Fatalf("forward: %+v", got[1])
	}
	if got[2].Method != "PATCH" || got[2].Body["send_at"] != "in 1 hour" {
		t.Fatalf("schedule: %+v", got[2])
	}
	if v, ok := got[3].Body["send_at"]; !ok || v != nil {
		t.Fatalf("cancel must send send_at: null, got %+v", got[3].Body)
	}
}

func TestAgentMailCalendarPaths(t *testing.T) {
	c, calls := server(t, okJSON(`{"event":{}}`))
	ctx := context.Background()
	if _, err := c.AgentMail.CreateEvent(ctx, &CalendarEvent{InboxID: "i1", Summary: "Sync", Start: "2026-12-20T10:00:00", End: "2026-12-20T10:30:00", Timezone: "Asia/Kolkata", Attendees: []string{"a@x.test"}, Recurrence: "FREQ=WEEKLY;COUNT=4"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.AgentMail.ListEvents(ctx, &CalendarQuery{InboxID: "i1", From: "2026-12-01T00:00:00Z", IncludeCancelled: true, Limit: 20}); err != nil {
		t.Fatal(err)
	}
	title := "New title"
	if _, err := c.AgentMail.UpdateEvent(ctx, "ev 1", &CalendarEventPatch{Summary: &title, AddAttendees: []string{"b@x.test"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.AgentMail.CancelEvent(ctx, "ev 1"); err != nil {
		t.Fatal(err)
	}
	got := *calls
	if got[0].Method != "POST" || got[0].Path != "/api/v1/calendar/events" || got[0].Body["timezone"] != "Asia/Kolkata" || got[0].Body["recurrence"] != "FREQ=WEEKLY;COUNT=4" {
		t.Fatalf("create: %+v", got[0])
	}
	if got[1].Method != "GET" || !strings.Contains(got[1].Query, "include_cancelled=true") || !strings.Contains(got[1].Query, "inbox_id=i1") {
		t.Fatalf("list: %+v", got[1])
	}
	if got[2].Method != "PATCH" || got[2].Path != "/api/v1/calendar/events/ev%201" || got[2].Body["summary"] != "New title" || got[2].Body["start"] != nil {
		t.Fatalf("update: %+v", got[2])
	}
	if got[3].Method != "POST" || got[3].Path != "/api/v1/calendar/events/ev%201/cancel" {
		t.Fatalf("cancel: %+v", got[3])
	}
}
