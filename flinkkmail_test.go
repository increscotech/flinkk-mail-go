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
	want := []string{
		"PATCH /api/v1/emails/s%201", "POST /api/v1/emails/s1/cancel", "GET /api/v1/emails/scheduled?status=scheduled",
		"GET /api/v1/emails/e1", "POST /api/v1/emails/batch", "GET /api/v1/domains", "GET /api/v1/domains/d1",
		"GET /api/v1/domains/d1/health", "GET /api/v1/templates", "POST /api/v1/templates/render", "POST /api/v1/webhooks",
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
