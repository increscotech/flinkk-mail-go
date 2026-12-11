// Package flinkkmail is a dependency-free client for the Flinkk Mail email API
// (https://mail.flinkk.io/docs/api-reference): send now or on a schedule, batch,
// templates, the sent-email log, webhooks, domains with a deliverability check,
// and verification of Flinkk-Signature webhook headers.
//
//	client := flinkkmail.New("") // reads FLINKK_API_KEY
//	sent, err := client.Emails.Send(ctx, &flinkkmail.SendEmail{
//		From: "Acme <hi@acme.com>", To: []string{"ana@example.com"},
//		Subject: "Welcome", HTML: "<p>Hi Ana</p>",
//	}, nil)
package flinkkmail

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Version of this SDK, sent in the User-Agent header.
const Version = "0.4.0"

// DefaultBaseURL is the production API.
const DefaultBaseURL = "https://mail.flinkk.io"

// Error is returned for any non-2xx response.
type Error struct {
	Status     int
	Code       string
	Message    string
	RetryAfter time.Duration
}

func (e *Error) Error() string {
	return fmt.Sprintf("flinkk mail: %d %s: %s", e.Status, e.Code, e.Message)
}

// Client talks to the API with one domain API key.
type Client struct {
	apiKey     string
	BaseURL    string
	HTTPClient *http.Client
	// Retries for 429 and 5xx, only for requests that cannot cause a duplicate
	// (reads, and sends with an idempotency key). Default 2.
	Retries int

	Emails    *EmailsService
	Templates *TemplatesService
	Webhooks  *WebhooksService
	Domains   *DomainsService
}

// New returns a client. An empty apiKey reads FLINKK_API_KEY.
func New(apiKey string) *Client {
	if apiKey == "" {
		apiKey = os.Getenv("FLINKK_API_KEY")
	}
	c := &Client{apiKey: apiKey, BaseURL: DefaultBaseURL, HTTPClient: &http.Client{Timeout: 30 * time.Second}, Retries: 2}
	c.Emails = &EmailsService{c}
	c.Templates = &TemplatesService{c}
	c.Webhooks = &WebhooksService{c}
	c.Domains = &DomainsService{c}
	return c
}

func (c *Client) do(ctx context.Context, method, path string, query url.Values, body any, idempotencyKey string, out any) error {
	if c.apiKey == "" {
		return errors.New("flinkk mail: missing API key (pass it to New or set FLINKK_API_KEY)")
	}
	var payload []byte
	if body != nil {
		var err error
		if payload, err = json.Marshal(body); err != nil {
			return err
		}
	}
	u := strings.TrimRight(c.BaseURL, "/") + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	safe := method == http.MethodGet || idempotencyKey != ""
	for attempt := 0; ; attempt++ {
		var rd io.Reader
		if payload != nil {
			rd = bytes.NewReader(payload)
		}
		req, err := http.NewRequestWithContext(ctx, method, u, rd)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "flinkk-mail-go/"+Version)
		if idempotencyKey != "" {
			req.Header.Set("Idempotency-Key", idempotencyKey)
		}
		res, err := c.HTTPClient.Do(req)
		if err != nil {
			return err
		}
		data, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil {
			return err
		}
		if res.StatusCode < 300 {
			if out == nil || len(data) == 0 {
				return nil
			}
			return json.Unmarshal(data, out)
		}
		var retry time.Duration
		if s, err := strconv.Atoi(res.Header.Get("Retry-After")); err == nil {
			retry = time.Duration(s) * time.Second
		}
		if (res.StatusCode == 429 || res.StatusCode >= 500) && safe && attempt < c.Retries {
			wait := retry
			if wait == 0 {
				wait = time.Duration(math.Pow(2, float64(attempt))) * time.Second
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(wait):
			}
			continue
		}
		var e struct {
			Error struct{ Code, Message string } `json:"error"`
		}
		_ = json.Unmarshal(data, &e)
		if e.Error.Code == "" {
			e.Error.Code = "error"
			e.Error.Message = fmt.Sprintf("request failed (%d)", res.StatusCode)
		}
		return &Error{Status: res.StatusCode, Code: e.Error.Code, Message: e.Error.Message, RetryAfter: retry}
	}
}

// Attachment is base64 Content or a public https Path, not both.
type Attachment struct {
	Filename    string `json:"filename"`
	Content     string `json:"content,omitempty"`
	Path        string `json:"path,omitempty"`
	ContentType string `json:"content_type,omitempty"`
}

// SendEmail is the body of POST /api/v1/emails.
type SendEmail struct {
	From        string            `json:"from"`
	To          []string          `json:"to"`
	Cc          []string          `json:"cc,omitempty"`
	Bcc         []string          `json:"bcc,omitempty"`
	ReplyTo     []string          `json:"reply_to,omitempty"`
	Subject     string            `json:"subject,omitempty"`
	HTML        string            `json:"html,omitempty"`
	Text        string            `json:"text,omitempty"`
	Template    string            `json:"template,omitempty"`
	Variables   map[string]any    `json:"variables,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
	Unsubscribe bool              `json:"unsubscribe,omitempty"`
	Attachments []Attachment      `json:"attachments,omitempty"`
	// ScheduledAt sends later: an RFC 3339 time or "in 10 minutes" / "in 2 hours" / "in 3 days".
	// Use At(t) for a time.Time. Up to 30 days ahead.
	ScheduledAt string `json:"scheduled_at,omitempty"`
}

// At formats t for SendEmail.ScheduledAt.
func At(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// SendResult is the response to a send. Status is "scheduled" for a scheduled email.
type SendResult struct {
	ID          string `json:"id"`
	Status      string `json:"status,omitempty"`
	ScheduledAt string `json:"scheduled_at,omitempty"`
}

// SendOptions are per-request options.
type SendOptions struct {
	// IdempotencyKey makes retries safe: the same key and body never send twice within 24 hours.
	IdempotencyKey string
}

// ScheduledEmail is an email waiting to be sent (or one that was, with EmailID set).
type ScheduledEmail struct {
	ID          string   `json:"id"`
	Object      string   `json:"object"`
	Status      string   `json:"status"`
	ScheduledAt string   `json:"scheduled_at"`
	From        string   `json:"from,omitempty"`
	To          []string `json:"to,omitempty"`
	Subject     *string  `json:"subject,omitempty"`
	EmailID     *string  `json:"email_id"`
	Error       *string  `json:"error"`
	CreatedAt   string   `json:"created_at"`
}

// EmailsService covers /api/v1/emails.
type EmailsService struct{ c *Client }

// Send sends one email now, or schedules it when ScheduledAt is set.
func (s *EmailsService) Send(ctx context.Context, e *SendEmail, o *SendOptions) (*SendResult, error) {
	var out SendResult
	key := ""
	if o != nil {
		key = o.IdempotencyKey
	}
	return &out, s.c.do(ctx, http.MethodPost, "/api/v1/emails", nil, e, key, &out)
}

// Batch sends up to 100 emails in one request. Scheduling is not supported in a batch.
func (s *EmailsService) Batch(ctx context.Context, emails []SendEmail) ([]SendResult, error) {
	var out struct{ Data []SendResult }
	err := s.c.do(ctx, http.MethodPost, "/api/v1/emails/batch", nil, emails, "", &out)
	return out.Data, err
}

// Get returns a sent email with its event timeline, or a scheduled email, as raw JSON
// (check the "object" field: "scheduled_email" for scheduled ones).
func (s *EmailsService) Get(ctx context.Context, id string) (json.RawMessage, error) {
	var out json.RawMessage
	return out, s.c.do(ctx, http.MethodGet, "/api/v1/emails/"+url.PathEscape(id), nil, nil, "", &out)
}

// List searches the sent-email log. Query keys: status, to, from, q, since, until, opened, clicked, limit, cursor.
func (s *EmailsService) List(ctx context.Context, query url.Values) (json.RawMessage, error) {
	var out json.RawMessage
	return out, s.c.do(ctx, http.MethodGet, "/api/v1/emails", query, nil, "", &out)
}

// Stats returns counts per UTC day with totals and rates. query may hold since, until and domain.
func (s *EmailsService) Stats(ctx context.Context, query url.Values) (json.RawMessage, error) {
	var out json.RawMessage
	return out, s.c.do(ctx, http.MethodGet, "/api/v1/emails/stats", query, nil, "", &out)
}

// Reschedule moves a scheduled email that has not started sending.
func (s *EmailsService) Reschedule(ctx context.Context, id, scheduledAt string) (*ScheduledEmail, error) {
	var out ScheduledEmail
	return &out, s.c.do(ctx, http.MethodPatch, "/api/v1/emails/"+url.PathEscape(id), nil, map[string]string{"scheduled_at": scheduledAt}, "", &out)
}

// Cancel cancels a scheduled email that has not started sending.
func (s *EmailsService) Cancel(ctx context.Context, id string) (*ScheduledEmail, error) {
	var out ScheduledEmail
	return &out, s.c.do(ctx, http.MethodPost, "/api/v1/emails/"+url.PathEscape(id)+"/cancel", nil, struct{}{}, "", &out)
}

// ListScheduled lists scheduled emails, soonest first. status may be empty.
func (s *EmailsService) ListScheduled(ctx context.Context, status string) ([]ScheduledEmail, error) {
	q := url.Values{}
	if status != "" {
		q.Set("status", status)
	}
	var out struct{ Data []ScheduledEmail }
	err := s.c.do(ctx, http.MethodGet, "/api/v1/emails/scheduled", q, nil, "", &out)
	return out.Data, err
}

// Template is a built-in or custom template.
type Template struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	Kind        string  `json:"kind"`
	Description string  `json:"description,omitempty"`
	Subject     string  `json:"subject"`
	HTML        *string `json:"html"`
	Text        *string `json:"text"`
	Variables   []struct {
		Name     string `json:"name"`
		Required bool   `json:"required"`
	} `json:"variables"`
}

// TemplatesService covers /api/v1/templates.
type TemplatesService struct{ c *Client }

// List returns built-in and custom templates.
func (s *TemplatesService) List(ctx context.Context) ([]Template, error) {
	var out struct{ Data []Template }
	err := s.c.do(ctx, http.MethodGet, "/api/v1/templates", nil, nil, "", &out)
	return out.Data, err
}

// Get returns one template by id or name.
func (s *TemplatesService) Get(ctx context.Context, ref string) (*Template, error) {
	var out Template
	return &out, s.c.do(ctx, http.MethodGet, "/api/v1/templates/"+url.PathEscape(ref), nil, nil, "", &out)
}

// Create stores a custom template.
func (s *TemplatesService) Create(ctx context.Context, name, subject, html, text string) (*Template, error) {
	body := map[string]string{"name": name, "subject": subject}
	if html != "" {
		body["html"] = html
	}
	if text != "" {
		body["text"] = text
	}
	var out Template
	return &out, s.c.do(ctx, http.MethodPost, "/api/v1/templates", nil, body, "", &out)
}

// Delete removes a custom template.
func (s *TemplatesService) Delete(ctx context.Context, ref string) error {
	return s.c.do(ctx, http.MethodDelete, "/api/v1/templates/"+url.PathEscape(ref), nil, nil, "", nil)
}

// Rendered is a template filled with variables.
type Rendered struct {
	Subject string `json:"subject"`
	HTML    string `json:"html,omitempty"`
	Text    string `json:"text,omitempty"`
}

// Render fills a template without sending it.
func (s *TemplatesService) Render(ctx context.Context, template string, variables map[string]any) (*Rendered, error) {
	var out Rendered
	return &out, s.c.do(ctx, http.MethodPost, "/api/v1/templates/render", nil, map[string]any{"template": template, "variables": variables}, "", &out)
}

// Webhook is an endpoint that receives signed email events. Secret is only set on create.
type Webhook struct {
	ID        string   `json:"id"`
	URL       string   `json:"url"`
	Events    []string `json:"events"`
	Enabled   bool     `json:"enabled"`
	CreatedAt string   `json:"created_at"`
	Secret    string   `json:"secret,omitempty"`
}

// WebhooksService covers /api/v1/webhooks.
type WebhooksService struct{ c *Client }

// List returns the workspace's webhook endpoints.
func (s *WebhooksService) List(ctx context.Context) ([]Webhook, error) {
	var out struct{ Data []Webhook }
	err := s.c.do(ctx, http.MethodGet, "/api/v1/webhooks", nil, nil, "", &out)
	return out.Data, err
}

// Create adds an endpoint for the given events, e.g. "email.delivered", "email.bounced".
func (s *WebhooksService) Create(ctx context.Context, endpoint string, events []string) (*Webhook, error) {
	var out Webhook
	return &out, s.c.do(ctx, http.MethodPost, "/api/v1/webhooks", nil, map[string]any{"url": endpoint, "events": events}, "", &out)
}

// Delete removes an endpoint.
func (s *WebhooksService) Delete(ctx context.Context, id string) error {
	return s.c.do(ctx, http.MethodDelete, "/api/v1/webhooks/"+url.PathEscape(id), nil, nil, "", nil)
}

// Domain is a sending domain and its verification state.
type Domain struct {
	ID           string            `json:"id"`
	Name         string            `json:"name"`
	Status       string            `json:"status"`
	Region       *string           `json:"region"`
	CreatedAt    string            `json:"created_at"`
	Verification map[string]string `json:"verification"`
	Records      []DomainRecord    `json:"records,omitempty"`
}

// DomainRecord is a DNS record to publish.
type DomainRecord struct {
	Record string `json:"record,omitempty"`
	Type   string `json:"type"`
	Name   string `json:"name"`
	Value  string `json:"value"`
}

// DomainHealth is a live, graded check of a domain's DNS.
type DomainHealth struct {
	ID        string `json:"id"`
	Domain    string `json:"domain"`
	Score     int    `json:"score"`
	Grade     string `json:"grade"`
	CheckedAt string `json:"checked_at"`
	Checks    []struct {
		ID     string        `json:"id"`
		Title  string        `json:"title"`
		Status string        `json:"status"` // pass, warn or fail
		Detail string        `json:"detail"`
		Found  []string      `json:"found,omitempty"`
		Fix    *DomainRecord `json:"fix,omitempty"`
	} `json:"checks"`
}

// DomainsService covers /api/v1/domains (read-only).
type DomainsService struct{ c *Client }

// List returns the workspace's sending domains.
func (s *DomainsService) List(ctx context.Context) ([]Domain, error) {
	var out struct{ Data []Domain }
	err := s.c.do(ctx, http.MethodGet, "/api/v1/domains", nil, nil, "", &out)
	return out.Data, err
}

// Get returns a domain with the DNS records to publish.
func (s *DomainsService) Get(ctx context.Context, id string) (*Domain, error) {
	var out Domain
	return &out, s.c.do(ctx, http.MethodGet, "/api/v1/domains/"+url.PathEscape(id), nil, nil, "", &out)
}

// Health checks the domain's DKIM, SPF, DMARC and MX records in public DNS now.
func (s *DomainsService) Health(ctx context.Context, id string) (*DomainHealth, error) {
	var out DomainHealth
	return &out, s.c.do(ctx, http.MethodGet, "/api/v1/domains/"+url.PathEscape(id)+"/health", nil, nil, "", &out)
}

// VerifyWebhook checks a Flinkk-Signature header ("t=<unix>,v1=<hex hmac>") against the RAW
// request body and the endpoint's secret. tolerance 0 means 5 minutes.
func VerifyWebhook(rawBody []byte, header, secret string, tolerance time.Duration, now time.Time) bool {
	if header == "" || secret == "" {
		return false
	}
	if tolerance == 0 {
		tolerance = 5 * time.Minute
	}
	parts := map[string]string{}
	for _, p := range strings.Split(header, ",") {
		if k, v, ok := strings.Cut(strings.TrimSpace(p), "="); ok {
			parts[k] = v
		}
	}
	t, err := strconv.ParseInt(parts["t"], 10, 64)
	if err != nil || parts["v1"] == "" {
		return false
	}
	if d := now.Sub(time.Unix(t, 0)); d > tolerance || d < -tolerance {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	fmt.Fprintf(mac, "%d.%s", t, rawBody)
	want := hex.EncodeToString(mac.Sum(nil))
	return hmac.Equal([]byte(want), []byte(parts["v1"]))
}
