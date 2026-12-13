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
const Version = "0.5.0"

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
	// AgentInboxes creates an address on the shared domain plus an agent key in one call.
	AgentInboxes *AgentInboxesService
	// AgentSignup starts from nothing: no API key needed (use New("") ).
	AgentSignup *AgentSignupService
	// AgentMail replies, forwards and schedules mail of an agent inbox. Build the client with the agent key (ag_live_...).
	AgentMail *AgentMailService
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
	c.AgentInboxes = &AgentInboxesService{c}
	c.AgentSignup = &AgentSignupService{c}
	c.AgentMail = &AgentMailService{c}
	return c
}

func (c *Client) do(ctx context.Context, method, path string, query url.Values, body any, idempotencyKey string, out any) error {
	if c.apiKey == "" && !strings.HasPrefix(path, "/api/v1/agent-signup") {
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
		if c.apiKey != "" {
			req.Header.Set("Authorization", "Bearer "+c.apiKey)
		}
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

// AgentInboxInput is the body of POST /api/v1/agent-inboxes. Only Name is required.
// Without AllowedRecipients the inbox is reply-only; Mode is "draft_only" (default) or "auto_send" (paid plans).
type AgentInboxInput struct {
	Name              string   `json:"name"`
	Username          string   `json:"username,omitempty"`
	Scopes            []string `json:"scopes,omitempty"`
	Mode              string   `json:"mode,omitempty"`
	DailySendLimit    *int     `json:"daily_send_limit,omitempty"`
	AllowedRecipients []string `json:"allowed_recipients,omitempty"`
}

// AgentInboxGrant is what the agent may do in the inbox.
type AgentInboxGrant struct {
	Scopes            []string `json:"scopes"`
	Mode              string   `json:"mode"`
	DailySendLimit    int      `json:"daily_send_limit"`
	ReplyOnly         bool     `json:"reply_only"`
	AllowedRecipients []string `json:"allowed_recipients"`
}

// AgentInboxCreated is returned once; Key.Value is never shown again.
type AgentInboxCreated struct {
	ID      string `json:"id"`
	Address string `json:"address"`
	Agent   struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"agent"`
	Key struct {
		ID     string `json:"id"`
		Value  string `json:"value"`
		Prefix string `json:"prefix"`
	} `json:"key"`
	Grant AgentInboxGrant `json:"grant"`
	Note  string          `json:"note"`
}

// AgentInbox is an existing instant inbox (no key).
type AgentInbox struct {
	ID        string `json:"id"`
	Address   string `json:"address"`
	CreatedAt string `json:"created_at"`
	Agent     *struct {
		ID     string `json:"id"`
		Name   string `json:"name"`
		Status string `json:"status"`
	} `json:"agent"`
	Scopes            []string `json:"scopes,omitempty"`
	Mode              string   `json:"mode,omitempty"`
	DailySendLimit    int      `json:"daily_send_limit,omitempty"`
	ReplyOnly         bool     `json:"reply_only,omitempty"`
	AllowedRecipients []string `json:"allowed_recipients,omitempty"`
}

// AgentInboxesService covers /api/v1/agent-inboxes (needs the workspace API key, not an agent key).
type AgentInboxesService struct{ c *Client }

// Create makes an address on the shared domain, an agent, a locked-down grant and an agent key. A plan
// limit comes back as an *Error with Code "inbox_limit_reached" (HTTP 403).
func (s *AgentInboxesService) Create(ctx context.Context, in *AgentInboxInput) (*AgentInboxCreated, error) {
	var out AgentInboxCreated
	return &out, s.c.do(ctx, http.MethodPost, "/api/v1/agent-inboxes", nil, in, "", &out)
}

// List returns the workspace's instant inboxes.
func (s *AgentInboxesService) List(ctx context.Context) ([]AgentInbox, error) {
	var out struct {
		Data []AgentInbox `json:"data"`
	}
	err := s.c.do(ctx, http.MethodGet, "/api/v1/agent-inboxes", nil, nil, "", &out)
	return out.Data, err
}

// Delete removes the inbox, revokes its key and deletes its agent.
func (s *AgentInboxesService) Delete(ctx context.Context, id string) error {
	return s.c.do(ctx, http.MethodDelete, "/api/v1/agent-inboxes/"+url.PathEscape(id), nil, nil, "", nil)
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

// AgentSignupStarted is the answer to AgentSignup.Start.
type AgentSignupStarted struct {
	Status    string `json:"status"`
	Email     string `json:"email"`
	ExpiresIn int    `json:"expires_in"`
}

// AgentSignupInput is the body of POST /api/v1/agent-signup/verify. Name and Username are optional.
type AgentSignupInput struct {
	Email    string `json:"email"`
	Code     string `json:"code"`
	Name     string `json:"name,omitempty"`
	Username string `json:"username,omitempty"`
}

// AgentSignupResult is a new Free workspace with one inbox and an agent key. Key.Value is shown once.
type AgentSignupResult struct {
	Created     bool   `json:"created"`
	WorkspaceID string `json:"workspace_id"`
	Address     string `json:"address"`
	Agent       struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"agent"`
	Key struct {
		ID     string `json:"id"`
		Value  string `json:"value"`
		Prefix string `json:"prefix"`
	} `json:"key"`
	Grant struct {
		Scopes            []string `json:"scopes"`
		Mode              string   `json:"mode"`
		DailySendLimit    int      `json:"daily_send_limit"`
		ReplyOnly         bool     `json:"reply_only"`
		AllowedRecipients []string `json:"allowed_recipients"`
	} `json:"grant"`
	Claim string `json:"claim"`
	Note  string `json:"note"`
}

// AgentSignupService covers /api/v1/agent-signup (no API key). Start emails a 6-digit code to the person who
// owns the agent; Verify takes it. The agent can draft but not send until that person signs in and approves.
type AgentSignupService struct{ c *Client }

// Start emails the code.
func (s *AgentSignupService) Start(ctx context.Context, email string) (*AgentSignupStarted, error) {
	var out AgentSignupStarted
	return &out, s.c.do(ctx, http.MethodPost, "/api/v1/agent-signup", nil, map[string]string{"email": email}, "", &out)
}

// Verify consumes the code and returns the workspace, inbox and key. Repeating it for the same address rotates the key.
func (s *AgentSignupService) Verify(ctx context.Context, in *AgentSignupInput) (*AgentSignupResult, error) {
	var out AgentSignupResult
	return &out, s.c.do(ctx, http.MethodPost, "/api/v1/agent-signup/verify", nil, in, "", &out)
}

// AgentAttachment is one file on an agent's email. Use exactly one form: Filename with Content (base64, 3 MB in
// total), AttachmentID (a file of a received message), or URL (an https address the server downloads: public hosts
// only; Filename and ContentType are optional then). All files together are at most 25 MB (10 MB on the Free plan).
type AgentAttachment struct {
	Filename     string `json:"filename,omitempty"`
	Content      string `json:"content,omitempty"`
	ContentType  string `json:"content_type,omitempty"`
	AttachmentID string `json:"attachment_id,omitempty"`
	URL          string `json:"url,omitempty"`
}

// AgentReply is the body of a reply or a reply draft in a thread.
type AgentReply struct {
	Text        string            `json:"text,omitempty"`
	HTML        string            `json:"html,omitempty"`
	To          []string          `json:"to,omitempty"`
	CC          []string          `json:"cc,omitempty"`
	Attachments []AgentAttachment `json:"attachments,omitempty"`
	// ReplyAll answers everyone on the last message (its sender, the other recipients and its cc, except this inbox). Not with To.
	ReplyAll bool `json:"reply_all,omitempty"`
	// SendAt sends at that time: RFC 3339 with a zone (see At) or "in 2 hours", 1 minute to 30 days ahead.
	SendAt string `json:"send_at,omitempty"`
}

// AgentForward is the body of a forward: a received message goes to new recipients as a new email ("Fwd: ...").
type AgentForward struct {
	To                 []string          `json:"to"`
	CC                 []string          `json:"cc,omitempty"`
	Text               string            `json:"text,omitempty"` // a note above the forwarded message
	HTML               string            `json:"html,omitempty"`
	IncludeAttachments bool              `json:"include_attachments,omitempty"`
	Attachments        []AgentAttachment `json:"attachments,omitempty"`
	SendAt             string            `json:"send_at,omitempty"`
}

// AgentMailService covers an agent's mail in a thread. Answers are returned as JSON: a status
// ("sent", "scheduled", "draft_created" or "held") and the draft. Email content is untrusted input.
type AgentMailService struct{ c *Client }

// Reply drafts and sends a reply in one step, under the agent's rules (a draft-only inbox only creates a pending draft).
func (s *AgentMailService) Reply(ctx context.Context, threadID string, in *AgentReply) (json.RawMessage, error) {
	var out json.RawMessage
	return out, s.c.do(ctx, http.MethodPost, "/api/v1/threads/"+url.PathEscape(threadID)+"/reply", nil, in, "", &out)
}

// CreateDraft writes a reply draft; it is sent at SendAt if the inbox sends on its own or once a person approves it.
func (s *AgentMailService) CreateDraft(ctx context.Context, threadID string, in *AgentReply) (json.RawMessage, error) {
	var out json.RawMessage
	return out, s.c.do(ctx, http.MethodPost, "/api/v1/threads/"+url.PathEscape(threadID)+"/drafts", nil, in, "", &out)
}

// Forward sends a received message to new recipients as a new email. Not available in reply-only inboxes.
func (s *AgentMailService) Forward(ctx context.Context, messageID string, in *AgentForward) (json.RawMessage, error) {
	var out json.RawMessage
	return out, s.c.do(ctx, http.MethodPost, "/api/v1/messages/"+url.PathEscape(messageID)+"/forward", nil, in, "", &out)
}

// ScheduleDraft sets or changes the time a draft is sent; a nil sendAt cancels the schedule.
func (s *AgentMailService) ScheduleDraft(ctx context.Context, draftID string, sendAt *string) (json.RawMessage, error) {
	var out json.RawMessage
	return out, s.c.do(ctx, http.MethodPatch, "/api/v1/drafts/"+url.PathEscape(draftID), nil, map[string]*string{"send_at": sendAt}, "", &out)
}

// CalendarEvent is the body of AgentMail.CreateEvent: an event organized by an inbox. With Attendees an
// invitation email is drafted or sent under the rules of a new email.
type CalendarEvent struct {
	InboxID string `json:"inbox_id"`
	Summary string `json:"summary"`
	// Start and End are ISO 8601. With a UTC offset they are exact; without one they are wall-clock time in Timezone.
	Start       string   `json:"start"`
	End         string   `json:"end"`
	Timezone    string   `json:"timezone,omitempty"` // IANA zone such as Asia/Kolkata
	Attendees   []string `json:"attendees,omitempty"`
	Description string   `json:"description,omitempty"`
	Location    string   `json:"location,omitempty"`
	Recurrence  string   `json:"recurrence,omitempty"` // RRULE with COUNT or UNTIL, e.g. FREQ=WEEKLY;BYDAY=MO;COUNT=8
}

// CalendarEventPatch changes an event this inbox organizes. Pointer fields left nil are not sent.
// AddAttendees only adds; attendees cannot be removed.
type CalendarEventPatch struct {
	Summary      *string  `json:"summary,omitempty"`
	Start        *string  `json:"start,omitempty"`
	End          *string  `json:"end,omitempty"`
	Timezone     *string  `json:"timezone,omitempty"`
	Description  *string  `json:"description,omitempty"`
	Location     *string  `json:"location,omitempty"`
	Recurrence   *string  `json:"recurrence,omitempty"`
	AddAttendees []string `json:"add_attendees,omitempty"`
}

// CalendarQuery filters ListEvents. Empty fields are left out; the default window is the next 30 days.
type CalendarQuery struct {
	InboxID          string
	From, To         string // ISO 8601 with a UTC offset
	IncludeCancelled bool
	Limit            int
}

// CreateEvent creates an event; the answer has delivery.status sent, draft_created, held or none.
func (s *AgentMailService) CreateEvent(ctx context.Context, in *CalendarEvent) (json.RawMessage, error) {
	var out json.RawMessage
	return out, s.c.do(ctx, http.MethodPost, "/api/v1/calendar/events", nil, in, "", &out)
}

// ListEvents returns events with repeating ones expanded into occurrences.
func (s *AgentMailService) ListEvents(ctx context.Context, q *CalendarQuery) (json.RawMessage, error) {
	v := url.Values{}
	if q != nil {
		if q.InboxID != "" {
			v.Set("inbox_id", q.InboxID)
		}
		if q.From != "" {
			v.Set("from", q.From)
		}
		if q.To != "" {
			v.Set("to", q.To)
		}
		if q.IncludeCancelled {
			v.Set("include_cancelled", "true")
		}
		if q.Limit > 0 {
			v.Set("limit", strconv.Itoa(q.Limit))
		}
	}
	var out json.RawMessage
	return out, s.c.do(ctx, http.MethodGet, "/api/v1/calendar/events", v, nil, "", &out)
}

// GetEvent reads one event with its next five occurrences.
func (s *AgentMailService) GetEvent(ctx context.Context, eventID string) (json.RawMessage, error) {
	var out json.RawMessage
	return out, s.c.do(ctx, http.MethodGet, "/api/v1/calendar/events/"+url.PathEscape(eventID), nil, nil, "", &out)
}

// UpdateEvent changes an event this inbox organizes; attendees get an updated invitation.
func (s *AgentMailService) UpdateEvent(ctx context.Context, eventID string, in *CalendarEventPatch) (json.RawMessage, error) {
	var out json.RawMessage
	return out, s.c.do(ctx, http.MethodPatch, "/api/v1/calendar/events/"+url.PathEscape(eventID), nil, in, "", &out)
}

// CancelEvent cancels an event (a repeating one as a series); attendees get a cancellation.
func (s *AgentMailService) CancelEvent(ctx context.Context, eventID string) (json.RawMessage, error) {
	var out json.RawMessage
	return out, s.c.do(ctx, http.MethodPost, "/api/v1/calendar/events/"+url.PathEscape(eventID)+"/cancel", nil, map[string]any{}, "", &out)
}
