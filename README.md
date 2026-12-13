# flinkk-mail for Go

Dependency-free client for the [Flinkk Mail](https://mail.flinkk.io) email API. Go 1.21+.

```go
import flinkkmail "github.com/increscotech/flinkk-mail-go"

client := flinkkmail.New("") // reads FLINKK_API_KEY

// Send now
sent, err := client.Emails.Send(ctx, &flinkkmail.SendEmail{
	From:    "Acme <hi@acme.com>",
	To:      []string{"ana@example.com"},
	Subject: "Welcome",
	HTML:    "<p>Hi Ana</p>",
}, &flinkkmail.SendOptions{IdempotencyKey: "signup-42"})

// Send later (RFC 3339, or "in 2 hours")
scheduled, err := client.Emails.Send(ctx, &flinkkmail.SendEmail{
	From: "Acme <hi@acme.com>", To: []string{"ana@example.com"},
	Template: "welcome", Variables: map[string]any{"name": "Ana"},
	ScheduledAt: flinkkmail.At(time.Now().Add(24 * time.Hour)),
}, nil)
client.Emails.Cancel(ctx, scheduled.ID)

// Is my domain set up right?
health, err := client.Domains.Health(ctx, domainID)
fmt.Println(health.Grade, health.Score)

// Webhooks
ok := flinkkmail.VerifyWebhook(rawBody, r.Header.Get("Flinkk-Signature"), secret, 0, time.Now())
```

Covers emails (send, schedule, batch, get, list, reschedule, cancel), templates, webhooks and domains
(list, records, health check). Errors are `*flinkkmail.Error` with `Status`, `Code` and `RetryAfter`. Reads and
sends with an idempotency key are retried on 429 and 5xx; other sends never are, so they cannot duplicate.

Agent streaming: `client.AgentMail.Listen(ctx, &flinkkmail.ListenOptions{Events: []string{"thread.new_message"}}, func(e flinkkmail.StreamEvent) error { ... })`
blocks until `ctx` is cancelled, reconnecting with `Last-Event-ID`, backing off after errors and skipping duplicates. Use an agent key.

**Install:** `go get github.com/increscotech/flinkk-mail-go@latest`. That public repository is the published copy of this folder.
