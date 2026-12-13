package flinkkmail

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// StreamEvent is one event of the agent stream (GET /api/v1/stream). The payload holds ids only, never message bodies.
type StreamEvent struct {
	// Type is thread.new_message, thread.updated, draft.pending_approval, draft.approved, draft.sent or draft.rejected.
	Type string
	// ID is the resume cursor of this event. Several events of one poll share it.
	ID   string
	Data StreamEventData
}

// StreamEventData is the payload of a StreamEvent. Fields that do not apply to the event type are empty.
type StreamEventData struct {
	ThreadID  string `json:"threadId"`
	MessageID string `json:"messageId"`
	DraftID   string `json:"draftId"`
	InboxID   string `json:"inboxId"`
	UpdatedAt string `json:"updatedAt"`
}

// ListenOptions configures AgentMail.Listen. The zero value listens to every event from now on.
type ListenOptions struct {
	// Events limits delivery to these types. Empty means all.
	Events []string
	// Since resumes from a cursor: an event ID, the value of a previous run, or a changes cursor.
	Since string
	// CatchUp first replays what changed since Since through GET /api/v1/changes. Needs Since.
	CatchUp bool
	// OnError is called for errors that were handled (a dropped connection, a handler that failed). Listening goes on.
	OnError func(error)
	// Backoff is the first reconnect delay after an error, doubled up to MaxBackoff, with jitter. Defaults 1s and 30s.
	Backoff, MaxBackoff time.Duration
	// OnCursor is called with the cursor after each event, so a program can save it and resume later.
	OnCursor func(string)
}

var streamTypes = map[string]bool{
	"thread.new_message": true, "thread.updated": true, "draft.pending_approval": true,
	"draft.approved": true, "draft.sent": true, "draft.rejected": true,
}

// Listen streams changes over Server-Sent Events until ctx is cancelled (it then returns nil) or an error that retrying
// cannot fix happens (a bad key, no inbox:read, a paused agent: an *Error). It reconnects by itself (a stream lasts about
// a minute) with Last-Event-ID, backs off after errors and skips duplicates. handle is called once per event, in order;
// an error it returns goes to OnError and listening continues. Build the client with an agent key (ag_live_...).
func (s *AgentMailService) Listen(ctx context.Context, opts *ListenOptions, handle func(StreamEvent) error) error {
	if opts == nil {
		opts = &ListenOptions{}
	}
	c := s.c
	if c.apiKey == "" {
		return errors.New("flinkk mail: missing API key (pass it to New or set FLINKK_API_KEY)")
	}
	base, maxB := opts.Backoff, opts.MaxBackoff
	if base <= 0 {
		base = time.Second
	}
	if maxB <= 0 {
		maxB = 30 * time.Second
	}
	wanted := map[string]bool{}
	for _, e := range opts.Events {
		wanted[e] = true
	}
	cursor := opts.Since
	seen := map[string]bool{}
	var order []string
	fail := func(err error) {
		if opts.OnError != nil && err != nil {
			opts.OnError(err)
		}
	}
	deliver := func(typ, id string, d StreamEventData) {
		if id != "" {
			cursor = id
			if opts.OnCursor != nil {
				opts.OnCursor(id)
			}
		}
		if !streamTypes[typ] || (len(wanted) > 0 && !wanted[typ]) {
			return
		}
		key := strings.Join([]string{typ, d.DraftID, d.MessageID, d.ThreadID, d.UpdatedAt}, "|")
		if seen[key] {
			return
		}
		seen[key] = true
		order = append(order, key)
		if len(order) > 2000 {
			delete(seen, order[0])
			order = order[1:]
		}
		if err := handle(StreamEvent{Type: typ, ID: id, Data: d}); err != nil {
			fail(err)
		}
	}

	if opts.CatchUp && cursor != "" {
		for {
			var page struct {
				Data []struct {
					Type, ThreadID, MessageID, UpdatedAt string
				} `json:"data"`
				NextCursor string `json:"nextCursor"`
			}
			q := url.Values{"since": {cursor}, "limit": {"100"}}
			if err := c.do(ctx, http.MethodGet, "/api/v1/changes", q, nil, "", &page); err != nil {
				if ctx.Err() != nil {
					return nil
				}
				return err
			}
			for _, ch := range page.Data {
				deliver(ch.Type, page.NextCursor, StreamEventData{ThreadID: ch.ThreadID, MessageID: ch.MessageID, UpdatedAt: ch.UpdatedAt})
			}
			if page.NextCursor != "" {
				cursor = page.NextCursor
			}
			if len(page.Data) < 100 {
				break
			}
		}
	}

	hc := *c.HTTPClient
	hc.Timeout = 0 // a stream outlives the normal request timeout; ctx ends it
	failures := 0
	for ctx.Err() == nil {
		gotData := false
		var retryAfter time.Duration
		err := func() error {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(c.BaseURL, "/")+"/api/v1/stream", nil)
			if err != nil {
				return err
			}
			req.Header.Set("Authorization", "Bearer "+c.apiKey)
			req.Header.Set("Accept", "text/event-stream")
			req.Header.Set("User-Agent", "flinkk-mail-go/"+Version)
			if cursor != "" {
				req.Header.Set("Last-Event-ID", cursor)
			}
			res, err := hc.Do(req)
			if err != nil {
				return err
			}
			defer res.Body.Close()
			if res.StatusCode != http.StatusOK {
				data, _ := io.ReadAll(res.Body)
				var e struct {
					Error struct{ Code, Message string } `json:"error"`
				}
				_ = json.Unmarshal(data, &e)
				if e.Error.Code == "" {
					e.Error.Code, e.Error.Message = "error", fmt.Sprintf("stream failed (%d)", res.StatusCode)
				}
				if sec, err := strconv.Atoi(res.Header.Get("Retry-After")); err == nil {
					retryAfter = time.Duration(sec) * time.Second
				}
				apiErr := &Error{Status: res.StatusCode, Code: e.Error.Code, Message: e.Error.Message, RetryAfter: retryAfter}
				if res.StatusCode >= 400 && res.StatusCode < 500 && res.StatusCode != 429 && res.StatusCode != 408 {
					return &fatalError{apiErr}
				}
				return apiErr
			}
			sc := bufio.NewScanner(res.Body)
			sc.Buffer(make([]byte, 64*1024), 1<<20)
			evType, evID, evData := "message", "", ""
			for sc.Scan() {
				line := sc.Text()
				if line == "" {
					if evData != "" {
						gotData = true
						var d struct {
							StreamEventData
							Cursor, Reason, Code, Message string
						}
						_ = json.Unmarshal([]byte(evData), &d)
						switch evType {
						case "closed":
							return &fatalError{&Error{Status: 403, Code: orDefault(d.Reason, "closed"), Message: "the stream was closed: the key was revoked or the agent paused"}}
						case "error":
							return &Error{Status: 500, Code: orDefault(d.Code, "stream_error"), Message: orDefault(d.Message, "stream interrupted")}
						case "ready", "reconnect":
							if evID != "" {
								cursor = evID
							} else if d.Cursor != "" {
								cursor = d.Cursor
							}
						default:
							deliver(evType, evID, d.StreamEventData)
						}
					}
					evType, evID, evData = "message", "", ""
					continue
				}
				if strings.HasPrefix(line, ":") {
					continue
				}
				field, val, _ := strings.Cut(line, ":")
				val = strings.TrimPrefix(val, " ")
				switch field {
				case "event":
					evType = val
				case "id":
					evID = val
				case "data":
					if evData != "" {
						evData += "\n"
					}
					evData += val
				}
			}
			return sc.Err()
		}()
		if ctx.Err() != nil {
			return nil
		}
		var fe *fatalError
		if errors.As(err, &fe) {
			return fe.err
		}
		if err != nil {
			fail(err)
			failures++
		} else if gotData {
			failures = 0 // a normal end after about a minute: reconnect straight away
		} else {
			failures++
		}
		if failures > 0 {
			delay := base << (failures - 1)
			if delay <= 0 || delay > maxB {
				delay = maxB
			}
			wait := delay/2 + time.Duration(rand.Int63n(int64(delay/2)+1))
			if retryAfter > wait {
				wait = retryAfter
			}
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(wait):
			}
		}
	}
	return nil
}

type fatalError struct{ err *Error }

func (f *fatalError) Error() string { return f.err.Error() }

func orDefault(v, d string) string {
	if v == "" {
		return d
	}
	return v
}
