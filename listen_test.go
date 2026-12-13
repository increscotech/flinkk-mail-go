package flinkkmail

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

type streamRec struct {
	mu    sync.Mutex
	last  []string
	auths []string
	paths []string
}

func (r *streamRec) add(req *http.Request) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.last = append(r.last, req.Header.Get("Last-Event-ID"))
	r.auths = append(r.auths, req.Header.Get("Authorization"))
	r.paths = append(r.paths, req.URL.Path)
	return len(r.last) - 1
}

func sseServer(t *testing.T, h func(n int, w http.ResponseWriter, r *http.Request)) (*Client, *streamRec) {
	rec := &streamRec{}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := rec.add(r)
		h(n, w, r)
	}))
	t.Cleanup(s.Close)
	c := New("k")
	c.BaseURL = s.URL
	return c, rec
}

func ev(typ, id, data string) string {
	s := ""
	if id != "" {
		s += "id: " + id + "\n"
	}
	return s + "event: " + typ + "\ndata: " + data + "\n\n"
}

func sse(w http.ResponseWriter) http.Flusher {
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(200)
	return w.(http.Flusher)
}

func TestListenDeliversFiltersResumesAndStops(t *testing.T) {
	c, rec := sseServer(t, func(n int, w http.ResponseWriter, r *http.Request) {
		f := sse(w)
		if n == 0 {
			fmt.Fprint(w, "retry: 2000\n\n")
			fmt.Fprint(w, ev("ready", "c0", `{"cursor":"c0"}`))
			fmt.Fprint(w, ": keep-alive\n\n")
			fmt.Fprint(w, ev("thread.new_message", "c1", `{"threadId":"t1","messageId":"m1","updatedAt":"u1"}`))
			fmt.Fprint(w, ev("draft.sent", "c2", `{"draftId":"d1","threadId":"t1","updatedAt":"u2"}`))
			// replay of the first event after a reconnect, in the same stream
			fmt.Fprint(w, ev("thread.new_message", "c1", `{"threadId":"t1","messageId":"m1","updatedAt":"u1"}`))
			fmt.Fprint(w, ev("reconnect", "c2", `{"cursor":"c2"}`))
			f.Flush()
			return
		}
		fmt.Fprint(w, ev("thread.updated", "c3", `{"threadId":"t2","messageId":"m2","updatedAt":"u3"}`))
		f.Flush()
		<-r.Context().Done()
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var mu sync.Mutex
	var got []string
	done := make(chan error, 1)
	go func() {
		done <- c.AgentMail.Listen(ctx, &ListenOptions{Events: []string{"thread.new_message", "thread.updated"}}, func(e StreamEvent) error {
			mu.Lock()
			got = append(got, e.Type+":"+e.Data.ThreadID)
			mu.Unlock()
			return nil
		})
	}()
	deadline := time.Now().Add(3 * time.Second)
	for {
		mu.Lock()
		n := len(got)
		mu.Unlock()
		if n >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out, got %v", got)
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("clean stop returned %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Listen did not stop")
	}
	if len(got) != 2 || got[0] != "thread.new_message:t1" || got[1] != "thread.updated:t2" {
		t.Fatalf("got %v", got)
	}
	if rec.last[0] != "" || rec.last[1] != "c2" || rec.auths[0] != "Bearer k" {
		t.Fatalf("headers %v %v", rec.last, rec.auths)
	}
}

func TestListenBacksOffAndKeepsGoingAfterHandlerError(t *testing.T) {
	c, _ := sseServer(t, func(n int, w http.ResponseWriter, r *http.Request) {
		switch n {
		case 0:
			w.WriteHeader(500)
		case 1:
			f := sse(w)
			fmt.Fprint(w, ev("error", "", `{"code":"internal_error","message":"x"}`))
			f.Flush()
		default:
			f := sse(w)
			fmt.Fprint(w, ev("thread.updated", "c1", `{"threadId":"t1","messageId":"m1","updatedAt":"u1"}`))
			fmt.Fprint(w, ev("thread.updated", "c2", `{"threadId":"t2","messageId":"m2","updatedAt":"u2"}`))
			f.Flush()
			<-r.Context().Done()
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var mu sync.Mutex
	var ok, errs []string
	go c.AgentMail.Listen(ctx, &ListenOptions{
		Backoff: 20 * time.Millisecond,
		OnError: func(e error) { mu.Lock(); errs = append(errs, e.Error()); mu.Unlock() },
	}, func(e StreamEvent) error {
		if e.Data.ThreadID == "t1" {
			return errors.New("boom")
		}
		mu.Lock()
		ok = append(ok, e.Data.ThreadID)
		mu.Unlock()
		return nil
	})
	deadline := time.Now().Add(3 * time.Second)
	for {
		mu.Lock()
		n := len(ok)
		mu.Unlock()
		if n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if ok[0] != "t2" || len(errs) != 3 {
		t.Fatalf("ok=%v errs=%v", ok, errs)
	}
}

func TestListenFatalErrors(t *testing.T) {
	c, rec := sseServer(t, func(n int, w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(401)
		fmt.Fprint(w, `{"error":{"code":"invalid_key","message":"No."}}`)
	})
	err := c.AgentMail.Listen(context.Background(), nil, func(StreamEvent) error { return nil })
	var e *Error
	if !errors.As(err, &e) || e.Status != 401 || e.Code != "invalid_key" || len(rec.last) != 1 {
		t.Fatalf("err=%v calls=%d", err, len(rec.last))
	}

	c2, _ := sseServer(t, func(n int, w http.ResponseWriter, r *http.Request) {
		f := sse(w)
		fmt.Fprint(w, ev("closed", "", `{"reason":"key_revoked_or_agent_paused"}`))
		f.Flush()
	})
	err = c2.AgentMail.Listen(context.Background(), nil, func(StreamEvent) error { return nil })
	if !errors.As(err, &e) || e.Code != "key_revoked_or_agent_paused" {
		t.Fatalf("err=%v", err)
	}
}

func TestListenStopsWhileWaitingToReconnect(t *testing.T) {
	c, rec := sseServer(t, func(n int, w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- c.AgentMail.Listen(ctx, &ListenOptions{Backoff: time.Minute, MaxBackoff: time.Minute}, func(StreamEvent) error { return nil })
	}()
	time.Sleep(100 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("did not stop")
	}
	if len(rec.last) != 1 {
		t.Fatalf("calls %d", len(rec.last))
	}
}

func TestListenCatchUp(t *testing.T) {
	c, rec := sseServer(t, func(n int, w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/changes" {
			fmt.Fprint(w, `{"data":[{"type":"thread.new_message","threadId":"t1","messageId":"m1","updatedAt":"u1"}],"nextCursor":"cc1"}`)
			return
		}
		f := sse(w)
		fmt.Fprint(w, ev("thread.updated", "c9", `{"threadId":"t9","messageId":"m9","updatedAt":"u9"}`))
		f.Flush()
		<-r.Context().Done()
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var mu sync.Mutex
	var got []string
	go c.AgentMail.Listen(ctx, &ListenOptions{Since: "old", CatchUp: true}, func(e StreamEvent) error {
		mu.Lock()
		got = append(got, e.Type+":"+e.Data.MessageID)
		mu.Unlock()
		return nil
	})
	deadline := time.Now().Add(3 * time.Second)
	for {
		mu.Lock()
		n := len(got)
		mu.Unlock()
		if n == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out %v", got)
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if got[0] != "thread.new_message:m1" || got[1] != "thread.updated:m9" || rec.paths[0] != "/api/v1/changes" || rec.paths[1] != "/api/v1/stream" || rec.last[1] != "cc1" {
		t.Fatalf("got=%v paths=%v last=%v", got, rec.paths, rec.last)
	}
}
