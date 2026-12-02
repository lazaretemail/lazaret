// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Live JMAP tests against a real Stalwart.
//
// Opt-in. A fresh Stalwart starts in bootstrap mode with a temporary admin account,
// and that account has a mailbox, which is all these need:
//
//	docker run -d --name lazaret-stalwart -p 18080:8080 stalwartlabs/stalwart:latest
//	docker logs lazaret-stalwart   # prints the temporary admin password
//
//	LAZARET_TEST_JMAP=http://localhost:18080 LAZARET_TEST_JMAP_USER=admin \
//	LAZARET_TEST_JMAP_PASSWORD=... go test . -run LiveJMAP -v
//
// Mail is put in with Email/import rather than SMTP, since a bootstrap-mode server has
// no domain to deliver to. To the connector it's the same: a new email in the inbox,
// a state change, a push event.
func liveJMAP(t *testing.T) *JMAPSource {
	t.Helper()
	u := os.Getenv("LAZARET_TEST_JMAP")
	if u == "" {
		t.Skip("set LAZARET_TEST_JMAP to a test JMAP server to run this")
	}
	return &JMAPSource{
		URL: u, Username: os.Getenv("LAZARET_TEST_JMAP_USER"),
		Password:  os.Getenv("LAZARET_TEST_JMAP_PASSWORD"),
		PlainHTTP: strings.HasPrefix(u, "http://"),
	}
}

func liveMessage(id string) []byte {
	return []byte(fmt.Sprintf("From: Sender <sender@example.com>\r\n"+
		"To: watch@lazaret.test\r\nSubject: %s\r\n"+
		"Date: Mon, 02 Mar 2026 10:00:00 +0000\r\n"+
		"Message-ID: <%s>\r\n\r\nbody\r\n", id, id))
}

// The whole path: catch-up, push, quarantine, release, a filing action, a backfill.
func TestLiveJMAP(t *testing.T) {
	s := liveJMAP(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	run := fmt.Sprint(time.Now().UnixNano())
	early := "early-" + run + "@example.com"
	pushed := "pushed-" + run + "@example.com"

	// Already waiting when the connector starts: the catch-up should find it.
	if err := s.Restore(ctx, early, liveMessage(early)); err != nil {
		t.Fatalf("seeding: %v", err)
	}

	var actions sync.Map
	engine := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		actions.Store(r.URL.Path, true)
		w.WriteHeader(http.StatusOK)
	}))
	defer engine.Close()

	// Set once the analyst has released it, as the real engine would report.
	var released atomic.Bool
	delivered := make(chan string, 10)
	deliver := func(_ context.Context, m RawMessage) (*Verdict, error) {
		id := ""
		for _, line := range strings.Split(string(m.Raw), "\r\n") {
			if strings.HasPrefix(line, "Message-ID: ") {
				id = strings.Trim(strings.TrimPrefix(line, "Message-ID: "), "<>")
			}
		}
		delivered <- id
		if id == pushed {
			return &Verdict{MessageID: "<" + id + ">", Verdict: "malicious", Released: released.Load()}, nil
		}
		return &Verdict{MessageID: "<" + id + ">", Verdict: "clean"}, nil
	}

	watcher := liveJMAP(t)
	watcher.Remediate = true
	watcher.Engine = NewEngine(engine.URL, "t", 5*time.Second)
	// An hour, so the only thing that can notice the second message in time is push.
	watcher.PollInterval = time.Hour
	runCtx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); watcher.Run(runCtx, deliver) }()
	defer func() { stop(); <-done }()

	wait := func(want string) {
		t.Helper()
		for {
			select {
			case got := <-delivered:
				if got == want {
					return
				}
			case <-time.After(20 * time.Second):
				t.Fatalf("%s was never delivered", want)
			}
		}
	}
	wait(early)

	// Give the push stream a moment to open, then deliver while it's the only wake-up.
	time.Sleep(2 * time.Second)
	if err := s.Restore(ctx, pushed, liveMessage(pushed)); err != nil {
		t.Fatal(err)
	}
	wait(pushed)

	// Malicious and remediation on: it should be gone, and the engine told.
	c, err := s.connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		ids, err := c.findByMessageID(ctx, pushed)
		if err != nil {
			t.Fatal(err)
		}
		if len(ids) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s still in the account after a malicious verdict", pushed)
		}
		time.Sleep(200 * time.Millisecond)
	}
	if _, ok := actions.Load("/v0/messages/<" + pushed + ">/actions"); !ok {
		recorded := []string{}
		actions.Range(func(k, _ any) bool { recorded = append(recorded, k.(string)); return true })
		t.Errorf("quarantine not recorded with the engine; saw %v", recorded)
	}

	// Release, then flag it and check the flag landed. The watcher sees the
	// released copy arrive and must leave it alone.
	released.Store(true)
	if err := s.Restore(ctx, pushed, liveMessage(pushed)); err != nil {
		t.Fatal(err)
	}
	wait(pushed)
	if err := s.Apply(ctx, "flag", "<"+pushed+">", nil); err != nil {
		t.Fatal(err)
	}
	ids, err := c.findByMessageID(ctx, pushed)
	if err != nil || len(ids) != 1 {
		t.Fatalf("after release: %v, %v; want exactly one copy", ids, err)
	}
	var got struct {
		List []struct {
			Keywords map[string]bool `json:"keywords"`
		} `json:"list"`
	}
	if err := c.call1(ctx, "Email/get", map[string]any{
		"accountId": c.account, "ids": ids, "properties": []string{"keywords"},
	}, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.List) != 1 || !got.List[0].Keywords["$flagged"] {
		b, _ := json.Marshal(got)
		t.Errorf("not flagged: %s", b)
	}

	// The backfill sees both, oldest first.
	var walked []string
	err = s.Walk(ctx, time.Now().Add(-time.Hour), time.Now().Add(time.Minute),
		func(_ context.Context, m RawMessage) error {
			if strings.Contains(string(m.Raw), run) {
				walked = append(walked, m.ProviderID)
			}
			return nil
		})
	if err != nil {
		t.Fatal(err)
	}
	if len(walked) != 2 {
		t.Errorf("walked %d of this run's messages, want 2", len(walked))
	}

	// Leave the account as it was found, removing by content the way a quarantine
	// does. This also proves the server hands back exactly the bytes it was given,
	// which content matching depends on: if it didn't, nothing would be removed.
	for _, id := range []string{early, pushed} {
		sum := sha256.Sum256(liveMessage(id))
		if err := s.RemoveExact(ctx, id, hex.EncodeToString(sum[:])); err != nil {
			t.Error(err)
		}
		if left, err := c.findByMessageID(ctx, id); err != nil || len(left) != 0 {
			t.Errorf("%s after removal by content: %v, %v", id, left, err)
		}
	}
}
