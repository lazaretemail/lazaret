// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// The poller wakes a source only when its account's state moves, checks many
// accounts per request, and shrugs off one that has been deleted.
func TestStalwartPollerWakesOnlyChangedAccounts(t *testing.T) {
	var mu sync.Mutex
	states := map[string]string{"a": "1", "b": "1"}
	requests, calls := 0, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodGet {
			json.NewEncoder(w).Encode(map[string]any{
				"capabilities":    map[string]any{jmapCore: map[string]any{"maxCallsInRequest": 2}, jmapMail: map[string]any{}},
				"primaryAccounts": map[string]string{jmapMail: "svc"},
				"apiUrl":          "/jmap/", "downloadUrl": "/d/{blobId}",
			})
			return
		}
		var req struct {
			MethodCalls [][3]json.RawMessage `json:"methodCalls"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		mu.Lock()
		defer mu.Unlock()
		requests++
		var out []any
		for _, c := range req.MethodCalls {
			calls++
			var args struct {
				AccountID string `json:"accountId"`
			}
			json.Unmarshal(c[1], &args)
			var id string
			json.Unmarshal(c[2], &id)
			st, ok := states[args.AccountID]
			if !ok {
				out = append(out, []any{"error", map[string]string{"type": "accountNotFound"}, id})
				continue
			}
			out = append(out, []any{"Email/get", map[string]any{"state": st, "list": []any{}}, id})
		}
		json.NewEncoder(w).Encode(map[string]any{"methodResponses": out})
	}))
	defer srv.Close()

	p := newStalwartPoller()
	wa, _ := p.Subscribe("a")
	wb, _ := p.Subscribe("b")
	_, _ = p.Subscribe("gone")
	conn := &StalwartConn{URL: srv.URL, PlainHTTP: true, Mode: "oauth", AccessToken: "tok"}
	ctx := context.Background()

	if err := p.round(ctx, conn, p.accounts()); err != nil {
		t.Fatal(err)
	}
	if len(wa) != 0 || len(wb) != 0 {
		t.Fatal("the first sighting woke a source; it does its own catch-up")
	}
	if requests != 2 || calls != 3 {
		t.Errorf("%d requests for %d calls; want 3 accounts in 2 requests at maxCallsInRequest=2", requests, calls)
	}

	mu.Lock()
	states["b"] = "2"
	mu.Unlock()
	if err := p.round(ctx, conn, p.accounts()); err != nil {
		t.Fatal(err)
	}
	if len(wa) != 0 {
		t.Error("woke a, whose state didn't change")
	}
	if len(wb) != 1 {
		t.Error("didn't wake b, whose state did")
	}
}

// A password-mode source signs in as the user through the service account. An OAuth
// one presents the token, names the user's account, and gives up push for the poller.
func TestStalwartSourceModes(t *testing.T) {
	s := &Supervisor{poller: newStalwartPoller(), JMAPPoll: 1}
	m := remoteMailbox{ID: "mbx1", Kind: "stalwart", Username: "alice@x.test", JMAPAccount: "c", Folder: "INBOX"}

	s.stalwart = &StalwartConn{URL: "https://mail.x.test", Mode: "password", ServiceUser: "lazaret@x.test", ServiceSecret: "pw"}
	src, _, err := s.stalwartSource(m)
	if err != nil {
		t.Fatal(err)
	}
	j := src.(*JMAPSource)
	if j.Username != "alice@x.test%lazaret@x.test" || j.Password != "pw" || j.NoPush || j.Token != nil {
		t.Errorf("password mode: %+v", j)
	}

	s.stalwart = &StalwartConn{URL: "https://mail.x.test", Mode: "oauth", AccessToken: "t1"}
	src, cancel, err := s.stalwartSource(m)
	if err != nil {
		t.Fatal(err)
	}
	j = src.(*JMAPSource)
	if j.Account != "c" || !j.NoPush || j.Wake == nil || j.Password != "" {
		t.Errorf("oauth mode: %+v", j)
	}
	// The token is read live, so a rotation reaches a running source.
	s.stalwart = &StalwartConn{URL: "https://mail.x.test", Mode: "oauth", AccessToken: "t2"}
	if j.Token() != "t2" {
		t.Error("the source kept the old token")
	}
	cancel()
	if len(p(s).accounts()) != 0 {
		t.Error("stopping the source left its poller subscription behind")
	}

	// The fingerprint ignores the token, so an hourly rotation restarts nothing.
	a := stalwartFingerprint(&StalwartConn{URL: "u", Mode: "oauth", AccessToken: "t1", OAuthAccount: "x"})
	b := stalwartFingerprint(&StalwartConn{URL: "u", Mode: "oauth", AccessToken: "t2", OAuthAccount: "x"})
	if a != b {
		t.Error("a token rotation changes the fingerprint")
	}
}

func p(s *Supervisor) *stalwartPoller { return s.poller }
