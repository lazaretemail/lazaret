// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"sort"
	"sync"
	"time"
)

// Every mailbox on a Stalwart server, through one deployment-wide connection.
//
// The engine holds the connection (Settings → Stalwart) and one mailbox row per user,
// of kind "stalwart". Each row becomes an ordinary JMAPSource; what differs is how it
// authenticates, and that depends on the connection's mode:
//
//   - password: the source signs in as "user%service" with the service account's
//     password. Stalwart treats that as the user's own session, so the source gets
//     the user's push stream and behaves exactly like a single JMAP mailbox.
//   - oauth: the source presents the service account's bearer token and names the
//     user's account id on every call. No password is stored anywhere. But
//     Stalwart's push stream only reports the signed-in account, so these sources
//     can't use push, and the stalwartPoller below stands in for it.

// StalwartConn is the connection as the engine hands it to a connector.
type StalwartConn struct {
	URL           string     `json:"url"`
	PlainHTTP     bool       `json:"plain_http"`
	Mode          string     `json:"mode"`
	ServiceUser   string     `json:"service_user"`
	ServiceSecret string     `json:"service_secret"`
	AccessToken   string     `json:"access_token"`
	AccessExpires *time.Time `json:"access_expires"`
	OAuthAccount  string     `json:"oauth_account"`
}

func (c *StalwartConn) oauth() bool { return c != nil && c.Mode != "password" }

// stalwartFingerprint identifies the connection, for restarting sources when it
// changes. The access token is left out on purpose: it rotates every hour, and
// restarting every Stalwart mailbox hourly would be a reconnection storm for nothing.
// Sources read the current token through Supervisor.stalwartToken instead.
func stalwartFingerprint(c *StalwartConn) string {
	if c == nil {
		return ""
	}
	sum := sha256.Sum256([]byte(c.URL + "\x00" + fmt.Sprint(c.PlainHTTP) + "\x00" + c.Mode +
		"\x00" + c.ServiceUser + "\x00" + c.ServiceSecret + "\x00" + c.OAuthAccount))
	return hex.EncodeToString(sum[:8])
}

func stalwartPrintFor(m remoteMailbox, print string) string {
	if m.Kind != "stalwart" {
		return ""
	}
	return "|" + print
}

// stalwartConn reads the connection. Nil with no error means none is configured.
func (s *Supervisor) stalwartConn(ctx context.Context) (*StalwartConn, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.Base+"/v0/stalwart/secrets", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+s.Token)
	resp, err := s.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNoContent {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&e)
		if e.Error != "" {
			return nil, fmt.Errorf("reading the Stalwart connection: %s", e.Error)
		}
		return nil, fmt.Errorf("reading the Stalwart connection: %s", resp.Status)
	}
	var c StalwartConn
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&c); err != nil {
		return nil, err
	}
	return &c, nil
}

// currentStalwart is the connection as last read.
func (s *Supervisor) currentStalwart() *StalwartConn {
	s.stalMu.RLock()
	defer s.stalMu.RUnlock()
	return s.stalwart
}

// stalwartToken is the bearer token for OAuth-mode sources, read on every request.
// Its own lock rather than s.mu, which reconcile holds while it waits for sources to
// stop; a source blocked here on s.mu would never stop.
func (s *Supervisor) stalwartToken() string {
	if c := s.currentStalwart(); c != nil {
		return c.AccessToken
	}
	return ""
}

// stalwartSource builds the source for one Stalwart mailbox.
func (s *Supervisor) stalwartSource(m remoteMailbox) (Source, func(), error) {
	conn := s.currentStalwart()
	if conn == nil {
		return nil, nil, fmt.Errorf("a Stalwart mailbox needs the Stalwart connection, which an " +
			"administrator sets up under Settings → Stalwart")
	}
	if m.Username == "" {
		return nil, nil, fmt.Errorf("a Stalwart mailbox needs the account's login name")
	}
	src := &JMAPSource{
		MailboxID: m.ID, URL: conn.URL, PlainHTTP: conn.PlainHTTP,
		Mailbox: m.Folder, Remediate: m.Remediate, Engine: s.Engine,
		PollInterval: s.JMAPPoll,
	}
	if !conn.oauth() {
		// Stalwart's master-user login: the user's session, the service account's
		// password. Push works because the session is the user's.
		src.Username = m.Username + "%" + conn.ServiceUser
		src.Password = conn.ServiceSecret
		return src, func() {}, nil
	}
	if m.JMAPAccount == "" {
		return nil, nil, fmt.Errorf("a Stalwart mailbox in OAuth mode needs the account id; " +
			"remove it and add it again from Settings → Stalwart")
	}
	src.Token = s.stalwartToken
	src.Account = m.JMAPAccount
	src.NoPush = true
	wake, cancel := s.poller.Subscribe(m.JMAPAccount)
	src.Wake = wake
	// The poller does the minute-by-minute looking, so the source's own poll is
	// only a safety net for a poller that has somehow stopped.
	src.PollInterval = 15 * time.Minute
	return src, cancel, nil
}

// stalwartPoller stands in for push in OAuth mode.
//
// Every interval it asks Stalwart for the Email state of every subscribed account,
// sixteen accounts to a request (Stalwart's default maxCallsInRequest), and wakes the
// sources whose state moved. A state that hasn't moved costs nothing further, so a
// six-hundred-user server is about forty small requests a minute instead of six
// hundred change queries.
type stalwartPoller struct {
	mu     sync.Mutex
	subs   map[string][]chan struct{}
	states map[string]string

	// src is reused across rounds so its one-time notices stay one-time. Rebuilt
	// when the server changes; the token is read through token on every request.
	src    *JMAPSource
	srcFor string
	token  string
}

// source returns the poller's JMAP client for conn, building it when the server
// changed.
func (p *stalwartPoller) source(conn *StalwartConn) *JMAPSource {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.token = conn.AccessToken
	key := conn.URL + "\x00" + fmt.Sprint(conn.PlainHTTP)
	if p.src == nil || p.srcFor != key {
		p.src = &JMAPSource{URL: conn.URL, PlainHTTP: conn.PlainHTTP, Token: func() string {
			p.mu.Lock()
			defer p.mu.Unlock()
			return p.token
		}}
		p.srcFor = key
	}
	return p.src
}

func newStalwartPoller() *stalwartPoller {
	return &stalwartPoller{subs: map[string][]chan struct{}{}, states: map[string]string{}}
}

// Subscribe returns a channel signalled when the account's mail changes, and a
// function to stop. Two mailbox rows for one account each get their own channel.
func (p *stalwartPoller) Subscribe(account string) (<-chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	p.mu.Lock()
	p.subs[account] = append(p.subs[account], ch)
	p.mu.Unlock()
	return ch, func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		list := p.subs[account]
		for i, c := range list {
			if c == ch {
				p.subs[account] = append(list[:i], list[i+1:]...)
				break
			}
		}
		if len(p.subs[account]) == 0 {
			delete(p.subs, account)
			delete(p.states, account)
		}
	}
}

func (p *stalwartPoller) accounts() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]string, 0, len(p.subs))
	for a := range p.subs {
		out = append(out, a)
	}
	sort.Strings(out)
	return out
}

// observe records a state and wakes subscribers if it changed. The first state seen
// for an account wakes nobody: the source does its own catch-up when it starts.
func (p *stalwartPoller) observe(account, state string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	prev, seen := p.states[account]
	p.states[account] = state
	if !seen || prev == state {
		return
	}
	for _, ch := range p.subs[account] {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// Run polls until ctx ends. conn is read afresh each round, so a token rotation or a
// switch to password mode takes effect without restarting anything.
func (p *stalwartPoller) Run(ctx context.Context, conn func() *StalwartConn, every time.Duration) {
	if every <= 0 {
		every = time.Minute
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		c := conn()
		accounts := p.accounts()
		if !c.oauth() || len(accounts) == 0 {
			continue
		}
		if err := p.round(ctx, c, accounts); err != nil {
			log.Printf("stalwart: checking %d account(s) for changes: %v", len(accounts), err)
		}
	}
}

func (p *stalwartPoller) round(ctx context.Context, conn *StalwartConn, accounts []string) error {
	c, err := p.source(conn).connect(ctx)
	if err != nil {
		return err
	}
	per := maxCalls(c.session)
	for start := 0; start < len(accounts); start += per {
		chunk := accounts[start:min(start+per, len(accounts))]
		calls := make([]jmapCall, len(chunk))
		for i, a := range chunk {
			calls[i] = jmapCall{Method: "Email/get", Args: map[string]any{
				"accountId": a, "ids": []string{}, "properties": []string{"id"},
			}}
		}
		results, err := c.callBatch(ctx, calls)
		if err != nil {
			return err
		}
		for i, r := range results {
			if r.Err != nil {
				// Usually accountNotFound: the user was deleted in Stalwart. That
				// mailbox's own source reports it on its next connection.
				continue
			}
			var got struct {
				State string `json:"state"`
			}
			if json.Unmarshal(r.Body, &got) == nil && got.State != "" {
				p.observe(chunk[i], got.State)
			}
		}
	}
	return nil
}

// maxCalls is the server's limit on method calls per request, from the session.
func maxCalls(sess jmapSession) int {
	var core struct {
		MaxCallsInRequest int `json:"maxCallsInRequest"`
	}
	if raw, ok := sess.Capabilities[jmapCore]; ok {
		_ = json.Unmarshal(raw, &core)
	}
	if core.MaxCallsInRequest <= 0 {
		return 16
	}
	return min(core.MaxCallsInRequest, 64)
}
