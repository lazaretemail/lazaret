// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/lazaretemail/lazaret/telemetry"
)

// The JMAP source: after delivery, for servers that speak RFC 8620 and RFC 8621.
//
// Stalwart is the reason it exists. Stalwart speaks IMAP too, and the IMAP source works
// against it, but JMAP is its native protocol and it is the better fit for what this
// connector does. Three things in particular:
//
//   - Changes are asked for by state string (Email/changes), so after a reconnect the
//     server says exactly what arrived while we were away. IMAP gets there by searching
//     for unseen mail again, which re-delivers everything still unread.
//   - Push is an HTTP stream (EventSource) that sits alongside ordinary requests. IMAP
//     IDLE ties up the connection, which is why the IMAP source opens a second one to
//     remediate.
//   - Ids are stable across folders. A message can be found wherever the recipient
//     filed it, and moving it doesn't change what it's called.
//
// Nothing here is Stalwart-specific, so Fastmail and Cyrus should work too. Only
// Stalwart has been tried.
//
// The shape is the same as IMAP and Graph: push when the server offers it, polling
// underneath regardless, because push fails quietly and polling doesn't.

// Capability URNs this connector needs.
const (
	jmapCore = "urn:ietf:params:jmap:core"
	jmapMail = "urn:ietf:params:jmap:mail"
)

// JMAPSource watches one mailbox in one JMAP account.
type JMAPSource struct {
	Engine *Engine

	// URL is where the session resource lives. A bare host means
	// https://host/.well-known/jmap, which is what RFC 8620 says to try and what
	// Stalwart answers (it redirects to /jmap/session).
	URL string

	// Username and Password are sent as HTTP Basic. With no username, Password is
	// sent as a bearer token instead, which is how an OAuth access token or a
	// Fastmail API token is presented.
	Username string
	Password string

	// Mailbox to watch, by name or by path ("Parent/Child"). INBOX means whichever
	// mailbox has the inbox role, whatever the server calls it.
	Mailbox string

	// MailboxID is the engine's identifier for this mailbox. See IMAPSource.
	MailboxID string

	// PlainHTTP allows http:// URLs. Off, a session that points anywhere over plain
	// HTTP is refused, because every request carries the credential.
	PlainHTTP bool

	// Insecure skips certificate verification, for a lab Stalwart with a
	// self-signed certificate.
	Insecure bool

	// PollInterval is how often to ask for changes whether or not push is working.
	PollInterval time.Duration

	// Remediate allows this connector to remove mail. Off by default, as with every
	// other source.
	Remediate bool

	// HTTP is the client for ordinary requests. Built from the fields above when nil.
	HTTP *http.Client

	// Token, when set, supplies a bearer token per request and replaces Username
	// and Password. It's a function because the token rotates hourly while the
	// source runs for weeks; see the Stalwart OAuth mode in supervisor.go.
	Token func() string

	// Account, when set, is the account to work in, instead of the session's
	// primary mail account. A Stalwart OAuth token belongs to the service account
	// and reaches users' mail by naming their account id on each call.
	Account string

	// NoPush skips the EventSource stream. Stalwart's stream only reports changes
	// for the signed-in account, so with Account set it would never fire.
	NoPush bool

	// Wake is an extra signal to look for changes, from something watching on
	// this source's behalf. See stalwartPoller.
	Wake <-chan struct{}

	once   sync.Once
	client *http.Client
	stream *http.Client

	rewriteOnce sync.Once
}

// noteRewrite says once per source that the server's own URLs were moved, because
// it's the first thing to check if a deployment can't reach its server.
func (s *JMAPSource) noteRewrite(from, to string) {
	s.rewriteOnce.Do(func() {
		log.Printf("jmap: the server advertises itself as %s; using %s, the address configured", from, to)
	})
}

func (s *JMAPSource) Name() string { return "jmap" }

func (s *JMAPSource) mailbox() string {
	if s.Mailbox != "" {
		return s.Mailbox
	}
	return "INBOX"
}

func (s *JMAPSource) interval() time.Duration {
	if s.PollInterval > 0 {
		return s.PollInterval
	}
	return time.Minute
}

func (s *JMAPSource) reportHealth(ctx context.Context, seen int64, err error) {
	if s.Engine != nil {
		s.Engine.ReportHealth(ctx, s.MailboxID, seen, err)
	}
}

// clients builds the two HTTP clients: one with a timeout for requests, and one
// without for the push stream, which is meant to stay open for hours.
func (s *JMAPSource) clients() (*http.Client, *http.Client) {
	s.once.Do(func() {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.DialContext = s.guardedDial()
		if s.Insecure {
			transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
		}
		s.client = s.HTTP
		if s.client == nil {
			s.client = telemetry.Client(&http.Client{Transport: transport, Timeout: 2 * time.Minute})
		}
		// Not instrumented: a span that lasts as long as the stream is open tells
		// nobody anything.
		s.stream = &http.Client{Transport: transport}
		if s.HTTP != nil {
			s.stream = &http.Client{Transport: s.HTTP.Transport}
		}
	})
	return s.client, s.stream
}

// guardedDial lets the server the administrator named be anywhere, and keeps every
// other host the session sends us to off internal addresses.
//
// The session resource is the server's to write. It names the API, download, upload
// and push URLs, and a hostile or compromised server could point downloadUrl at the
// cloud metadata service or some other internal endpoint. The connector would fetch
// it with the mailbox credential and hand the body to the engine as a message, where
// it would be readable in the dashboard.
//
// The configured host itself is exempt, because Stalwart on the same Docker network
// or on localhost is the ordinary deployment. Other hosts may be anything public,
// which keeps Fastmail working: it serves downloads from a different domain from its
// API.
//
// Checked at dial time against the address actually connected to, so a hostname that
// resolves somewhere public for the check and somewhere internal for the connection
// gets nowhere, and redirects are covered without a separate hook.
func (s *JMAPSource) guardedDial() func(ctx context.Context, network, addr string) (net.Conn, error) {
	// Host and port. The host alone would let a session aim at another service on
	// the same machine, which matters most when that machine is internal.
	trusted := ""
	if u, err := s.sessionURL(); err == nil {
		port := u.Port()
		if port == "" {
			port = "443"
			if u.Scheme == "http" {
				port = "80"
			}
		}
		trusted = strings.ToLower(net.JoinHostPort(u.Hostname(), port))
	}
	open := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	guarded := &net.Dialer{
		Timeout: 30 * time.Second, KeepAlive: 30 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			ip, err := netip.ParseAddr(host)
			if err != nil {
				return err
			}
			if internalAddr(ip) {
				return fmt.Errorf("jmap: the session pointed at %s, an internal address, "+
					"on a host other than the configured server", ip)
			}
			return nil
		},
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if trusted != "" && strings.EqualFold(addr, trusted) {
			return open.DialContext(ctx, network, addr)
		}
		return guarded.DialContext(ctx, network, addr)
	}
}

// cgnat is RFC 6598 shared address space, which netip doesn't classify.
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

func internalAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() ||
		cgnat.Contains(ip)
}

// sessionURL turns what an administrator typed into the session resource's URL.
func (s *JMAPSource) sessionURL() (*url.URL, error) {
	raw := strings.TrimSpace(s.URL)
	if raw == "" {
		return nil, errors.New("jmap: no server URL")
	}
	if !strings.Contains(raw, "://") {
		scheme := "https://"
		if s.PlainHTTP {
			scheme = "http://"
		}
		raw = scheme + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("jmap: server URL: %w", err)
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = "/.well-known/jmap"
	}
	if err := s.checkScheme(u); err != nil {
		return nil, err
	}
	return u, nil
}

// checkScheme refuses to send the credential in the clear unless told to.
//
// Applied to every URL the session hands back as well as to the one typed in. A
// server behind a TLS-terminating proxy that hasn't been told its public URL will
// advertise http:// URLs for its API, and following them would put the password on
// the wire on every request, silently.
//
// There's no host check, unlike the Graph source's continuation links. The session
// comes from the server we've just authenticated to, and it already has the
// credential. Fastmail also serves downloads from a different domain from its API,
// so a same-host rule would break a real provider to guard against nothing.
func (s *JMAPSource) checkScheme(u *url.URL) error {
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if s.PlainHTTP {
			return nil
		}
		return fmt.Errorf("jmap: %s is plain HTTP and would carry the credential unencrypted; "+
			"set TLS to none if that is really intended", u.Redacted())
	default:
		return fmt.Errorf("jmap: %q is not an HTTP URL", u.Redacted())
	}
}

func (s *JMAPSource) authorize(req *http.Request) {
	if s.Token != nil {
		req.Header.Set("Authorization", "Bearer "+s.Token())
		return
	}
	if s.Username != "" {
		req.SetBasicAuth(s.Username, s.Password)
	} else {
		req.Header.Set("Authorization", "Bearer "+s.Password)
	}
}

// Run watches the mailbox until the context is cancelled, reconnecting with a backoff.
func (s *JMAPSource) Run(ctx context.Context, deliver Deliver) error {
	backoff := time.Second
	for ctx.Err() == nil {
		err := s.session(ctx, deliver)
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			log.Printf("jmap: %v; reconnecting in %s", err, backoff)
			s.reportHealth(context.WithoutCancel(ctx), 0, err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(backoff):
		}
		if backoff *= 2; backoff > 5*time.Minute {
			backoff = 5 * time.Minute
		}
	}
	return nil
}

func (s *JMAPSource) session(ctx context.Context, deliver Deliver) error {
	c, err := s.connect(ctx)
	if err != nil {
		return err
	}
	box, err := c.findMailbox(ctx, s.mailbox())
	if err != nil {
		return err
	}
	log.Printf("jmap: watching %s in account %s", s.mailbox(), c.account)
	s.reportHealth(ctx, 0, nil)

	// The state is read before catching up, not after. Anything arriving during the
	// catch-up then shows up in the first round of changes. The other order would
	// lose it.
	state, err := c.emailState(ctx)
	if err != nil {
		return err
	}

	w := &jmapWatch{src: s, c: c, box: box, deliver: deliver, seen: map[string]struct{}{}}
	if err := w.catchUp(ctx); err != nil {
		return err
	}

	notify := make(chan struct{}, 1)
	pushCtx, stopPush := context.WithCancel(ctx)
	defer stopPush()
	switch {
	case s.NoPush:
		// Woken by Wake instead, if anything; otherwise polling alone.
	case c.session.EventSourceURL != "":
		go c.listen(pushCtx, notify)
	default:
		log.Printf("jmap: server offers no EventSource; polling every %s", s.interval())
	}

	tick := time.NewTicker(s.interval())
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-notify:
		case <-s.Wake:
		case <-tick.C:
		}
		if state, err = w.changes(ctx, state); err != nil {
			return err
		}
	}
}

// jmapWatch is one session's live state.
type jmapWatch struct {
	src     *JMAPSource
	c       *jmapClient
	box     string
	deliver Deliver

	// seen holds ids delivered in this session. Email/changes reports a message as
	// updated whenever anything about it changes, including a flag a rule action set
	// a moment ago, and without this every such change would send it to the engine
	// again. The engine would deduplicate it, but only after the upload.
	seen map[string]struct{}

	// retry holds ids whose delivery failed, usually because the engine was
	// unreachable. Email/changes won't mention them again unless they change, so
	// without this an engine restart would leave them unscanned until the next
	// reconnect.
	retry    []string
	attempts map[string]int
}

// again queues a failed id for the next round, up to a limit. A message the engine
// rejects outright would otherwise be retried every poll for as long as the
// connector runs.
func (w *jmapWatch) again(id string, err error) {
	if w.attempts == nil {
		w.attempts = map[string]int{}
	}
	w.attempts[id]++
	if w.attempts[id] > 5 {
		log.Printf("jmap: %s: giving up after %d attempts: %v", id, w.attempts[id]-1, err)
		delete(w.attempts, id)
		return
	}
	log.Printf("jmap: %s: %v", id, err)
	w.retry = append(w.retry, id)
}

// catchUp delivers everything unread in the mailbox, oldest first.
//
// The same starting point as IMAP: only unseen mail, so a restart doesn't re-read
// years of history. Anything older is what a backfill is for.
func (w *jmapWatch) catchUp(ctx context.Context) error {
	filter := map[string]any{"inMailbox": w.box, "notKeyword": "$seen"}
	ids, err := w.c.queryAll(ctx, filter)
	if err != nil {
		return fmt.Errorf("listing unread mail: %w", err)
	}
	return w.process(ctx, ids)
}

// changes delivers whatever has arrived since state and returns the new state.
func (w *jmapWatch) changes(ctx context.Context, state string) (string, error) {
	var ids []string
	for {
		var out struct {
			NewState       string   `json:"newState"`
			HasMoreChanges bool     `json:"hasMoreChanges"`
			Created        []string `json:"created"`
			Updated        []string `json:"updated"`
		}
		err := w.c.call1(ctx, "Email/changes", map[string]any{
			"accountId": w.c.account, "sinceState": state, "maxChanges": 256,
		}, &out)
		var me *jmapMethodError
		if errors.As(err, &me) && me.Type == "cannotCalculateChanges" {
			// The server has forgotten that far back, which happens after a long
			// outage. Start again from what's unread, which is what a fresh
			// connection would do anyway.
			log.Printf("jmap: server cannot calculate changes since %s; re-reading unread mail", state)
			fresh, err := w.c.emailState(ctx)
			if err != nil {
				return state, err
			}
			return fresh, w.catchUp(ctx)
		}
		if err != nil {
			return state, fmt.Errorf("asking for changes: %w", err)
		}
		// Updated as well as created, because a message moved into the watched
		// mailbox by a server-side rule is an update to an existing email.
		ids = append(ids, out.Created...)
		ids = append(ids, out.Updated...)
		state = out.NewState
		if !out.HasMoreChanges {
			break
		}
	}
	return state, w.process(ctx, ids)
}

// process delivers the messages among ids that are in the watched mailbox and unread.
func (w *jmapWatch) process(ctx context.Context, ids []string) error {
	ids = w.fresh(append(w.retry, ids...))
	w.retry = nil
	if len(ids) == 0 {
		return nil
	}
	metas, err := w.c.getMeta(ctx, ids)
	if err != nil {
		return err
	}
	keep := metas[:0]
	for _, m := range metas {
		if m.MailboxIDs[w.box] && !m.Keywords["$seen"] {
			keep = append(keep, m)
		}
	}
	var handled int64
	for start := 0; start < len(keep); start += deliverWindow {
		if ctx.Err() != nil {
			return nil
		}
		end := min(start+deliverWindow, len(keep))
		handled += int64(w.window(ctx, keep[start:end]))
	}
	if handled > 0 {
		w.src.reportHealth(ctx, handled, nil)
	}
	return nil
}

func (w *jmapWatch) fresh(ids []string) []string {
	// Bounded so a connector that runs for months doesn't grow without limit.
	// Clearing it costs at worst one duplicate upload per message still changing.
	if len(w.seen) > 20000 {
		w.seen = map[string]struct{}{}
	}
	out := make([]string, 0, len(ids))
	dup := map[string]bool{}
	for _, id := range ids {
		if _, ok := w.seen[id]; ok || dup[id] {
			continue
		}
		dup[id] = true
		out = append(out, id)
	}
	return out
}

// window downloads a few messages, analyses them together, then acts on the verdicts
// in order. See IMAPSource.processWindow for why the window is small.
func (w *jmapWatch) window(ctx context.Context, metas []jmapEmail) int {
	msgs := make([]RawMessage, len(metas))
	fetchErrs := make([]error, len(metas))
	for i, m := range metas {
		raw, err := w.c.download(ctx, m.BlobID)
		if err != nil {
			fetchErrs[i] = err
			continue
		}
		msgs[i] = RawMessage{
			Raw: raw, Source: "jmap", Mailbox: w.src.mailbox(), MailboxID: w.src.MailboxID,
			ProviderID: m.ID, ReceivedAt: m.receivedAt(),
		}
	}

	verdicts := make([]*Verdict, len(metas))
	errs := make([]error, len(metas))
	var wg sync.WaitGroup
	for i := range metas {
		if fetchErrs[i] != nil {
			continue
		}
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			verdicts[i], errs[i] = w.deliver(ctx, msgs[i])
		}(i)
	}
	wg.Wait()

	for i, m := range metas {
		switch {
		case errors.Is(fetchErrs[i], errJMAPGone):
			// Deleted or moved between the listing and the download.
		case fetchErrs[i] != nil:
			w.again(m.ID, fetchErrs[i])
		case errs[i] != nil:
			w.again(m.ID, errs[i])
		default:
			w.seen[m.ID] = struct{}{}
			delete(w.attempts, m.ID)
			if v := verdicts[i]; v != nil && v.Actionable() && w.src.Remediate {
				if err := w.quarantine(ctx, m.ID, v); err != nil {
					log.Printf("jmap: %s: quarantining: %v", m.ID, err)
				}
			}
		}
	}
	return len(metas)
}

// quarantine destroys the message. The engine already holds its bytes, as with IMAP;
// see IMAPSource.quarantine for why the order matters.
func (w *jmapWatch) quarantine(ctx context.Context, id string, v *Verdict) error {
	if err := w.c.destroy(ctx, []string{id}); err != nil {
		return err
	}
	log.Printf("jmap: removed %s from %s (%s)", v.MessageID, w.src.mailbox(), describe(v))
	return w.src.Engine.RecordAction(ctx, v.MessageID, "quarantine", describe(v), "lazaret-ingest/jmap")
}

// Remove destroys a message by Message-ID, without the held copy to compare against.
//
// Only reached for a quarantine forced without custody, since the engine sends a
// digest whenever it holds the bytes. With nothing but a sender-chosen id to go on,
// it stays inside the watched mailbox, the same scope IMAP has. See RemoveExact.
func (s *JMAPSource) Remove(ctx context.Context, messageID string) error {
	return s.RemoveExact(ctx, messageID, "")
}

// RemoveExact destroys the copies of a message that are byte-identical to the held
// one, wherever in the account they are.
//
// The whole account, not just the watched mailbox. A recipient who filed the
// message into a project folder before the analyst got to it still has it, and IMAP
// can't help there because it only sees the selected folder. JMAP ids aren't tied to
// a folder, so this can. What keeps that safe is the content match: an attacker who
// reused the Message-ID of something in the user's Sent folder doesn't get it
// destroyed, because its bytes differ. See sameContent.
//
// Email/set destroy is permanent, with no trash in between. Not finding the message
// is success, as with the other sources.
func (s *JMAPSource) RemoveExact(ctx context.Context, messageID, digest string) error {
	c, err := s.connect(ctx)
	if err != nil {
		return err
	}
	found, err := c.findEmails(ctx, messageID)
	if err != nil || len(found) == 0 {
		return err
	}
	var ids []string
	if digest != "" {
		if ids, err = c.sameContent(ctx, found, digest); err != nil {
			return err
		}
	} else {
		box, err := c.findMailbox(ctx, s.mailbox())
		if err != nil {
			return err
		}
		for _, m := range found {
			if m.MailboxIDs[box] {
				ids = append(ids, m.ID)
			}
		}
	}
	if len(ids) == 0 {
		if len(found) > 0 {
			log.Printf("jmap: %d message(s) share the Message-ID %s but none is the quarantined one; left alone",
				len(found), messageID)
		}
		return nil
	}
	if err := c.destroy(ctx, ids); err != nil {
		return err
	}
	log.Printf("jmap: removed %s (%d cop%s)", messageID, len(ids), plural(len(ids), "y", "ies"))
	return nil
}

// Restore uploads the held bytes and imports them into the watched mailbox, unread.
//
// Like IMAP's APPEND, it arrives as new mail. Email/import could set the original
// receivedAt and slot it back into place in the list, but a released message that
// appears three screens down is a message the recipient never notices was released.
func (s *JMAPSource) Restore(ctx context.Context, messageID string, raw []byte) error {
	if len(raw) == 0 {
		return errors.New("nothing to restore: no message bytes")
	}
	c, err := s.connect(ctx)
	if err != nil {
		return err
	}
	// Releasing twice shouldn't produce two copies. Matched on content, so an
	// unrelated message that borrowed the Message-ID can't stop a release.
	found, err := c.findEmails(ctx, messageID)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(raw)
	if same, err := c.sameContent(ctx, found, hex.EncodeToString(sum[:])); err != nil {
		return err
	} else if len(same) > 0 {
		log.Printf("jmap: %s is already in the account", messageID)
		return nil
	}
	box, err := c.findMailbox(ctx, s.mailbox())
	if err != nil {
		return err
	}
	blob, err := c.upload(ctx, raw)
	if err != nil {
		return err
	}
	var out struct {
		Created    map[string]json.RawMessage `json:"created"`
		NotCreated map[string]jmapSetError    `json:"notCreated"`
	}
	err = c.call1(ctx, "Email/import", map[string]any{
		"accountId": c.account,
		"emails": map[string]any{"r": map[string]any{
			"blobId": blob, "mailboxIds": map[string]bool{box: true},
			"keywords": map[string]bool{}, "receivedAt": time.Now().UTC().Format(time.RFC3339),
		}},
	}, &out)
	if err != nil {
		return fmt.Errorf("importing: %w", err)
	}
	if e, ok := out.NotCreated["r"]; ok {
		return fmt.Errorf("importing: %s", e)
	}
	log.Printf("jmap: restored %s to %s", messageID, s.mailbox())
	return nil
}

// ----------------------------------------------------------------------------
// The protocol client.

type jmapSession struct {
	APIURL          string                     `json:"apiUrl"`
	DownloadURL     string                     `json:"downloadUrl"`
	UploadURL       string                     `json:"uploadUrl"`
	EventSourceURL  string                     `json:"eventSourceUrl"`
	PrimaryAccounts map[string]string          `json:"primaryAccounts"`
	Capabilities    map[string]json.RawMessage `json:"capabilities"`
}

type jmapClient struct {
	src     *JMAPSource
	http    *http.Client
	stream  *http.Client
	base    *url.URL
	session jmapSession
	account string
}

// connect fetches the session resource and picks the mail account.
//
// Done per session and per remediation rather than cached, because the session is
// where a server announces moved endpoints and it's one small GET.
func (s *JMAPSource) connect(ctx context.Context) (*jmapClient, error) {
	u, err := s.sessionURL()
	if err != nil {
		return nil, err
	}
	hc, stream := s.clients()
	c := &jmapClient{src: s, http: hc, stream: stream, base: u}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	s.authorize(req)
	req.Header.Set("Accept", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("jmap: fetching the session: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return nil, fmt.Errorf("jmap: the server refused the credentials (%s)", resp.Status)
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("jmap: fetching the session from %s: %s", u.Redacted(), resp.Status)
	}
	if err := json.Unmarshal(body, &c.session); err != nil {
		return nil, fmt.Errorf("jmap: %s did not return a JMAP session: %w", u.Redacted(), err)
	}
	if _, ok := c.session.Capabilities[jmapMail]; !ok {
		return nil, errors.New("jmap: the server does not offer JMAP Mail (RFC 8621)")
	}
	c.account = c.session.PrimaryAccounts[jmapMail]
	if s.Account != "" {
		c.account = s.Account
	}
	if c.account == "" {
		return nil, errors.New("jmap: the session names no primary mail account for these credentials")
	}

	// Resolved against the session URL (they may be relative), moved onto the
	// configured server where they name the server's own public hostname, and held
	// to the same scheme rule.
	//
	// The move is for Stalwart, and anything like it. Once set up, Stalwart
	// advertises absolute URLs on its configured public hostname, which is often
	// not how Lazaret reaches it: a container name, localhost, an internal IP. The
	// public name may not resolve from here at all. So when the API isn't on the
	// host the administrator gave us, every advertised URL on the API's host is
	// taken to mean "this server" and moved to the address we were given. A
	// provider whose API is on the configured host (Fastmail) is left alone,
	// including its separate download domain.
	urls := []*string{&c.session.APIURL, &c.session.DownloadURL, &c.session.UploadURL, &c.session.EventSourceURL}
	abs := make([]*url.URL, len(urls))
	for i, p := range urls {
		if *p == "" {
			continue
		}
		// The templates contain braces, which url.Parse accepts in a path.
		ref, err := url.Parse(*p)
		if err != nil {
			return nil, fmt.Errorf("jmap: session URL %q: %w", *p, err)
		}
		abs[i] = resp.Request.URL.ResolveReference(ref)
	}
	if api := abs[0]; api != nil && !strings.EqualFold(api.Host, u.Host) {
		advertised := api.Host
		for _, a := range abs {
			if a != nil && strings.EqualFold(a.Host, advertised) {
				a.Scheme, a.Host = u.Scheme, u.Host
			}
		}
		s.noteRewrite(advertised, u.Host)
	}
	for i, p := range urls {
		if abs[i] == nil {
			continue
		}
		if err := s.checkScheme(abs[i]); err != nil {
			return nil, err
		}
		*p = unescapeTemplate(abs[i].String())
	}
	if c.session.APIURL == "" || c.session.DownloadURL == "" {
		return nil, errors.New("jmap: the session is missing apiUrl or downloadUrl")
	}
	return c, nil
}

// unescapeTemplate undoes url.URL's escaping of template braces, so {blobId} is
// still there to be replaced.
func unescapeTemplate(s string) string {
	return strings.NewReplacer("%7B", "{", "%7D", "}", "%7b", "{", "%7d", "}").Replace(s)
}

// expand fills an RFC 6570 level-1 template, which is all JMAP uses.
func expand(tmpl string, vars map[string]string) string {
	for k, v := range vars {
		tmpl = strings.ReplaceAll(tmpl, "{"+k+"}", url.PathEscape(v))
	}
	return tmpl
}

type jmapMethodError struct {
	Type        string `json:"type"`
	Description string `json:"description"`
}

func (e *jmapMethodError) Error() string {
	if e.Description != "" {
		return e.Type + ": " + e.Description
	}
	return e.Type
}

type jmapSetError struct {
	Type        string `json:"type"`
	Description string `json:"description"`
}

func (e jmapSetError) String() string {
	if e.Description != "" {
		return e.Type + ": " + e.Description
	}
	return e.Type
}

// call1 makes a single method call and decodes its response into out.
func (c *jmapClient) call1(ctx context.Context, method string, args any, out any) error {
	resps, err := c.callBatch(ctx, []jmapCall{{Method: method, Args: args}})
	if err != nil {
		return err
	}
	if resps[0].Err != nil {
		return resps[0].Err
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(resps[0].Body, out)
}

type jmapCall struct {
	Method string
	Args   any
}

// jmapResult is one method's answer: its body, or the method-level error.
type jmapResult struct {
	Body json.RawMessage
	Err  *jmapMethodError
}

// callBatch sends several method calls in one request, answering them in order.
//
// The request fails as a whole only for transport and request-level errors. A
// method that fails comes back as that result's Err, so one deleted account in a
// batch of sixteen doesn't hide the other fifteen.
func (c *jmapClient) callBatch(ctx context.Context, calls []jmapCall) ([]jmapResult, error) {
	method := calls[0].Method
	invocations := make([]any, len(calls))
	for i, call := range calls {
		invocations[i] = []any{call.Method, call.Args, strconv.Itoa(i)}
	}
	body, err := json.Marshal(map[string]any{
		"using":       []string{jmapCore, jmapMail},
		"methodCalls": invocations,
	})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.session.APIURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	c.src.authorize(req)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	payload, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		// Request-level errors are RFC 7807 problem details.
		var p struct {
			Type, Detail string
		}
		_ = json.Unmarshal(payload, &p)
		if p.Detail != "" {
			return nil, fmt.Errorf("%s: %s (%s)", method, p.Detail, resp.Status)
		}
		return nil, fmt.Errorf("%s: %s", method, resp.Status)
	}
	var r struct {
		MethodResponses [][3]json.RawMessage `json:"methodResponses"`
	}
	if err := json.Unmarshal(payload, &r); err != nil {
		return nil, fmt.Errorf("%s: decoding the response: %w", method, err)
	}
	out := make([]jmapResult, len(calls))
	answered := make([]bool, len(calls))
	for _, mr := range r.MethodResponses {
		var name, id string
		_ = json.Unmarshal(mr[0], &name)
		_ = json.Unmarshal(mr[2], &id)
		i, err := strconv.Atoi(id)
		if err != nil || i < 0 || i >= len(calls) || answered[i] {
			continue
		}
		answered[i] = true
		if name == "error" {
			var me jmapMethodError
			_ = json.Unmarshal(mr[1], &me)
			out[i].Err = &me
			continue
		}
		out[i].Body = mr[1]
	}
	for i, ok := range answered {
		if !ok {
			out[i].Err = &jmapMethodError{Type: "noResponse", Description: "the server did not answer " + calls[i].Method}
		}
	}
	return out, nil
}

// emailState is the account's current Email state, from a get that asks for nothing.
func (c *jmapClient) emailState(ctx context.Context) (string, error) {
	var out struct {
		State string `json:"state"`
	}
	if err := c.call1(ctx, "Email/get", map[string]any{
		"accountId": c.account, "ids": []string{}, "properties": []string{"id"},
	}, &out); err != nil {
		return "", fmt.Errorf("reading the mail state: %w", err)
	}
	return out.State, nil
}

type jmapMailbox struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	ParentID string `json:"parentId"`
	Role     string `json:"role"`
}

func (c *jmapClient) mailboxes(ctx context.Context) ([]jmapMailbox, error) {
	var out struct {
		List []jmapMailbox `json:"list"`
	}
	if err := c.call1(ctx, "Mailbox/get", map[string]any{
		"accountId": c.account, "ids": nil,
		"properties": []string{"id", "name", "parentId", "role"},
	}, &out); err != nil {
		return nil, fmt.Errorf("listing mailboxes: %w", err)
	}
	return out.List, nil
}

// findMailbox resolves a folder name to a mailbox id.
//
// INBOX is matched by role, because IMAP habits put "INBOX" in the folder field and
// a JMAP server is free to call its inbox "Inbox", or "Posteingang". Otherwise the
// full path is tried, then the bare name if exactly one mailbox has it.
func (c *jmapClient) findMailbox(ctx context.Context, folder string) (string, error) {
	boxes, err := c.mailboxes(ctx)
	if err != nil {
		return "", err
	}
	if strings.EqualFold(folder, "INBOX") {
		if id := byRole(boxes, "inbox"); id != "" {
			return id, nil
		}
	}
	byID := map[string]jmapMailbox{}
	for _, b := range boxes {
		byID[b.ID] = b
	}
	path := func(b jmapMailbox) string {
		parts := []string{b.Name}
		for seen := 0; b.ParentID != "" && seen < 32; seen++ {
			b = byID[b.ParentID]
			parts = append([]string{b.Name}, parts...)
		}
		return strings.Join(parts, "/")
	}
	var named []string
	for _, b := range boxes {
		if strings.EqualFold(path(b), folder) {
			return b.ID, nil
		}
		if strings.EqualFold(b.Name, folder) {
			named = append(named, b.ID)
		}
	}
	switch len(named) {
	case 1:
		return named[0], nil
	case 0:
		return "", fmt.Errorf("jmap: no mailbox called %q", folder)
	default:
		return "", fmt.Errorf("jmap: %d mailboxes are called %q; give the full path, e.g. Parent/%s",
			len(named), folder, folder)
	}
}

func byRole(boxes []jmapMailbox, role string) string {
	for _, b := range boxes {
		if b.Role == role {
			return b.ID
		}
	}
	return ""
}

// queryAll returns every matching id, oldest first, a page at a time.
func (c *jmapClient) queryAll(ctx context.Context, filter map[string]any) ([]string, error) {
	var ids []string
	for {
		page, err := c.queryPage(ctx, filter, len(ids), 256, true)
		if err != nil {
			return nil, err
		}
		ids = append(ids, page...)
		if len(page) < 256 {
			return ids, nil
		}
	}
}

func (c *jmapClient) queryPage(ctx context.Context, filter map[string]any, position, limit int, ascending bool) ([]string, error) {
	var out struct {
		IDs []string `json:"ids"`
	}
	args := map[string]any{
		"accountId": c.account,
		"sort":      []map[string]any{{"property": "receivedAt", "isAscending": ascending}},
		"position":  position, "limit": limit,
	}
	if filter != nil {
		args["filter"] = filter
	}
	err := c.call1(ctx, "Email/query", args, &out)
	return out.IDs, err
}

type jmapEmail struct {
	ID         string          `json:"id"`
	BlobID     string          `json:"blobId"`
	MailboxIDs map[string]bool `json:"mailboxIds"`
	Keywords   map[string]bool `json:"keywords"`
	ReceivedAt string          `json:"receivedAt"`
	MessageID  []string        `json:"messageId"`
}

func (m jmapEmail) receivedAt() time.Time {
	if t, err := time.Parse(time.RFC3339, m.ReceivedAt); err == nil {
		return t.UTC()
	}
	return time.Now().UTC()
}

// getMeta reads what's needed to decide about a message without reading the message.
func (c *jmapClient) getMeta(ctx context.Context, ids []string) ([]jmapEmail, error) {
	var all []jmapEmail
	for start := 0; start < len(ids); start += 256 {
		end := min(start+256, len(ids))
		var out struct {
			List []jmapEmail `json:"list"`
		}
		if err := c.call1(ctx, "Email/get", map[string]any{
			"accountId": c.account, "ids": ids[start:end],
			"properties": []string{"id", "blobId", "mailboxIds", "keywords", "receivedAt", "messageId"},
		}, &out); err != nil {
			return nil, fmt.Errorf("reading messages: %w", err)
		}
		all = append(all, out.List...)
	}
	return all, nil
}

var errJMAPGone = errors.New("message is no longer there")

// download fetches a message's raw bytes. Downloading doesn't set $seen.
func (c *jmapClient) download(ctx context.Context, blobID string) ([]byte, error) {
	u := expand(c.session.DownloadURL, map[string]string{
		"accountId": c.account, "blobId": blobID, "type": "message/rfc822", "name": "message.eml",
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	c.src.authorize(req)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("downloading: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, errJMAPGone
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("downloading: %s", resp.Status)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return nil, fmt.Errorf("downloading: %w", err)
	}
	if len(raw) == 0 {
		return nil, errors.New("downloading: empty body")
	}
	return raw, nil
}

func (c *jmapClient) upload(ctx context.Context, raw []byte) (string, error) {
	if c.session.UploadURL == "" {
		return "", errors.New("jmap: the server offers no upload URL, so a message cannot be put back")
	}
	u := expand(c.session.UploadURL, map[string]string{"accountId": c.account})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(raw))
	if err != nil {
		return "", err
	}
	c.src.authorize(req)
	req.Header.Set("Content-Type", "message/rfc822")
	resp, err := c.http.Do(req)
	if err != nil {
		return "", fmt.Errorf("uploading: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return "", fmt.Errorf("uploading: %s", resp.Status)
	}
	var out struct {
		BlobID string `json:"blobId"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil || out.BlobID == "" {
		return "", fmt.Errorf("uploading: no blob id in the response")
	}
	return out.BlobID, nil
}

// recentScan is how many of the account's newest emails findByMessageID reads when
// it can't trust the search index. See there.
const recentScan = 2000

// findByMessageID finds every email in the account with this Message-ID.
//
// Two lookups, merged, because the obvious one isn't reliable enough to act on.
//
// The header filter is the obvious one, but on Stalwart (and probably others) it's
// answered from the full-text index, which is built in the background. A message
// delivered seconds ago may not be in it yet, and a Stalwart without a working search
// store returns nothing at all for any text filter. Remove treats "not found" as
// "already gone", so an empty answer here would report a quarantine as done while
// the message sat in the inbox. That was measured on a real Stalwart, not guessed.
//
// So the newest recentScan emails are also read directly, sorted by receivedAt,
// which needs no text index. Remediation is nearly always about recent mail, and the
// index has usually caught up by the time anything older is acted on.
//
// The header filter is also a substring match, so <abc@x> would find <zabc@x>. Every
// candidate is checked against the parsed messageId before it's returned, because
// the caller is usually about to destroy what it gets back.
func (c *jmapClient) findByMessageID(ctx context.Context, messageID string) ([]string, error) {
	found, err := c.findEmails(ctx, messageID)
	ids := make([]string, len(found))
	for i, m := range found {
		ids[i] = m.ID
	}
	return ids, err
}

// findEmails is findByMessageID with each match's metadata, for callers that need to
// narrow the matches further.
func (c *jmapClient) findEmails(ctx context.Context, messageID string) ([]jmapEmail, error) {
	bare := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(messageID), "<"), ">")
	if bare == "" {
		return nil, errors.New("jmap: empty Message-ID")
	}
	candidates, err := c.queryAll(ctx, map[string]any{"header": []string{"Message-ID", bare}})
	if err != nil {
		// Logged and carried on with the scan: a server that rejects the filter
		// outright is as unhelpful as one that answers it from an empty index.
		log.Printf("jmap: header search for %s: %v", messageID, err)
		candidates = nil
	}
	for pos := 0; pos < recentScan; pos += 500 {
		page, err := c.queryPage(ctx, nil, pos, 500, false)
		if err != nil {
			return nil, fmt.Errorf("listing recent mail: %w", err)
		}
		candidates = append(candidates, page...)
		if len(page) < 500 {
			break
		}
	}
	if len(candidates) == 0 {
		return nil, nil
	}
	metas, err := c.getMeta(ctx, dedupe(candidates))
	if err != nil {
		return nil, err
	}
	var found []jmapEmail
	for _, m := range metas {
		for _, id := range m.MessageID {
			if id == bare {
				found = append(found, m)
				break
			}
		}
	}
	return found, nil
}

// sameContent keeps the emails whose raw bytes hash to digest (SHA-256, hex).
//
// The Message-ID is chosen by the sender, so on its own it says nothing about which
// message is meant. An attacker can send a message reusing the Message-ID of one the
// recipient sent, or of a newsletter they read, and a removal keyed on the id would
// destroy those too. The engine holds the quarantined message's bytes, so a copy
// can be matched on what it is rather than what it claims to be.
func (c *jmapClient) sameContent(ctx context.Context, emails []jmapEmail, digest string) ([]string, error) {
	var ids []string
	for _, m := range emails {
		raw, err := c.download(ctx, m.BlobID)
		if errors.Is(err, errJMAPGone) {
			continue
		}
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(raw)
		if hex.EncodeToString(sum[:]) == digest {
			ids = append(ids, m.ID)
		}
	}
	return ids, nil
}

func dedupe(ids []string) []string {
	seen := make(map[string]bool, len(ids))
	out := ids[:0]
	for _, id := range ids {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

// destroy deletes emails permanently. One already gone counts as done.
func (c *jmapClient) destroy(ctx context.Context, ids []string) error {
	var out struct {
		NotDestroyed map[string]jmapSetError `json:"notDestroyed"`
	}
	if err := c.call1(ctx, "Email/set", map[string]any{
		"accountId": c.account, "destroy": ids,
	}, &out); err != nil {
		return fmt.Errorf("destroying: %w", err)
	}
	return setFailures("destroying", out.NotDestroyed)
}

// update applies one patch to several emails.
func (c *jmapClient) update(ctx context.Context, ids []string, patch map[string]any) error {
	upd := make(map[string]any, len(ids))
	for _, id := range ids {
		upd[id] = patch
	}
	var out struct {
		NotUpdated map[string]jmapSetError `json:"notUpdated"`
	}
	if err := c.call1(ctx, "Email/set", map[string]any{
		"accountId": c.account, "update": upd,
	}, &out); err != nil {
		return fmt.Errorf("updating: %w", err)
	}
	return setFailures("updating", out.NotUpdated)
}

func setFailures(what string, failed map[string]jmapSetError) error {
	var msgs []string
	for id, e := range failed {
		if e.Type == "notFound" {
			continue
		}
		msgs = append(msgs, id+": "+e.String())
	}
	if len(msgs) == 0 {
		return nil
	}
	return fmt.Errorf("%s: %s", what, strings.Join(msgs, "; "))
}

// listen holds the EventSource stream open and signals notify on every state change,
// reconnecting when it drops. It never returns an error: polling carries on
// regardless, so a broken stream costs latency and nothing else.
func (c *jmapClient) listen(ctx context.Context, notify chan<- struct{}) {
	backoff := time.Second
	for ctx.Err() == nil {
		start := time.Now()
		err := c.listenOnce(ctx, notify)
		if ctx.Err() != nil {
			return
		}
		if time.Since(start) > time.Minute {
			backoff = time.Second
		}
		log.Printf("jmap: push stream ended (%v); reopening in %s, polling meanwhile", err, backoff)
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff *= 2; backoff > 5*time.Minute {
			backoff = 5 * time.Minute
		}
	}
}

// pingSeconds is how often the server is asked to send a keep-alive. Three missed
// pings and the stream is treated as dead, which catches a proxy that has silently
// stopped forwarding without closing the connection.
const pingSeconds = 60

func (c *jmapClient) listenOnce(ctx context.Context, notify chan<- struct{}) error {
	u := expand(c.session.EventSourceURL, map[string]string{
		"types": "Email", "closeafter": "no", "ping": fmt.Sprint(pingSeconds),
	})
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	c.src.authorize(req)
	req.Header.Set("Accept", "text/event-stream")
	resp, err := c.stream.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("opening: %s", resp.Status)
	}

	quiet := time.AfterFunc(3*pingSeconds*time.Second, cancel)
	defer quiet.Stop()

	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	event := ""
	for sc.Scan() {
		quiet.Reset(3 * pingSeconds * time.Second)
		line := sc.Text()
		switch {
		case line == "":
			event = ""
		case strings.HasPrefix(line, "event:"):
			event = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
		case strings.HasPrefix(line, "data:") && (event == "state" || event == ""):
			// Unnamed events default to "message" in the SSE spec, but some servers
			// send state changes that way, and a spare look costs one request.
			select {
			case notify <- struct{}{}:
			default:
			}
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	return io.EOF
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
