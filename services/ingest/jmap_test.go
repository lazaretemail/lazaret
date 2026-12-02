// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// These cover the decisions this connector makes, against a deliberately small fake.
// Whether real servers answer the way the fake does is what jmap_live_test.go is for.

// fakeJMAP is just enough of a server: one account, a handful of mailboxes, emails held
// in memory.
type fakeJMAP struct {
	mu        sync.Mutex
	emails    map[string]*fakeEmail
	blobs     map[string][]byte
	state     int
	destroyed []string
	srv       *httptest.Server

	// noSearch makes every header filter match nothing, as a Stalwart without a
	// working full-text index does.
	noSearch bool
}

type fakeEmail struct {
	id, blob, messageID string
	mailboxes           map[string]bool
	keywords            map[string]bool
	received            time.Time
}

var fakeBoxes = []jmapMailbox{
	{ID: "mb-in", Name: "Inbox", Role: "inbox"},
	{ID: "mb-junk", Name: "Junk Mail", Role: "junk"},
	{ID: "mb-proj", Name: "Projects"},
	{ID: "mb-proj-a", Name: "Alpha", ParentID: "mb-proj"},
	{ID: "mb-clients", Name: "Clients"},
	{ID: "mb-other-a", Name: "Alpha", ParentID: "mb-clients"},
}

func newFakeJMAP(t *testing.T) *fakeJMAP {
	f := &fakeJMAP{emails: map[string]*fakeEmail{}, blobs: map[string][]byte{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/jmap", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/jmap/session", http.StatusTemporaryRedirect)
	})
	mux.HandleFunc("GET /jmap/session", func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u != "watch" || p != "pw" {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{
			"capabilities":    map[string]any{jmapCore: map[string]any{}, jmapMail: map[string]any{}},
			"primaryAccounts": map[string]string{jmapMail: "acc1"},
			// Relative, as Stalwart serves them.
			"apiUrl":         "/jmap/",
			"downloadUrl":    "/jmap/download/{accountId}/{blobId}/{name}?accept={type}",
			"uploadUrl":      "/jmap/upload/{accountId}/",
			"eventSourceUrl": "",
		})
	})
	mux.HandleFunc("POST /jmap/", f.api)
	mux.HandleFunc("GET /jmap/download/acc1/{blob}/{name}", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		b, ok := f.blobs[r.PathValue("blob")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(b)
	})
	mux.HandleFunc("POST /jmap/upload/acc1/", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		id := "up" + itoa(len(f.blobs)+1)
		f.blobs[id] = b
		f.mu.Unlock()
		json.NewEncoder(w).Encode(map[string]string{"blobId": id})
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeJMAP) add(id, messageID, box string, seen bool, at time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	kw := map[string]bool{}
	if seen {
		kw["$seen"] = true
	}
	f.emails[id] = &fakeEmail{id: id, blob: "b-" + id, messageID: messageID,
		mailboxes: map[string]bool{box: true}, keywords: kw, received: at}
	f.blobs["b-"+id] = []byte("Message-ID: <" + messageID + ">\r\nSubject: " + id + "\r\n\r\nhi\r\n")
	f.state++
}

func (f *fakeJMAP) api(w http.ResponseWriter, r *http.Request) {
	var req struct {
		MethodCalls [][3]json.RawMessage `json:"methodCalls"`
	}
	json.NewDecoder(r.Body).Decode(&req)
	var name string
	json.Unmarshal(req.MethodCalls[0][0], &name)
	var args map[string]any
	json.Unmarshal(req.MethodCalls[0][1], &args)

	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string]any{}
	switch name {
	case "Mailbox/get":
		out["list"] = fakeBoxes
	case "Email/get":
		out["state"] = itoa(f.state)
		var list []map[string]any
		for _, id := range args["ids"].([]any) {
			if e, ok := f.emails[id.(string)]; ok {
				list = append(list, map[string]any{
					"id": e.id, "blobId": e.blob, "mailboxIds": e.mailboxes, "keywords": e.keywords,
					"receivedAt": e.received.Format(time.RFC3339), "messageId": []string{e.messageID},
				})
			}
		}
		out["list"] = list
	case "Email/query":
		filter, _ := args["filter"].(map[string]any)
		var ids []string
		for _, e := range f.sorted() {
			if box, ok := filter["inMailbox"].(string); ok && !e.mailboxes[box] {
				continue
			}
			if kw, ok := filter["notKeyword"].(string); ok && e.keywords[kw] {
				continue
			}
			if h, ok := filter["header"].([]any); ok && (f.noSearch || !strings.Contains(e.messageID, h[1].(string))) {
				continue
			}
			if a, ok := filter["after"].(string); ok {
				if t, _ := time.Parse(time.RFC3339, a); e.received.Before(t) {
					continue
				}
			}
			if b, ok := filter["before"].(string); ok {
				if t, _ := time.Parse(time.RFC3339, b); !e.received.Before(t) {
					continue
				}
			}
			ids = append(ids, e.id)
		}
		pos := int(args["position"].(float64))
		lim := int(args["limit"].(float64))
		ids = ids[min(pos, len(ids)):min(pos+lim, len(ids))]
		out["ids"] = ids
	case "Email/changes":
		// Coarse: everything is "updated". The connector has to filter anyway.
		var ids []string
		for id := range f.emails {
			ids = append(ids, id)
		}
		out["updated"] = ids
		out["newState"] = itoa(f.state)
	case "Email/set":
		if d, ok := args["destroy"].([]any); ok {
			nd := map[string]any{}
			for _, id := range d {
				if _, ok := f.emails[id.(string)]; !ok {
					nd[id.(string)] = map[string]string{"type": "notFound"}
					continue
				}
				delete(f.emails, id.(string))
				f.destroyed = append(f.destroyed, id.(string))
			}
			out["notDestroyed"] = nd
		}
		if u, ok := args["update"].(map[string]any); ok {
			for id, p := range u {
				e := f.emails[id]
				for k, v := range p.(map[string]any) {
					switch {
					case k == "mailboxIds":
						e.mailboxes = map[string]bool{}
						for b := range v.(map[string]any) {
							e.mailboxes[b] = true
						}
					case strings.HasPrefix(k, "keywords/"):
						e.keywords[strings.TrimPrefix(k, "keywords/")] = true
					}
				}
			}
		}
		f.state++
	case "Email/import":
		em := args["emails"].(map[string]any)["r"].(map[string]any)
		raw := string(f.blobs[em["blobId"].(string)])
		mid := strings.TrimSuffix(strings.SplitN(strings.TrimPrefix(raw, "Message-ID: <"), "\r\n", 2)[0], ">")
		id := "imp" + itoa(len(f.emails)+100)
		boxes := map[string]bool{}
		for b := range em["mailboxIds"].(map[string]any) {
			boxes[b] = true
		}
		f.emails[id] = &fakeEmail{id: id, blob: em["blobId"].(string), messageID: mid,
			mailboxes: boxes, keywords: map[string]bool{}, received: time.Now()}
		f.state++
		out["created"] = map[string]any{"r": map[string]string{"id": id}}
	}
	json.NewEncoder(w).Encode(map[string]any{
		"methodResponses": []any{[]any{name, out, "0"}},
	})
}

func (f *fakeJMAP) sorted() []*fakeEmail {
	var es []*fakeEmail
	for _, e := range f.emails {
		es = append(es, e)
	}
	for i := range es {
		for j := i + 1; j < len(es); j++ {
			if es[j].received.Before(es[i].received) {
				es[i], es[j] = es[j], es[i]
			}
		}
	}
	return es
}

func (f *fakeJMAP) source() *JMAPSource {
	return &JMAPSource{URL: f.srv.URL, Username: "watch", Password: "pw", PlainHTTP: true}
}

func TestJMAPSessionURL(t *testing.T) {
	cases := []struct {
		in    string
		plain bool
		want  string
		bad   bool
	}{
		{"mail.example.com", false, "https://mail.example.com/.well-known/jmap", false},
		{"https://mail.example.com/", false, "https://mail.example.com/.well-known/jmap", false},
		{"https://mail.example.com/jmap/session", false, "https://mail.example.com/jmap/session", false},
		{"localhost:8080", true, "http://localhost:8080/.well-known/jmap", false},
		// Typing http:// isn't consent to send a password in the clear.
		{"http://mail.example.com", false, "", true},
		{"", false, "", true},
	}
	for _, c := range cases {
		s := &JMAPSource{URL: c.in, PlainHTTP: c.plain}
		u, err := s.sessionURL()
		if c.bad {
			if err == nil {
				t.Errorf("%q: accepted, want refused", c.in)
			}
			continue
		}
		if err != nil || u.String() != c.want {
			t.Errorf("%q: got %v, %v; want %s", c.in, u, err, c.want)
		}
	}
}

// A TLS-terminating proxy in front of a server that thinks it's on plain HTTP
// advertises http:// endpoints. Following them would send the credential in the clear
// on every request after the first.
//
// It has to be the configured host itself advertised over http, which is what such a
// proxy produces. An http URL on some other name is moved onto the configured https
// server instead, so it never goes out in the clear either.
func TestJMAPRefusesAPlainHTTPSessionDowngrade(t *testing.T) {
	var self string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"capabilities":    map[string]any{jmapCore: map[string]any{}, jmapMail: map[string]any{}},
			"primaryAccounts": map[string]string{jmapMail: "a"},
			"apiUrl":          strings.Replace(self, "https://", "http://", 1) + "/jmap/",
			"downloadUrl":     self + "/d/{blobId}",
		})
	}))
	defer srv.Close()
	self = srv.URL
	s := &JMAPSource{URL: srv.URL, Password: "tok", HTTP: srv.Client()}
	_, err := s.connect(context.Background())
	if err == nil || !strings.Contains(err.Error(), "plain HTTP") {
		t.Fatalf("got %v, want a plain-HTTP refusal", err)
	}
}

func TestJMAPFindMailbox(t *testing.T) {
	f := newFakeJMAP(t)
	c, err := f.source().connect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"INBOX":          "mb-in", // by role, though the server calls it "Inbox"
		"inbox":          "mb-in",
		"Junk Mail":      "mb-junk",
		"Projects/Alpha": "mb-proj-a",
		"projects":       "mb-proj",
	}
	for in, want := range cases {
		if got, err := c.findMailbox(context.Background(), in); err != nil || got != want {
			t.Errorf("%q: got %q, %v; want %q", in, got, err, want)
		}
	}
	// Two mailboxes called Alpha: guessing would watch or file into the wrong one.
	if _, err := c.findMailbox(context.Background(), "Alpha"); err == nil {
		t.Error("ambiguous name resolved, want an error")
	}
	// And a name that doesn't exist is an error, never a creation.
	if _, err := c.findMailbox(context.Background(), "Nope"); err == nil {
		t.Error("missing mailbox resolved")
	}
}

// Removal with the held copy's digest takes every byte-identical copy in the account,
// filed or not, and nothing else: not a message whose Message-ID merely contains the
// one asked for, and not a different message that reused the Message-ID outright,
// which is the attack (an attacker reusing the id of something in the user's Sent).
func TestJMAPRemoveExactMatchesContent(t *testing.T) {
	f := newFakeJMAP(t)
	now := time.Now()
	f.add("inbox", "abc@x", "mb-in", false, now)
	f.add("filed", "abc@x", "mb-proj", true, now)
	f.add("sent", "abc@x", "mb-proj", true, now)
	f.add("similar", "zabc@x", "mb-in", false, now)
	held := []byte("Message-ID: <abc@x>\r\nSubject: the bad one\r\n\r\nhi\r\n")
	f.blobs["b-inbox"], f.blobs["b-filed"] = held, held // the same message, filed twice
	sum := sha256.Sum256(held)

	if err := f.source().RemoveExact(context.Background(), "<abc@x>", hex.EncodeToString(sum[:])); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]bool{"inbox": false, "filed": false, "sent": true, "similar": true} {
		if _, ok := f.emails[id]; ok != want {
			t.Errorf("%s present = %v, want %v", id, ok, want)
		}
	}
}

// Without the held copy there's only the sender-chosen id to go on, so removal stays
// in the watched mailbox, the scope IMAP has.
func TestJMAPRemoveWithoutContentStaysInTheMailbox(t *testing.T) {
	f := newFakeJMAP(t)
	now := time.Now()
	f.add("inbox", "abc@x", "mb-in", false, now)
	f.add("elsewhere", "abc@x", "mb-proj", true, now)
	if err := f.source().Remove(context.Background(), "<abc@x>"); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.emails["inbox"]; ok {
		t.Error("the inbox copy is still there")
	}
	if _, ok := f.emails["elsewhere"]; !ok {
		t.Error("removed a copy outside the watched mailbox on the strength of a Message-ID")
	}
}

func TestJMAPRestoreIsIdempotent(t *testing.T) {
	f := newFakeJMAP(t)
	raw := []byte("Message-ID: <rel@x>\r\nSubject: back\r\n\r\nhi\r\n")
	s := f.source()
	for range 2 {
		if err := s.Restore(context.Background(), "<rel@x>", raw); err != nil {
			t.Fatal(err)
		}
	}
	n := 0
	for _, e := range f.emails {
		if e.messageID == "rel@x" {
			n++
			if !e.mailboxes["mb-in"] || e.keywords["$seen"] {
				t.Errorf("restored into %v with %v; want the inbox, unread", e.mailboxes, e.keywords)
			}
		}
	}
	if n != 1 {
		t.Errorf("%d copies after releasing twice, want 1", n)
	}
}

func TestJMAPApply(t *testing.T) {
	f := newFakeJMAP(t)
	f.add("e1", "m1@x", "mb-in", false, time.Now())
	s := f.source()
	ctx := context.Background()

	if err := s.Apply(ctx, "flag", "<m1@x>", nil); err != nil {
		t.Fatal(err)
	}
	if !f.emails["e1"].keywords["$flagged"] {
		t.Error("not flagged")
	}
	if err := s.Apply(ctx, "spam", "<m1@x>", nil); err != nil {
		t.Fatal(err)
	}
	if !f.emails["e1"].mailboxes["mb-junk"] || f.emails["e1"].mailboxes["mb-in"] {
		t.Errorf("spam moved it to %v", f.emails["e1"].mailboxes)
	}
	if err := s.Apply(ctx, "move", "<m1@x>", map[string]string{"folder": "Does Not Exist"}); err == nil {
		t.Error("moved into a folder that doesn't exist")
	}
	// The trash role is absent from this account, and there is no name to guess.
	if err := s.Apply(ctx, "trash", "<m1@x>", nil); err == nil {
		t.Error("trashed with no trash mailbox")
	}
}

// The live loop: unread inbox mail is delivered once, read mail and other folders
// aren't, and a malicious verdict destroys the message only when remediation is on.
func TestJMAPDeliversUnreadInboxMailAndQuarantines(t *testing.T) {
	f := newFakeJMAP(t)
	base := time.Now().Add(-time.Hour)
	f.add("new", "new@x", "mb-in", false, base)
	f.add("bad", "bad@x", "mb-in", false, base.Add(time.Minute))
	f.add("read", "read@x", "mb-in", true, base)
	f.add("filed", "filed@x", "mb-proj", false, base)

	engine := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/actions") {
			return
		}
		json.NewEncoder(w).Encode(Verdict{MessageID: "<bad@x>", Verdict: "malicious"})
	}))
	defer engine.Close()

	var mu sync.Mutex
	var got []string
	deliver := func(ctx context.Context, m RawMessage) (*Verdict, error) {
		mu.Lock()
		got = append(got, m.ProviderID)
		mu.Unlock()
		if m.ProviderID == "bad" {
			return &Verdict{MessageID: "<bad@x>", Verdict: "malicious"}, nil
		}
		return &Verdict{Verdict: "clean"}, nil
	}

	s := f.source()
	s.Remediate = true
	s.Engine = NewEngine(engine.URL, "t", time.Second)
	c, err := s.connect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	w := &jmapWatch{src: s, c: c, box: "mb-in", deliver: deliver, seen: map[string]struct{}{}}
	if err := w.catchUp(context.Background()); err != nil {
		t.Fatal(err)
	}
	// A round of changes that reports everything again must not re-deliver.
	if _, err := w.changes(context.Background(), "0"); err != nil {
		t.Fatal(err)
	}

	if strings.Join(got, ",") != "new,bad" && strings.Join(got, ",") != "bad,new" {
		t.Errorf("delivered %v, want new and bad once each", got)
	}
	if strings.Join(f.destroyed, ",") != "bad" {
		t.Errorf("destroyed %v, want [bad]", f.destroyed)
	}
}

func TestJMAPWalkIsExactAndOrdered(t *testing.T) {
	f := newFakeJMAP(t)
	from := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	until := from.Add(time.Hour)
	f.add("before", "a@x", "mb-in", true, from.Add(-time.Second))
	f.add("first", "b@x", "mb-in", true, from)
	f.add("second", "c@x", "mb-in", false, from.Add(30*time.Minute))
	f.add("edge", "d@x", "mb-in", true, until) // until is exclusive
	f.add("elsewhere", "e@x", "mb-proj", true, from.Add(time.Minute))

	var got []string
	err := f.source().Walk(context.Background(), from, until, func(_ context.Context, m RawMessage) error {
		got = append(got, m.ProviderID)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, ",") != "first,second" {
		t.Errorf("walked %v, want [first second]", got)
	}
}

// Measured on Stalwart 1.1: with no search store, every header filter answers empty.
// Remove treats empty as "already gone", so without the recent-mail scan a quarantine
// would be reported done while the message stayed in the inbox.
func TestJMAPRemoveWorksWithoutASearchIndex(t *testing.T) {
	f := newFakeJMAP(t)
	f.noSearch = true
	f.add("e1", "fresh@x", "mb-in", false, time.Now())
	sum := sha256.Sum256(f.blobs["b-e1"])

	if err := f.source().RemoveExact(context.Background(), "<fresh@x>", hex.EncodeToString(sum[:])); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.emails["e1"]; ok {
		t.Fatal("still there; the lookup trusted an empty search")
	}
}

// A session from the configured server may not send the connector to an internal
// address on some other host. The configured server itself can be anywhere, which
// is why this test's server, on loopback, still works for the session fetch.
func TestJMAPSessionCannotPointAtInternalHosts(t *testing.T) {
	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/jmap" {
			json.NewEncoder(w).Encode(map[string]any{
				"capabilities":    map[string]any{jmapCore: map[string]any{}, jmapMail: map[string]any{}},
				"primaryAccounts": map[string]string{jmapMail: "a"},
				"apiUrl":          srvURL + "/api",
				// Same server, reached by a different name that also resolves to
				// loopback: not the configured host, so it's refused.
				"downloadUrl": strings.Replace(srvURL, "127.0.0.1", "localhost", 1) + "/d/{blobId}",
			})
			return
		}
		w.Write([]byte("secret"))
	}))
	defer srv.Close()
	srvURL = srv.URL

	s := &JMAPSource{URL: srv.URL, Password: "tok", PlainHTTP: true}
	c, err := s.connect(context.Background())
	if err != nil {
		t.Fatalf("the configured host on loopback should be allowed: %v", err)
	}
	if _, err := c.download(context.Background(), "b"); err == nil || !strings.Contains(err.Error(), "internal address") {
		t.Fatalf("download from another internal host: got %v, want a refusal", err)
	}
}

func TestInternalAddr(t *testing.T) {
	for _, a := range []string{"127.0.0.1", "::1", "10.1.2.3", "192.168.0.1", "172.16.0.1",
		"169.254.169.254", "fe80::1", "fd00::1", "100.64.0.1", "0.0.0.0", "::ffff:127.0.0.1"} {
		if !internalAddr(netip.MustParseAddr(a)) {
			t.Errorf("%s should be internal", a)
		}
	}
	for _, a := range []string{"8.8.8.8", "2606:4700::1111", "100.128.0.1"} {
		if internalAddr(netip.MustParseAddr(a)) {
			t.Errorf("%s should be public", a)
		}
	}
}

// A set-up Stalwart advertises absolute URLs on its public hostname, which Lazaret may
// not be able to reach. They're moved onto the configured server. A provider whose
// API is on the configured host keeps its other hosts, as Fastmail's downloads need.
func TestJMAPMovesAdvertisedURLsOntoTheConfiguredServer(t *testing.T) {
	for _, c := range []struct {
		name, api, download, wantAPIHost, wantDownloadHost string
	}{
		{"stalwart behind a public name", "https://mail.example.test/jmap/", "https://mail.example.test/d/{blobId}", "", ""},
		{"downloads elsewhere", "", "https://content.example.net/d/{blobId}", "", "content.example.net"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var self string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				api := c.api
				if api == "" {
					api = self + "/jmap/"
				}
				json.NewEncoder(w).Encode(map[string]any{
					"capabilities":    map[string]any{jmapCore: map[string]any{}, jmapMail: map[string]any{}},
					"primaryAccounts": map[string]string{jmapMail: "a"},
					"apiUrl":          api, "downloadUrl": c.download,
				})
			}))
			defer srv.Close()
			self = srv.URL
			s := &JMAPSource{URL: srv.URL, Password: "t", PlainHTTP: true, HTTP: srv.Client()}
			cl, err := s.connect(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			host := strings.TrimPrefix(srv.URL, "http://")
			wantAPI := c.wantAPIHost
			if wantAPI == "" {
				wantAPI = host
			}
			wantDL := c.wantDownloadHost
			if wantDL == "" {
				wantDL = host
			}
			if !strings.Contains(cl.session.APIURL, "//"+wantAPI+"/") {
				t.Errorf("apiUrl %s, want host %s", cl.session.APIURL, wantAPI)
			}
			if !strings.Contains(cl.session.DownloadURL, "//"+wantDL+"/") {
				t.Errorf("downloadUrl %s, want host %s", cl.session.DownloadURL, wantDL)
			}
		})
	}
}

// A pre-planted message with the same Message-ID but different content mustn't stop
// a release from putting the real one back.
func TestJMAPRestoreIgnoresAnImpostor(t *testing.T) {
	f := newFakeJMAP(t)
	f.add("impostor", "rel@x", "mb-in", false, time.Now())
	raw := []byte("Message-ID: <rel@x>\r\nSubject: the real one\r\n\r\nhi\r\n")
	if err := f.source().Restore(context.Background(), "<rel@x>", raw); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range f.emails {
		if e.messageID == "rel@x" {
			n++
		}
	}
	if n != 2 {
		t.Errorf("%d copies with that id, want the impostor and the restored one", n)
	}
}

// The dialer's exemption is for the configured host and port, not the host alone.
func TestJMAPTrustIsHostAndPort(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer other.Close()
	s := &JMAPSource{URL: srv.URL, PlainHTTP: true}
	dial := s.guardedDial()
	if c, err := dial(context.Background(), "tcp", strings.TrimPrefix(srv.URL, "http://")); err != nil {
		t.Fatalf("the configured server on loopback was refused: %v", err)
	} else {
		c.Close()
	}
	// Same host (127.0.0.1), different port: some other service on that machine.
	if _, err := dial(context.Background(), "tcp", strings.TrimPrefix(other.URL, "http://")); err == nil ||
		!strings.Contains(err.Error(), "internal address") {
		t.Errorf("another port on the configured host: got %v, want a refusal", err)
	}
}
