// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

// A Stalwart mailbox in OAuth mode, against a real Stalwart: a token approved by the
// service account, a user's mail reached by account id, and the poller standing in
// for push.
//
//	LAZARET_TEST_STALWART=http://localhost:18080 \
//	LAZARET_TEST_STALWART_SERVICE=lazaret@example.test:password \
//	LAZARET_TEST_STALWART_USER=alice@example.test \
//	  go test . -run LiveStalwartOAuth -v
//
// The test gets its own token through the device flow, approving the code the way
// Stalwart's /device page does. Password mode needs no test of its own: it's
// TestLiveJMAP with LAZARET_TEST_JMAP_USER set to user%service.
func TestLiveStalwartOAuth(t *testing.T) {
	base := os.Getenv("LAZARET_TEST_STALWART")
	svc := os.Getenv("LAZARET_TEST_STALWART_SERVICE")
	target := os.Getenv("LAZARET_TEST_STALWART_USER")
	if base == "" || svc == "" || target == "" {
		t.Skip("set LAZARET_TEST_STALWART, LAZARET_TEST_STALWART_SERVICE and LAZARET_TEST_STALWART_USER")
	}
	svcUser, svcPass, _ := strings.Cut(svc, ":")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	token := deviceToken(t, base, svcUser, svcPass)
	account := accountID(t, base, token, target)

	conn := &StalwartConn{URL: base, PlainHTTP: strings.HasPrefix(base, "http://"), Mode: "oauth", AccessToken: token}
	poller := newStalwartPoller()
	sup := &Supervisor{poller: poller, JMAPPoll: time.Hour, stalwart: conn}
	src, stop, err := sup.stalwartSource(remoteMailbox{ID: "m", Kind: "stalwart",
		Username: target, JMAPAccount: account, Folder: "INBOX", Remediate: true})
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	j := src.(*JMAPSource)
	j.PollInterval = time.Hour // only the poller can wake it in time

	run := fmt.Sprint(time.Now().UnixNano())
	early, later := "oa-early-"+run+"@example.com", "oa-later-"+run+"@example.com"
	if err := j.Restore(ctx, early, liveMessage(early)); err != nil {
		t.Fatalf("seeding %s's inbox over oauth: %v", target, err)
	}

	delivered := make(chan string, 10)
	deliver := func(_ context.Context, m RawMessage) (*Verdict, error) {
		for _, line := range strings.Split(string(m.Raw), "\r\n") {
			if id, ok := strings.CutPrefix(line, "Message-ID: "); ok {
				delivered <- strings.Trim(id, "<>")
			}
		}
		return &Verdict{Verdict: "clean"}, nil
	}
	runCtx, stopRun := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); j.Run(runCtx, deliver) }()
	go poller.Run(runCtx, func() *StalwartConn { return conn }, time.Second)
	defer func() { stopRun(); <-done }()

	wait := func(want string, within time.Duration) {
		t.Helper()
		deadline := time.After(within)
		for {
			select {
			case got := <-delivered:
				if got == want {
					return
				}
			case <-deadline:
				t.Fatalf("%s was not delivered within %s", want, within)
			}
		}
	}
	wait(early, 20*time.Second)

	// Let the poller see the account once, so the next change is a change.
	time.Sleep(2500 * time.Millisecond)
	if err := j.Restore(ctx, later, liveMessage(later)); err != nil {
		t.Fatal(err)
	}
	wait(later, 10*time.Second)

	for _, id := range []string{early, later} {
		if err := j.Remove(ctx, id); err != nil {
			t.Error(err)
		}
	}
}

func deviceToken(t *testing.T, base, user, pass string) string {
	t.Helper()
	reg, _ := json.Marshal(map[string]any{
		"client_name": "Lazaret test", "redirect_uris": []string{"http://127.0.0.1/cb"},
		"grant_types":                []string{"authorization_code", "urn:ietf:params:oauth:grant-type:device_code", "refresh_token"},
		"token_endpoint_auth_method": "none",
		"scope":                      "urn:ietf:params:oauth:scope:mail urn:stalwart:oauth:scope:full offline_access",
	})
	var client struct {
		ClientID string `json:"client_id"`
	}
	postJSON(t, base+"/auth/register", reg, &client)

	var dev struct {
		DeviceCode string `json:"device_code"`
		UserCode   string `json:"user_code"`
	}
	postForm(t, base+"/auth/device", url.Values{"client_id": {client.ClientID},
		"scope": {"urn:ietf:params:oauth:scope:mail urn:stalwart:oauth:scope:full offline_access"}}, &dev)

	ok, _ := json.Marshal(map[string]any{"type": "authDevice", "accountName": user,
		"accountSecret": pass, "code": dev.UserCode, "consent": true})
	var verified map[string]any
	postJSON(t, base+"/api/auth", ok, &verified)

	var tok struct {
		AccessToken string `json:"access_token"`
	}
	postForm(t, base+"/auth/token", url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:device_code"},
		"device_code": {dev.DeviceCode}, "client_id": {client.ClientID}}, &tok)
	if tok.AccessToken == "" {
		t.Fatalf("no token; approval said %v", verified)
	}
	return tok.AccessToken
}

func accountID(t *testing.T, base, token, email string) string {
	t.Helper()
	body, _ := json.Marshal(map[string]any{
		"using": []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		"methodCalls": []any{
			[]any{"x:Account/query", map[string]any{"filter": map[string]any{}}, "q"},
			[]any{"x:Account/get", map[string]any{
				"#ids":       map[string]string{"resultOf": "q", "name": "x:Account/query", "path": "/ids"},
				"properties": []string{"emailAddress"}}, "g"},
		},
	})
	req, _ := http.NewRequest(http.MethodPost, base+"/jmap/", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out struct {
		MethodResponses [][3]json.RawMessage `json:"methodResponses"`
	}
	json.NewDecoder(resp.Body).Decode(&out)
	var got struct {
		List []struct {
			ID    string `json:"id"`
			Email string `json:"emailAddress"`
		} `json:"list"`
	}
	json.Unmarshal(out.MethodResponses[1][1], &got)
	for _, a := range got.List {
		if strings.EqualFold(a.Email, email) {
			return a.ID
		}
	}
	t.Fatalf("no account for %s", email)
	return ""
}

func postJSON(t *testing.T, u string, body []byte, out any) {
	t.Helper()
	resp, err := http.Post(u, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	json.NewDecoder(resp.Body).Decode(out)
}

func postForm(t *testing.T, u string, form url.Values, out any) {
	t.Helper()
	resp, err := http.PostForm(u, form)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	json.NewDecoder(resp.Body).Decode(out)
}
