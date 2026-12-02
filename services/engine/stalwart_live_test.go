// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/lazaretemail/lazaret/orgconfig"
	"github.com/lazaretemail/lazaret/services/engine/store"
)

// The Stalwart connection against a real Stalwart (1.2.2 when written), both modes.
//
// Opt-in, and it needs a Stalwart that has been through bootstrap, plus a service
// account holding impersonate, sysAccountQuery and sysAccountGet:
//
//	LAZARET_TEST_POSTGRES=postgres://... \
//	LAZARET_TEST_STALWART=http://localhost:18080 \
//	LAZARET_TEST_STALWART_SERVICE=lazaret@example.test:password \
//	LAZARET_TEST_STALWART_ADMIN=admin@example.test:password \
//	  go test . -run LiveStalwart -v
//
// The admin credential is only used to create a user mid-test, to show that a sync
// picks it up. The OAuth approval is done the way Stalwart's own /device page does it,
// as the service account, which is the step a person performs in a browser.
func TestLiveStalwart(t *testing.T) {
	base := os.Getenv("LAZARET_TEST_STALWART")
	svc := os.Getenv("LAZARET_TEST_STALWART_SERVICE")
	if base == "" || svc == "" {
		t.Skip("set LAZARET_TEST_STALWART and LAZARET_TEST_STALWART_SERVICE to run this")
	}
	svcUser, svcPass, _ := strings.Cut(svc, ":")

	a, st := newAPI(t)
	ctx := context.Background()
	box, err := store.NewSecretBox(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	st.SetSecretBox(box)
	org := &orgconfig.Config{Domains: []string{"example.test"}}
	org.Normalize()
	if a.lists, err = NewListManager(ctx, st, "default", org); err != nil {
		t.Fatal(err)
	}

	// ---- password mode ----
	code, out := call(t, a, http.MethodPut, "/v0/stalwart", map[string]any{
		"url": base, "plain_http": true, "mode": "password",
		"service_user": svcUser, "service_secret": svcPass,
	})
	if code != http.StatusOK {
		t.Fatalf("saving: %d %v", code, out)
	}
	if out["service_secret"] != nil {
		t.Fatal("the password came back to the browser")
	}

	code, out = call(t, a, http.MethodGet, "/v0/stalwart/directory", nil)
	if code != http.StatusOK {
		t.Fatalf("directory: %d %v", code, out)
	}
	users := out["users"].([]any)
	var service, others int
	for _, u := range users {
		if u.(map[string]any)["service"] == true {
			service++
		} else {
			others++
		}
	}
	if service != 1 || others == 0 {
		t.Fatalf("directory: %d service account(s), %d others in %v", service, others, users)
	}

	code, out = call(t, a, http.MethodPost, "/v0/stalwart/mailboxes", map[string]any{"all": true})
	if code != http.StatusCreated || int(out["added"].(float64)) != others {
		t.Fatalf("adding everyone: %d %v; want %d added", code, out, others)
	}
	boxes, _ := st.Mailboxes(ctx, "default", false)
	for _, m := range boxes {
		if m.Kind != "stalwart" || m.JMAPAccount == "" || m.Username == "" || m.Remediate {
			t.Errorf("mailbox row: %+v", m)
		}
		if strings.EqualFold(m.Address, svcUser) {
			t.Error("the service account's own mailbox was added")
		}
	}

	code, out = call(t, a, http.MethodGet, "/v0/stalwart/secrets", nil)
	if code != http.StatusOK || out["service_secret"] != svcPass {
		t.Fatalf("connector secrets in password mode: %d %v", code, out)
	}

	// Moving the endpoint must not carry the password along. Without a new one the
	// save is refused, and the stored password still belongs to the old server.
	code, _ = call(t, a, http.MethodPut, "/v0/stalwart", map[string]any{
		"url": "https://attacker.example", "mode": "password", "service_user": svcUser,
	})
	if code != http.StatusBadRequest {
		t.Fatalf("moving the server without re-entering the password: %d, want 400", code)
	}
	if cur, _ := st.StalwartServer(ctx, "default", true); cur.URL != base || cur.ServiceSecret != svcPass {
		t.Fatalf("a refused save changed the connection: %+v", cur)
	}
	// Same endpoint, no password: kept, as on every other credential form.
	if code, out = call(t, a, http.MethodPut, "/v0/stalwart", map[string]any{
		"url": base, "plain_http": true, "mode": "password", "service_user": svcUser, "auto_add": true,
	}); code != http.StatusOK || out["has_secret"] != true {
		t.Fatalf("re-saving without the password: %d %v", code, out)
	}

	// ---- OAuth mode ----
	code, out = call(t, a, http.MethodPut, "/v0/stalwart", map[string]any{
		"url": base, "plain_http": true, "mode": "oauth",
	})
	if code != http.StatusOK || out["connected"] == true {
		t.Fatalf("switching to oauth: %d %v", code, out)
	}
	code, out = call(t, a, http.MethodPost, "/v0/stalwart/oauth/start", nil)
	if code != http.StatusOK || out["user_code"] == nil {
		t.Fatalf("starting approval: %d %v", code, out)
	}
	if st, _ := call(t, a, http.MethodPost, "/v0/stalwart/oauth/poll", nil); st != http.StatusOK {
		t.Fatalf("poll before approval: %d", st)
	}
	approveDevice(t, base, svcUser, svcPass, out["user_code"].(string))

	code, out = call(t, a, http.MethodPost, "/v0/stalwart/oauth/poll", nil)
	if code != http.StatusOK || out["state"] != "connected" || out["warning"] != nil {
		t.Fatalf("poll after approval: %d %v", code, out)
	}
	if !strings.EqualFold(out["account"].(string), svcUser) {
		t.Errorf("connected as %v, want %s", out["account"], svcUser)
	}

	code, out = call(t, a, http.MethodGet, "/v0/stalwart/secrets", nil)
	if code != http.StatusOK || out["access_token"] == nil || out["service_secret"] != nil || out["refresh_token"] != nil {
		t.Fatalf("connector secrets in oauth mode: %d %v", code, out)
	}
	first := out["access_token"].(string)

	// Force the token to look nearly expired: the next read must refresh it, and
	// store the rotated refresh token so the one after that still works.
	srv, _ := st.StalwartServer(ctx, "default", true)
	if err := st.SetStalwartTokens(ctx, "default", "", srv.RefreshToken, srv.AccessToken, time.Now()); err != nil {
		t.Fatal(err)
	}
	_, out = call(t, a, http.MethodGet, "/v0/stalwart/secrets", nil)
	second, _ := out["access_token"].(string)
	if second == "" || second == first {
		t.Fatalf("not refreshed: %v", out)
	}
	after, _ := st.StalwartServer(ctx, "default", true)
	if after.RefreshToken == srv.RefreshToken {
		t.Error("the rotated refresh token wasn't stored")
	}

	// The OAuth token reaches the directory too.
	if code, out = call(t, a, http.MethodGet, "/v0/stalwart/directory", nil); code != http.StatusOK {
		t.Fatalf("directory over oauth: %d %v", code, out)
	}

	// ---- auto-add picks up a new user ----
	adminCred := os.Getenv("LAZARET_TEST_STALWART_ADMIN")
	if adminCred == "" {
		return
	}
	name := fmt.Sprintf("new%d", time.Now().UnixNano()%1e6)
	createUser(t, base, adminCred, name)
	code, out = call(t, a, http.MethodPost, "/v0/stalwart/sync", nil)
	if code != http.StatusOK || out["added"] != float64(1) {
		t.Fatalf("sync after creating %s: %d %v", name, code, out)
	}
}

func call(t *testing.T, a *API, method, path string, body any) (int, map[string]any) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Authorization", "Bearer "+testToken)
	rec := httptest.NewRecorder()
	a.Routes().ServeHTTP(rec, req)
	var out map[string]any
	json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// approveDevice does what Stalwart's /device page does when a person approves.
func approveDevice(t *testing.T, base, user, pass, code string) {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"type": "authDevice", "accountName": user,
		"accountSecret": pass, "code": code, "consent": true})
	resp, err := http.Post(base+"/api/auth", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	if out["type"] != "verified" {
		t.Fatalf("approving the device code: %v", out)
	}
}

func createUser(t *testing.T, base, adminCred, name string) {
	t.Helper()
	user, pass, _ := strings.Cut(adminCred, ":")
	jmap := func(calls []any) map[string]any {
		body, _ := json.Marshal(map[string]any{
			"using":       []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
			"methodCalls": calls,
		})
		req, _ := http.NewRequest(http.MethodPost, base+"/jmap/", bytes.NewReader(body))
		req.SetBasicAuth(user, pass)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		json.NewDecoder(resp.Body).Decode(&out)
		return out
	}
	got := jmap([]any{[]any{"x:Domain/query", map[string]any{"filter": map[string]any{}}, "0"}})
	domain := got["methodResponses"].([]any)[0].([]any)[1].(map[string]any)["ids"].([]any)[0]
	got = jmap([]any{[]any{"x:Account/set", map[string]any{"create": map[string]any{"n": map[string]any{
		"@type": "User", "name": name, "domainId": domain,
		"credentials": map[string]any{"0": map[string]any{"@type": "Password", "secret": "pw-Long-" + name}},
	}}}, "0"}})
	if !strings.Contains(fmt.Sprint(got), "created") {
		t.Fatalf("creating %s: %v", name, got)
	}
}
