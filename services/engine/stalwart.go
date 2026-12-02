// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/lazaretemail/lazaret/services/engine/store"
	"github.com/lazaretemail/lazaret/telemetry"
)

// Collecting from every user on a Stalwart server.
//
// The Microsoft 365 pattern, adapted: one connection for the deployment, a directory
// walk, and one mailbox row per user. The engine talks to Stalwart here for the same
// reason graphdir.go talks to Microsoft. At the moment the directory is wanted there
// are no mailboxes and so no connector to ask.
//
// # OAuth on Stalwart
//
// Stalwart's OAuth server offers authorization code, device code and refresh tokens,
// and no client-credentials grant. So there is no app that acts as itself. A token
// acts as whoever approved it, and what it can reach is that account's permissions.
// The account to approve with is a dedicated one holding exactly three:
// impersonate (read any account's mail), sysAccountQuery and sysAccountGet (list
// users). Approving as a full administrator works too and gives Lazaret everything an
// administrator can do, which is why the page says not to.
//
// The token needs Stalwart's "full" scope as well as the mail scope. With the mail
// scope alone it can't see other accounts at all. Measured on Stalwart 1.2.2.
//
// # Which Stalwart endpoints, and why fixed paths
//
// Stalwart's discovery documents advertise its configured public hostname, which is
// often not the address this engine reaches it on (a container name, an internal
// IP). So the OAuth and JMAP endpoints are taken as fixed paths under the URL the
// administrator typed. It also means the engine only ever talks to that one host.

const (
	stalwartScope   = "urn:ietf:params:oauth:scope:mail urn:stalwart:oauth:scope:full offline_access"
	stalwartTimeout = 30 * time.Second
	// stalwartRefreshMargin is how long before expiry a token is refreshed. The
	// connector re-reads the token every minute, so whatever it holds is always good
	// for at least this long, less a minute.
	stalwartRefreshMargin = 10 * time.Minute
)

// stalwartState is the engine's process-local state: the pending device approvals and
// the lock that keeps two refreshes from racing. Stalwart rotates the refresh token on
// use, and two concurrent refreshes would each store a different one.
type stalwartState struct {
	mu      sync.Mutex
	pending map[string]stalwartDevice // by tenant
	refresh sync.Mutex
}

type stalwartDevice struct {
	DeviceCode string
	Expires    time.Time
	Interval   time.Duration

	// Base and ClientID are the server and client the approval was started
	// against. A poll after the connection has moved is refused, so a device code
	// issued by one server is never sent to another, and tokens from a server the
	// administrator didn't approve against are never stored.
	Base     string
	ClientID string
}

var stalwartLocal = &stalwartState{pending: map[string]stalwartDevice{}}

// stalwartBase normalises what an administrator typed into scheme://host[:port].
func stalwartBase(srv *store.StalwartServer) (string, error) {
	raw := strings.TrimSpace(srv.URL)
	if !strings.Contains(raw, "://") {
		if srv.PlainHTTP {
			raw = "http://" + raw
		} else {
			raw = "https://" + raw
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("%q is not a server URL", srv.URL)
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && srv.PlainHTTP:
	case u.Scheme == "http":
		return "", errors.New("the Stalwart URL is plain HTTP, which would carry credentials " +
			"unencrypted; tick plain HTTP if that is really intended")
	default:
		return "", fmt.Errorf("%q is not an HTTP URL", srv.URL)
	}
	return u.Scheme + "://" + u.Host, nil
}

func stalwartHTTP() *http.Client {
	return telemetry.Client(&http.Client{
		Timeout: stalwartTimeout,
		// Redirects aren't followed. Every endpoint used here is a fixed path on
		// the configured host, and a redirect would take a credential elsewhere.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	})
}

// stalwartForm posts a form to an OAuth endpoint and decodes the JSON answer.
func stalwartForm(ctx context.Context, endpoint string, form url.Values, out any) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := stalwartHTTP().Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err := json.Unmarshal(body, out); err != nil {
		return resp.StatusCode, fmt.Errorf("%s: %s", shortURL(endpoint), resp.Status)
	}
	return resp.StatusCode, nil
}

type oauthError struct {
	Error       string `json:"error"`
	Description string `json:"error_description"`
}

func (e oauthError) String() string {
	if e.Description != "" {
		return e.Error + ": " + e.Description
	}
	return e.Error
}

// stalwartRegister registers Lazaret as an OAuth client, once per server.
//
// Dynamic registration, because asking an administrator to create a client by hand
// is a step they'd have to look up. Stalwart insists on authorization_code in the
// grant list and a loopback redirect, neither of which the device flow uses.
func stalwartRegister(ctx context.Context, base string) (string, error) {
	body, _ := json.Marshal(map[string]any{
		"client_name":                "Lazaret",
		"redirect_uris":              []string{"http://127.0.0.1/lazaret"},
		"grant_types":                []string{"authorization_code", "urn:ietf:params:oauth:grant-type:device_code", "refresh_token"},
		"token_endpoint_auth_method": "none",
		"scope":                      stalwartScope,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/auth/register", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := stalwartHTTP().Do(req)
	if err != nil {
		return "", fmt.Errorf("registering with Stalwart: %w", err)
	}
	defer resp.Body.Close()
	var out struct {
		ClientID string `json:"client_id"`
		oauthError
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out)
	if out.ClientID == "" {
		if out.Error != "" {
			return "", fmt.Errorf("registering with Stalwart: %s", out.oauthError)
		}
		return "", fmt.Errorf("registering with Stalwart: %s", resp.Status)
	}
	return out.ClientID, nil
}

type stalwartToken struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int    `json:"expires_in"`
	Scope        string `json:"scope"`
	Username     string `json:"username"`
	oauthError
}

// stalwartAccessToken returns a current access token for the tenant's connection,
// refreshing and storing the rotated pair when it's close to expiry.
func (a *API) stalwartAccessToken(ctx context.Context, tenant string) (string, *time.Time, error) {
	stalwartLocal.refresh.Lock()
	defer stalwartLocal.refresh.Unlock()

	srv, err := a.store.StalwartServer(ctx, tenant, true)
	if err != nil {
		return "", nil, err
	}
	if srv == nil || srv.Mode != store.StalwartOAuth || srv.RefreshToken == "" {
		return "", nil, errors.New("Stalwart is not connected over OAuth")
	}
	if srv.AccessToken != "" && srv.AccessExpires != nil &&
		time.Until(*srv.AccessExpires) > stalwartRefreshMargin {
		return srv.AccessToken, srv.AccessExpires, nil
	}
	base, err := stalwartBase(srv)
	if err != nil {
		return "", nil, err
	}
	var tok stalwartToken
	if _, err := stalwartForm(ctx, base+"/auth/token", url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {srv.RefreshToken}, "client_id": {srv.ClientID},
	}, &tok); err != nil {
		return "", nil, fmt.Errorf("refreshing the Stalwart token: %w", err)
	}
	if tok.AccessToken == "" {
		// invalid_grant means the approval was revoked or expired. Nothing but a
		// person approving again fixes that, and the settings page says so.
		return "", nil, fmt.Errorf("refreshing the Stalwart token: %s; reconnect under "+
			"Settings → Stalwart", tok.oauthError)
	}
	if tok.RefreshToken == "" {
		tok.RefreshToken = srv.RefreshToken
	}
	exp := time.Now().Add(time.Duration(tok.ExpiresIn) * time.Second).UTC()
	if err := a.store.SetStalwartTokens(ctx, tenant, "", tok.RefreshToken, tok.AccessToken, exp); err != nil {
		return "", nil, err
	}
	return tok.AccessToken, &exp, nil
}

// stalwartJMAP makes one JMAP call against the management API, authenticated however
// the connection is configured.
func (a *API) stalwartJMAP(ctx context.Context, tenant string, calls []any, out any) error {
	srv, err := a.store.StalwartServer(ctx, tenant, true)
	if err != nil {
		return err
	}
	if srv == nil || !srv.Usable() {
		return errors.New("Stalwart isn't connected; set it up under Settings → Stalwart")
	}
	base, err := stalwartBase(srv)
	if err != nil {
		return err
	}
	body, _ := json.Marshal(map[string]any{
		"using":       []string{"urn:ietf:params:jmap:core", "urn:stalwart:jmap"},
		"methodCalls": calls,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/jmap/", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if srv.Mode == store.StalwartPassword {
		req.SetBasicAuth(srv.ServiceUser, srv.ServiceSecret)
	} else {
		tok, _, err := a.stalwartAccessToken(ctx, tenant)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := stalwartHTTP().Do(req)
	if err != nil {
		return fmt.Errorf("calling Stalwart: %w", err)
	}
	defer resp.Body.Close()
	payload, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if resp.StatusCode == http.StatusUnauthorized {
		return errors.New("Stalwart refused the credentials")
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("Stalwart: %s", resp.Status)
	}
	return json.Unmarshal(payload, out)
}

// StalwartUser is one account in the Stalwart directory.
type StalwartUser struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Email string `json:"email"`

	// Service marks the account Lazaret itself signs in as. Listed, so nobody
	// wonders where it went, but never auto-added: its mailbox is not anybody's mail.
	Service    bool `json:"service"`
	Configured bool `json:"configured"`
}

// stalwartUsers lists the server's user accounts.
//
// x:Account/query has no filter on account type, so groups and resources come back
// too and are dropped here by their @type.
func (a *API) stalwartUsers(ctx context.Context, tenant string) ([]StalwartUser, error) {
	var resp struct {
		MethodResponses [][3]json.RawMessage `json:"methodResponses"`
	}
	err := a.stalwartJMAP(ctx, tenant, []any{
		[]any{"x:Account/query", map[string]any{"filter": map[string]any{}}, "q"},
		[]any{"x:Account/get", map[string]any{
			"#ids":       map[string]string{"resultOf": "q", "name": "x:Account/query", "path": "/ids"},
			"properties": []string{"name", "emailAddress", "@type"},
		}, "g"},
	}, &resp)
	if err != nil {
		return nil, err
	}
	for _, r := range resp.MethodResponses {
		var name string
		_ = json.Unmarshal(r[0], &name)
		if name == "error" {
			var e struct{ Type, Description string }
			_ = json.Unmarshal(r[1], &e)
			if e.Type == "forbidden" {
				return nil, errors.New("Stalwart refused to list accounts. The account Lazaret " +
					"signs in as needs the sysAccountQuery and sysAccountGet permissions")
			}
			return nil, fmt.Errorf("Stalwart: %s %s", e.Type, e.Description)
		}
	}
	if len(resp.MethodResponses) < 2 {
		return nil, errors.New("Stalwart: unexpected response to the account listing")
	}
	var got struct {
		List []struct {
			ID    string `json:"id"`
			Name  string `json:"name"`
			Email string `json:"emailAddress"`
			Type  string `json:"@type"`
		} `json:"list"`
	}
	if err := json.Unmarshal(resp.MethodResponses[1][1], &got); err != nil {
		return nil, err
	}

	srv, _ := a.store.StalwartServer(ctx, tenant, false)
	service := ""
	if srv != nil {
		service = strings.ToLower(srv.ServiceUser)
		if srv.Mode == store.StalwartOAuth {
			service = strings.ToLower(srv.OAuthAccount)
		}
	}
	var out []StalwartUser
	for _, u := range got.List {
		if u.Type != "User" || u.Email == "" {
			continue
		}
		email := strings.ToLower(u.Email)
		out = append(out, StalwartUser{
			ID: u.ID, Name: u.Name, Email: u.Email,
			Service: service != "" && (email == service || strings.ToLower(u.Name) == service),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Email < out[j].Email })
	return out, nil
}

// ---------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------

// getStalwart returns the connection without secrets.
func (a *API) getStalwart(w http.ResponseWriter, r *http.Request) {
	tenant := a.tenantOf(r)
	srv, err := a.store.StalwartServer(store.WithTenant(r.Context(), tenant), tenant, false)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	if srv == nil {
		writeJSON(w, http.StatusOK, store.StalwartServer{Mode: store.StalwartOAuth})
		return
	}
	srv.ServiceSecret, srv.AccessToken, srv.RefreshToken = "", "", ""
	writeJSON(w, http.StatusOK, srv)
}

func (a *API) updateStalwart(w http.ResponseWriter, r *http.Request) {
	var in store.StalwartServer
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	if _, err := stalwartBase(&in); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	tenant := a.tenantOf(r)
	ctx := store.WithTenant(r.Context(), tenant)
	if err := a.store.SaveStalwartServer(ctx, tenant, in, callerName(r)); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	_ = a.store.RecordAction(ctx, tenant, "", "stalwart-updated", callerName(r), "")
	// An approval in progress was for the connection as it was. Cancelled rather
	// than carried over; see stalwartDevice.
	a.clearDevice(tenant)
	a.getStalwart(w, r)
}

func (a *API) deleteStalwart(w http.ResponseWriter, r *http.Request) {
	tenant := a.tenantOf(r)
	ctx := store.WithTenant(r.Context(), tenant)
	if err := a.store.DeleteStalwartServer(ctx, tenant); err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	a.clearDevice(tenant)
	_ = a.store.RecordAction(ctx, tenant, "", "stalwart-removed", callerName(r), "")
	w.WriteHeader(http.StatusNoContent)
}

// startStalwartOAuth begins a device-flow approval and returns what the
// administrator needs: a code and the page to enter it on.
func (a *API) startStalwartOAuth(w http.ResponseWriter, r *http.Request) {
	tenant := a.tenantOf(r)
	ctx := store.WithTenant(r.Context(), tenant)
	srv, err := a.store.StalwartServer(ctx, tenant, false)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	if srv == nil {
		fail(w, http.StatusBadRequest, errors.New("save the Stalwart server URL first"))
		return
	}
	base, err := stalwartBase(srv)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	if srv.ClientID == "" {
		id, err := stalwartRegister(ctx, base)
		if err != nil {
			fail(w, http.StatusBadGateway, err)
			return
		}
		if err := a.store.SetStalwartClient(ctx, tenant, id); err != nil {
			fail(w, http.StatusInternalServerError, err)
			return
		}
		srv.ClientID = id
	}

	var dev struct {
		DeviceCode       string `json:"device_code"`
		UserCode         string `json:"user_code"`
		VerificationURI  string `json:"verification_uri"`
		VerificationFull string `json:"verification_uri_complete"`
		ExpiresIn        int    `json:"expires_in"`
		Interval         int    `json:"interval"`
		oauthError
	}
	if _, err := stalwartForm(ctx, base+"/auth/device", url.Values{
		"client_id": {srv.ClientID}, "scope": {stalwartScope},
	}, &dev); err != nil {
		fail(w, http.StatusBadGateway, err)
		return
	}
	if dev.DeviceCode == "" {
		if dev.Error == "invalid_client" {
			// The registration was lost on the Stalwart side. Forget it so the
			// next attempt registers again.
			_ = a.store.SetStalwartClient(ctx, tenant, "")
		}
		fail(w, http.StatusBadGateway, fmt.Errorf("Stalwart refused to start an approval: %s", dev.oauthError))
		return
	}
	if dev.Interval <= 0 {
		dev.Interval = 5
	}
	stalwartLocal.mu.Lock()
	stalwartLocal.pending[tenant] = stalwartDevice{
		DeviceCode: dev.DeviceCode,
		Expires:    time.Now().Add(time.Duration(dev.ExpiresIn) * time.Second),
		Interval:   time.Duration(dev.Interval) * time.Second,
		Base:       base, ClientID: srv.ClientID,
	}
	stalwartLocal.mu.Unlock()

	// The verification page is shown as a link, so it has to be an http(s) URL.
	// It's Stalwart's public hostname, which is what the administrator's browser
	// needs, so it's passed on as given rather than rewritten to the base above.
	link := dev.VerificationFull
	if link == "" {
		link = dev.VerificationURI
	}
	if u, err := url.Parse(link); err != nil || (u.Scheme != "https" && u.Scheme != "http") {
		link = base + "/device/?code=" + url.QueryEscape(dev.UserCode)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user_code": dev.UserCode, "verification_url": link,
		"expires_in": dev.ExpiresIn, "interval": dev.Interval,
	})
}

// pollStalwartOAuth checks whether the administrator has approved yet.
func (a *API) pollStalwartOAuth(w http.ResponseWriter, r *http.Request) {
	tenant := a.tenantOf(r)
	ctx := store.WithTenant(r.Context(), tenant)

	stalwartLocal.mu.Lock()
	dev, ok := stalwartLocal.pending[tenant]
	stalwartLocal.mu.Unlock()
	if !ok || time.Now().After(dev.Expires) {
		writeJSON(w, http.StatusOK, map[string]string{"state": "expired"})
		return
	}
	srv, err := a.store.StalwartServer(ctx, tenant, false)
	if err != nil || srv == nil {
		fail(w, http.StatusInternalServerError, fmt.Errorf("reading the Stalwart connection: %v", err))
		return
	}
	base, err := stalwartBase(srv)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	if base != dev.Base || srv.ClientID != dev.ClientID {
		a.clearDevice(tenant)
		writeJSON(w, http.StatusOK, map[string]string{"state": "expired",
			"error": "the Stalwart connection changed while this approval was pending; start again"})
		return
	}
	var tok stalwartToken
	if _, err := stalwartForm(ctx, base+"/auth/token", url.Values{
		"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
		"device_code": {dev.DeviceCode}, "client_id": {srv.ClientID},
	}, &tok); err != nil {
		fail(w, http.StatusBadGateway, err)
		return
	}
	switch {
	case tok.AccessToken != "":
	case tok.Error == "authorization_pending" || tok.Error == "slow_down":
		writeJSON(w, http.StatusOK, map[string]string{"state": "pending"})
		return
	case tok.Error == "access_denied":
		a.clearDevice(tenant)
		writeJSON(w, http.StatusOK, map[string]string{"state": "denied"})
		return
	default:
		a.clearDevice(tenant)
		writeJSON(w, http.StatusOK, map[string]string{"state": "expired", "error": tok.oauthError.String()})
		return
	}
	a.clearDevice(tenant)

	if !strings.Contains(" "+tok.Scope+" ", " urn:stalwart:oauth:scope:full ") ||
		!strings.Contains(" "+tok.Scope+" ", " offline_access ") {
		writeJSON(w, http.StatusOK, map[string]string{"state": "denied",
			"error": "Stalwart granted only " + tok.Scope + "; Lazaret needs full access and offline access"})
		return
	}
	exp := time.Now().Add(time.Duration(tok.ExpiresIn) * time.Second).UTC()
	if err := a.store.SetStalwartTokens(ctx, tenant, tok.Username, tok.RefreshToken, tok.AccessToken, exp); err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	_ = a.store.RecordAction(ctx, tenant, "", "stalwart-connected", callerName(r), tok.Username)

	// Check the approving account can actually do the job, now rather than at the
	// first sync. A token from an ordinary user is valid and useless.
	if _, err := a.stalwartUsers(ctx, tenant); err != nil {
		writeJSON(w, http.StatusOK, map[string]string{"state": "connected", "account": tok.Username,
			"warning": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"state": "connected", "account": tok.Username})
}

func (a *API) clearDevice(tenant string) {
	stalwartLocal.mu.Lock()
	delete(stalwartLocal.pending, tenant)
	stalwartLocal.mu.Unlock()
}

func (a *API) disconnectStalwart(w http.ResponseWriter, r *http.Request) {
	tenant := a.tenantOf(r)
	ctx := store.WithTenant(r.Context(), tenant)
	if err := a.store.ForgetStalwartTokens(ctx, tenant); err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	a.clearDevice(tenant)
	_ = a.store.RecordAction(ctx, tenant, "", "stalwart-disconnected", callerName(r), "")
	w.WriteHeader(http.StatusNoContent)
}

// listStalwartDirectory lists the server's users, marking those already collected.
func (a *API) listStalwartDirectory(w http.ResponseWriter, r *http.Request) {
	tenant := a.tenantOf(r)
	ctx := store.WithTenant(r.Context(), tenant)
	users, err := a.stalwartUsers(ctx, tenant)
	if err != nil {
		fail(w, http.StatusBadGateway, err)
		return
	}
	configured, err := a.store.Mailboxes(ctx, tenant, false)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	have := map[string]bool{}
	for _, m := range configured {
		have[strings.ToLower(m.Address)] = true
	}
	n := 0
	for i := range users {
		users[i].Configured = have[strings.ToLower(users[i].Email)]
		if users[i].Configured {
			n++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": users, "already_configured": n})
}

// addStalwartMailboxes adds the chosen users, or every user with all set.
func (a *API) addStalwartMailboxes(w http.ResponseWriter, r *http.Request) {
	var in struct {
		IDs     []string `json:"ids"`
		All     bool     `json:"all"`
		Enabled *bool    `json:"enabled"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, a.maxBody)).Decode(&in); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	tenant := a.tenantOf(r)
	ctx := store.WithTenant(r.Context(), tenant)

	// Re-listed rather than trusting addresses from the browser: the row needs the
	// Stalwart id and login name, and those should come from Stalwart.
	users, err := a.stalwartUsers(ctx, tenant)
	if err != nil {
		fail(w, http.StatusBadGateway, err)
		return
	}
	want := map[string]bool{}
	for _, id := range in.IDs {
		want[id] = true
	}
	var chosen []StalwartUser
	for _, u := range users {
		if (in.All && !u.Service) || want[u.ID] {
			chosen = append(chosen, u)
		}
	}
	if len(chosen) == 0 {
		fail(w, http.StatusBadRequest, errors.New("no users were chosen"))
		return
	}
	enabled := in.Enabled == nil || *in.Enabled
	added, skipped, err := a.addStalwartUsers(ctx, tenant, chosen, enabled)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": err.Error(), "added": added, "skipped": skipped,
		})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"added": added, "skipped": skipped, "enabled": enabled})
}

func (a *API) addStalwartUsers(ctx context.Context, tenant string, users []StalwartUser, enabled bool) (int, []string, error) {
	boxes := make([]store.Mailbox, 0, len(users))
	for _, u := range users {
		boxes = append(boxes, store.Mailbox{
			TenantID: tenant, Kind: "stalwart", Address: u.Email,
			Username: u.Email, JMAPAccount: u.ID,
			Enabled: enabled,
			// Off, for the reason given on addGraphMailboxes.
			Remediate: false,
		})
	}
	added, skipped, err := a.store.AddMailboxes(ctx, tenant, boxes)
	if len(added) > 0 {
		if rerr := a.lists.Rebuild(ctx); rerr != nil && err == nil {
			err = rerr
		}
	}
	return len(added), skipped, err
}

// syncStalwart adds any user not yet collected. Run by the auto-add loop, and on
// demand from the settings page.
func (a *API) syncStalwart(ctx context.Context, tenant string) (int, error) {
	users, err := a.stalwartUsers(ctx, tenant)
	if err == nil {
		var fresh []StalwartUser
		for _, u := range users {
			if !u.Service {
				fresh = append(fresh, u)
			}
		}
		var added int
		added, _, err = a.addStalwartUsers(ctx, tenant, fresh, true)
		_ = a.store.NoteStalwartSync(ctx, tenant, err)
		if added > 0 {
			log.Printf("stalwart: added %d new mailbox(es) for tenant %s", added, tenant)
		}
		return added, err
	}
	_ = a.store.NoteStalwartSync(ctx, tenant, err)
	return 0, err
}

func (a *API) syncStalwartNow(w http.ResponseWriter, r *http.Request) {
	tenant := a.tenantOf(r)
	added, err := a.syncStalwart(store.WithTenant(r.Context(), tenant), tenant)
	if err != nil {
		fail(w, http.StatusBadGateway, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]int{"added": added})
}

// stalwartSyncLoop adds new Stalwart users on a schedule, for tenants that asked.
func (a *API) stalwartSyncLoop(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		tenants, err := a.store.StalwartAutoAddTenants(ctx)
		if err != nil {
			log.Printf("stalwart: listing tenants to sync: %v", err)
			continue
		}
		for _, tenant := range tenants {
			if _, err := a.syncStalwart(store.WithTenant(ctx, tenant), tenant); err != nil {
				log.Printf("stalwart: syncing tenant %s: %v", tenant, err)
			}
		}
	}
}

// stalwartSecrets is the connector's view: what it needs to reach every Stalwart
// mailbox. Service tokens only, as with the Graph registration.
//
// In OAuth mode it carries a current access token and never the refresh token. The
// connector re-reads this every minute, and the engine refreshes ten minutes before
// expiry, so it never holds a stale one for long and the rotating refresh token is
// only ever written in one place.
func (a *API) stalwartSecrets(w http.ResponseWriter, r *http.Request) {
	caller := CallerFrom(r.Context())
	if caller == nil || caller.Service == "" {
		fail(w, http.StatusForbidden, errors.New(
			"this endpoint is for service tokens; a signed-in session cannot read Stalwart credentials"))
		return
	}
	tenant := a.tenantOf(r)
	ctx := store.WithTenant(r.Context(), tenant)
	srv, err := a.store.StalwartServer(ctx, tenant, true)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	if srv == nil || !srv.Usable() {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	base, err := stalwartBase(srv)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	out := map[string]any{"url": base, "plain_http": srv.PlainHTTP, "mode": srv.Mode}
	if srv.Mode == store.StalwartPassword {
		out["service_user"], out["service_secret"] = srv.ServiceUser, srv.ServiceSecret
	} else {
		tok, exp, err := a.stalwartAccessToken(ctx, tenant)
		if err != nil {
			fail(w, http.StatusBadGateway, err)
			return
		}
		out["access_token"], out["access_expires"] = tok, exp
		// Identifies the approval, so the connector restarts sources when somebody
		// reconnects as a different account, and not every time the token rotates.
		out["oauth_account"] = srv.OAuthAccount
	}
	writeJSON(w, http.StatusOK, out)
}
