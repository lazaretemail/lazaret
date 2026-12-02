// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// The deployment's connection to a Stalwart server. See the stalwart_server table in
// schema.sql for the two modes and why both exist.

// Stalwart modes.
const (
	StalwartOAuth    = "oauth"
	StalwartPassword = "password"
)

// StalwartServer is the connection as an administrator configures it, plus what the
// OAuth flow has stored.
type StalwartServer struct {
	URL       string `json:"url"`
	PlainHTTP bool   `json:"plain_http"`
	Mode      string `json:"mode"`

	// Password mode. ServiceSecret is only populated on the way in, and on the way
	// out to a connector with a service token.
	ServiceUser   string `json:"service_user,omitempty"`
	ServiceSecret string `json:"service_secret,omitempty"`
	HasSecret     bool   `json:"has_secret"`

	// OAuth mode. The tokens are never returned to a browser; AccessToken goes to
	// a connector, RefreshToken goes nowhere.
	ClientID      string     `json:"client_id,omitempty"`
	OAuthAccount  string     `json:"oauth_account,omitempty"`
	RefreshToken  string     `json:"-"`
	AccessToken   string     `json:"access_token,omitempty"`
	AccessExpires *time.Time `json:"access_expires,omitempty"`
	Connected     bool       `json:"connected"`

	AutoAdd       bool       `json:"auto_add"`
	LastSync      *time.Time `json:"last_sync,omitempty"`
	LastSyncError string     `json:"last_sync_error,omitempty"`

	UpdatedAt *time.Time `json:"updated_at,omitempty"`
	UpdatedBy string     `json:"updated_by,omitempty"`
}

// Usable reports a connection complete enough to authenticate with.
func (s StalwartServer) Usable() bool {
	if s.URL == "" {
		return false
	}
	if s.Mode == StalwartPassword {
		return s.ServiceUser != "" && s.HasSecret
	}
	return s.Connected
}

// SaveStalwartServer stores the administrator's half of the connection.
//
// An empty ServiceSecret leaves the stored one alone, as with every other credential
// form here, but only while the endpoint stays the same. Changing the URL or the
// plain-HTTP setting forgets every stored credential: the OAuth tokens, the registered
// client and the service password. All of them belong to the old endpoint. Keeping
// the password would let anyone who can save this form (a stolen admin session, say)
// point the URL at their own server and collect it on the connector's next sign-in.
// So a password-mode save that moves the endpoint without a new password is refused
// rather than silently leaving the connection unusable.
func (s *Store) SaveStalwartServer(ctx context.Context, tenant string, in StalwartServer, by string) error {
	in.URL = strings.TrimSpace(in.URL)
	if in.URL == "" {
		return errors.New("store: a Stalwart connection needs a server URL")
	}
	switch in.Mode {
	case "":
		in.Mode = StalwartOAuth
	case StalwartOAuth, StalwartPassword:
	default:
		return fmt.Errorf("store: %q is not a Stalwart mode", in.Mode)
	}
	if in.Mode == StalwartPassword && strings.TrimSpace(in.ServiceUser) == "" {
		return errors.New("store: password mode needs the service account's username")
	}

	if in.Mode == StalwartPassword && in.ServiceSecret == "" {
		cur, err := s.StalwartServer(ctx, tenant, false)
		if err != nil {
			return err
		}
		if cur == nil || !cur.HasSecret || cur.URL != in.URL || cur.PlainHTTP != in.PlainHTTP {
			return errors.New("store: enter the service account's password; it isn't kept " +
				"when the server address changes")
		}
	}

	var sealed []byte
	if in.ServiceSecret != "" {
		if s.secrets == nil {
			return errors.New("store: no secret key is configured, so the password cannot be stored")
		}
		var err error
		if sealed, err = s.secrets.Seal(in.ServiceSecret); err != nil {
			return err
		}
	}

	_, err := s.pg.Exec(ctx, `
		INSERT INTO stalwart_server (tenant_id, url, plain_http, mode, service_user,
		                             service_secret, auto_add, updated_at, updated_by)
		VALUES ($1,$2,$3,$4,NULLIF($5,''),$6,$7,now(),NULLIF($8,''))
		ON CONFLICT (tenant_id) DO UPDATE SET
		  url = EXCLUDED.url, plain_http = EXCLUDED.plain_http, mode = EXCLUDED.mode,
		  service_user = EXCLUDED.service_user,
		  service_secret = CASE WHEN stalwart_server.url = EXCLUDED.url
		                         AND stalwart_server.plain_http = EXCLUDED.plain_http
		                        THEN coalesce(EXCLUDED.service_secret, stalwart_server.service_secret)
		                        ELSE EXCLUDED.service_secret END,
		  auto_add = EXCLUDED.auto_add,
		  client_id      = CASE WHEN stalwart_server.url = EXCLUDED.url AND stalwart_server.plain_http = EXCLUDED.plain_http THEN stalwart_server.client_id END,
		  oauth_account  = CASE WHEN stalwart_server.url = EXCLUDED.url AND stalwart_server.plain_http = EXCLUDED.plain_http THEN stalwart_server.oauth_account END,
		  refresh_token  = CASE WHEN stalwart_server.url = EXCLUDED.url AND stalwart_server.plain_http = EXCLUDED.plain_http THEN stalwart_server.refresh_token END,
		  access_token   = CASE WHEN stalwart_server.url = EXCLUDED.url AND stalwart_server.plain_http = EXCLUDED.plain_http THEN stalwart_server.access_token END,
		  access_expires = CASE WHEN stalwart_server.url = EXCLUDED.url AND stalwart_server.plain_http = EXCLUDED.plain_http THEN stalwart_server.access_expires END,
		  updated_at = now(), updated_by = EXCLUDED.updated_by`,
		tenant, in.URL, in.PlainHTTP, in.Mode, in.ServiceUser, sealed, in.AutoAdd, by)
	return err
}

// StalwartServer returns the connection, or nil when none is configured. withSecrets
// decrypts the password and both tokens, and is for the engine's own use and for a
// connector, never for a browser.
func (s *Store) StalwartServer(ctx context.Context, tenant string, withSecrets bool) (*StalwartServer, error) {
	var (
		v                       StalwartServer
		user, client, account   *string
		syncErr, by             *string
		secret, refresh, access []byte
	)
	err := s.pg.QueryRow(ctx, `
		SELECT url, plain_http, mode, service_user, service_secret, client_id,
		       oauth_account, refresh_token, access_token, access_expires,
		       auto_add, last_sync, last_sync_error, updated_at, updated_by
		FROM stalwart_server WHERE tenant_id = $1`, tenant).
		Scan(&v.URL, &v.PlainHTTP, &v.Mode, &user, &secret, &client, &account,
			&refresh, &access, &v.AccessExpires, &v.AutoAdd, &v.LastSync, &syncErr,
			&v.UpdatedAt, &by)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	deref := func(p *string) string {
		if p == nil {
			return ""
		}
		return *p
	}
	v.ServiceUser, v.ClientID, v.OAuthAccount = deref(user), deref(client), deref(account)
	v.LastSyncError, v.UpdatedBy = deref(syncErr), deref(by)
	v.HasSecret = len(secret) > 0
	v.Connected = len(refresh) > 0

	if withSecrets && s.secrets != nil {
		open := func(b []byte) string {
			if len(b) == 0 {
				return ""
			}
			plain, err := s.secrets.Open(b)
			if err != nil {
				return ""
			}
			return plain
		}
		v.ServiceSecret = open(secret)
		v.RefreshToken = open(refresh)
		v.AccessToken = open(access)
	}
	return &v, nil
}

// SetStalwartClient records the client id Stalwart issued at registration.
func (s *Store) SetStalwartClient(ctx context.Context, tenant, clientID string) error {
	_, err := s.pg.Exec(ctx,
		`UPDATE stalwart_server SET client_id = $2 WHERE tenant_id = $1`, tenant, clientID)
	return err
}

// SetStalwartTokens stores a token pair. Stalwart rotates the refresh token on every
// use, so this is called after every refresh, not only after the first approval.
// An empty account leaves the recorded approver alone.
func (s *Store) SetStalwartTokens(ctx context.Context, tenant, account, refresh, access string, expires time.Time) error {
	if s.secrets == nil {
		return errors.New("store: no secret key is configured, so tokens cannot be stored")
	}
	r, err := s.secrets.Seal(refresh)
	if err != nil {
		return err
	}
	a, err := s.secrets.Seal(access)
	if err != nil {
		return err
	}
	_, err = s.pg.Exec(ctx, `
		UPDATE stalwart_server SET refresh_token = $2, access_token = $3,
		       access_expires = $4, oauth_account = coalesce(NULLIF($5,''), oauth_account)
		WHERE tenant_id = $1`, tenant, r, a, expires, account)
	return err
}

// ForgetStalwartTokens disconnects OAuth without forgetting the rest.
func (s *Store) ForgetStalwartTokens(ctx context.Context, tenant string) error {
	_, err := s.pg.Exec(ctx, `
		UPDATE stalwart_server SET refresh_token = NULL, access_token = NULL,
		       access_expires = NULL, oauth_account = NULL
		WHERE tenant_id = $1`, tenant)
	return err
}

// NoteStalwartSync records how the last directory sync went.
func (s *Store) NoteStalwartSync(ctx context.Context, tenant string, syncErr error) error {
	var msg *string
	if syncErr != nil {
		m := syncErr.Error()
		msg = &m
	}
	_, err := s.pg.Exec(ctx,
		`UPDATE stalwart_server SET last_sync = now(), last_sync_error = $2 WHERE tenant_id = $1`,
		tenant, msg)
	return err
}

// StalwartAutoAddTenants lists the tenants whose connection adds new users itself.
func (s *Store) StalwartAutoAddTenants(ctx context.Context) ([]string, error) {
	rows, err := s.pg.Query(ctx, `SELECT tenant_id FROM stalwart_server WHERE auto_add`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// DeleteStalwartServer forgets the connection. Mailboxes added through it stay, and
// stop working, which the Mailboxes page then says.
func (s *Store) DeleteStalwartServer(ctx context.Context, tenant string) error {
	_, err := s.pg.Exec(ctx, `DELETE FROM stalwart_server WHERE tenant_id = $1`, tenant)
	return err
}
