// SPDX-License-Identifier: AGPL-3.0-only

package systemone

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// The bodies below are copied from real clef-flash responses, not invented. A fixture
// written from the documentation would only prove the documentation is self-consistent,
// which is the trap recorded in docs/ARCHITECTURE.md.
const realResponse = `{
  "model": "clef-flash:latest",
  "answers": {
    "category": {"type": "choice", "choice": "credential_phishing",
      "probabilities": {"bec": 0.0107, "credential_phishing": 0.8831, "legitimate": 0.0069,
                        "malware": 0.0151, "spam_graymail": 0.0145},
      "confidence": 0.8541},
    "brand_impersonation": {"type": "noul", "noul": 0.9194},
    "severity": {"type": "score", "score": 2.5408,
      "legend": {"0": "None", "1": "Low", "2": "Medium", "3": "High"},
      "probabilities": {"0": 0.0219, "1": 0.0296, "2": 0.1041, "3": 0.8443},
      "confidence": 0.7708}
  },
  "usage": {"input_tokens": 543, "output_tokens": 0}
}`

func schema() map[string]Question {
	return map[string]Question{
		"category": Choice("What kind of email is this?", map[string]string{
			"credential_phishing": "Tries to get the reader to log in to a fake page",
			"bec":                 "Impersonates a colleague to request money",
			"malware":             "Carries or links to a malicious file",
			"spam_graymail":       "Unwanted bulk or marketing mail",
			"legitimate":          "Genuine mail the recipient would expect",
		}),
		"brand_impersonation": Noul("Does this impersonate a brand?",
			"No brand is being impersonated", "A real brand is being imitated"),
		"severity": Score("How much risk does this pose?",
			"None", "Low", "Medium", "High"),
	}
}

func serve(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return New(&Options{Endpoint: srv.URL, Model: "clef-flash:latest", Timeout: 5 * time.Second})
}

func TestDecodesAllThreeQuestionTypes(t *testing.T) {
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/systemone" {
			t.Errorf("posted to %s, want /v1/systemone", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(realResponse))
	})

	res, err := c.Decide(context.Background(), "From: a\nSubject: b\n\nbody", nil, schema())
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}

	if got := res.Answers["category"].Choice; got != "credential_phishing" {
		t.Errorf("choice = %q, want credential_phishing", got)
	}
	if got := res.Answers["category"].Probabilities["credential_phishing"]; got != 0.8831 {
		t.Errorf("choice probability = %v, want 0.8831", got)
	}
	if got := res.Answers["brand_impersonation"].Noul; got != 0.9194 {
		t.Errorf("noul = %v, want 0.9194", got)
	}
	if got := res.Answers["severity"].Score; got != 2.5408 {
		t.Errorf("score = %v, want 2.5408", got)
	}
	// The weighted average rounds to the top level, which is what a threshold reads.
	if got := res.Answers["severity"].Level(); got != "High" {
		t.Errorf("level = %q, want High", got)
	}
	if res.Usage.OutputTokens != 0 {
		t.Errorf("output tokens = %d; a decision model does not generate", res.Usage.OutputTokens)
	}
}

// An unconfigured client must be usable and must say it cannot decide.
//
// This is the load-bearing case for the whole platform: a deployment with no model
// configured has to run, and "I could not look" must never reach a verdict as "nothing
// found". The caller wraps ErrNotConfigured in enrich.Unavailable on this basis.
func TestNoEndpointIsUnavailableRatherThanAnAnswer(t *testing.T) {
	for _, c := range []*Client{
		New(nil),
		New(&Options{}),
		New(&Options{Model: "clef-flash:latest"}),        // model, no endpoint
		New(&Options{Endpoint: "http://localhost:1234"}), // endpoint, no model
	} {
		if c.Configured() {
			t.Errorf("Configured() = true with endpoint %q model %q", c.Endpoint(), c.Model())
		}
		res, err := c.Decide(context.Background(), "anything", nil, schema())
		if !errors.Is(err, ErrNotConfigured) {
			t.Errorf("err = %v, want ErrNotConfigured", err)
		}
		if res != nil {
			t.Errorf("got a result from an unconfigured client: %+v", res)
		}
	}
}

func TestUnreachableEndpointIsAnError(t *testing.T) {
	// Port 1 is reserved and nothing listens on it.
	c := New(&Options{Endpoint: "http://127.0.0.1:1", Model: "clef-flash:latest", Timeout: time.Second})
	if _, err := c.Decide(context.Background(), "state", nil, schema()); err == nil {
		t.Fatal("want an error from an unreachable endpoint")
	}
}

// Ollama answers 200 with {"error": "..."} for a model it cannot load, which decodes
// cleanly into a Result with no answers. Zero decisions must not read as zero findings.
func TestTwoHundredWithAnErrorBodyIsNotZeroFindings(t *testing.T) {
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"error":"model requires more system memory than is available"}`))
	})
	_, err := c.Decide(context.Background(), "state", nil, schema())
	if err == nil {
		t.Fatal("want an error when the endpoint returns no answers")
	}
	if !strings.Contains(err.Error(), "no answers") {
		t.Errorf("err = %v, want it to mention no answers", err)
	}
}

// A response missing one question is a failure, not a partial success: the caller built
// a schema and is entitled to every answer in it or none.
func TestMissingAnswerIsAnError(t *testing.T) {
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"model":"m","answers":{"category":{"type":"choice","choice":"legitimate"}},"usage":{}}`))
	})
	_, err := c.Decide(context.Background(), "state", nil, schema())
	if err == nil || !strings.Contains(err.Error(), "no answer for") {
		t.Fatalf("err = %v, want a complaint about a missing answer", err)
	}
}

func TestHTTPErrorIsReported(t *testing.T) {
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "model not found", http.StatusNotFound)
	})
	_, err := c.Decide(context.Background(), "state", nil, schema())
	if err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("err = %v, want the status reported", err)
	}
}

func TestSchemaIsValidatedBeforeAnyRequest(t *testing.T) {
	var called bool
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		called = true
		_, _ = w.Write([]byte(realResponse))
	})

	bad := map[string]Question{
		"one_option":  Choice("pick", map[string]string{"only": "the only one"}),
		"no_levels":   Score("rate"),
		"empty_desc":  Choice("pick", map[string]string{"a": "", "b": "bee"}),
		"no_type":     {Instructions: "what?"},
		"bad_type":    {Type: "regression", Instructions: "what?"},
		"no_instruct": Noul("", "f", "t"),
		"half_noul":   {Type: TypeNoul, Instructions: "q", Criteria: map[string]string{"true": "yes"}},
	}
	for name, q := range bad {
		if _, err := c.Decide(context.Background(), "state", nil, map[string]Question{name: q}); err == nil {
			t.Errorf("%s: accepted an invalid question", name)
		}
	}
	if called {
		t.Error("an invalid schema reached the endpoint; it should fail locally")
	}
}

func TestEmptyStateAndNoQuestionsAreRefused(t *testing.T) {
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("should not have been called")
	})
	if _, err := c.Decide(context.Background(), "   \n ", nil, schema()); err == nil {
		t.Error("accepted an empty state")
	}
	if _, err := c.Decide(context.Background(), "state", nil, nil); err == nil {
		t.Error("accepted an empty schema")
	}
}

func TestImageLimits(t *testing.T) {
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(realResponse))
	})
	five := make([][]byte, 5)
	for i := range five {
		five[i] = []byte{1}
	}
	if _, err := c.Decide(context.Background(), "s", five, schema()); err == nil {
		t.Error("accepted more than MaxImages")
	}
	if _, err := c.Decide(context.Background(), "s", [][]byte{make([]byte, MaxImageBytes+1)}, schema()); err == nil {
		t.Error("accepted an oversized image")
	}
	big := [][]byte{make([]byte, MaxImageBytes), make([]byte, MaxImageBytes), make([]byte, MaxImageBytes)}
	if _, err := c.Decide(context.Background(), "s", big, schema()); err == nil {
		t.Error("accepted images over the total byte limit")
	}
}

// The three criteria shapes are the endpoint's, and getting one wrong is silent: a score
// question sent as an object still answers, just not about the scale you meant.
func TestWireShapeOfEachCriteriaKind(t *testing.T) {
	var got request
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Errorf("decoding request: %v", err)
		}
		_, _ = w.Write([]byte(realResponse))
	})
	if _, err := c.Decide(context.Background(), "state", nil, schema()); err != nil {
		t.Fatalf("Decide: %v", err)
	}

	raw, _ := json.Marshal(got.Questions)
	for _, want := range []string{
		`"brand_impersonation":{"type":"noul"`,
		`"criteria":{"false":"No brand is being impersonated","true":"A real brand is being imitated"}`,
		`"severity":{"type":"score"`,
		`"criteria":["None","Low","Medium","High"]`,
	} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("request questions missing %s\ngot: %s", want, raw)
		}
	}
	if got.Model != "clef-flash:latest" {
		t.Errorf("model = %q", got.Model)
	}
}

func TestBearerTokenIsSentOnlyWhenSet(t *testing.T) {
	for _, tc := range []struct{ key, want string }{{"", ""}, {"secret", "Bearer secret"}} {
		var seen string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seen = r.Header.Get("Authorization")
			_, _ = w.Write([]byte(realResponse))
		}))
		c := New(&Options{Endpoint: srv.URL, Model: "clef-flash:latest", APIKey: tc.key})
		if _, err := c.Decide(context.Background(), "state", nil, schema()); err != nil {
			t.Fatalf("Decide: %v", err)
		}
		if seen != tc.want {
			t.Errorf("Authorization = %q, want %q", seen, tc.want)
		}
		srv.Close()
	}
}

// A shared instrumented http.Client must not have its timeout rewritten underneath it.
func TestSuppliedHTTPClientIsNotMutated(t *testing.T) {
	shared := &http.Client{Timeout: 99 * time.Second}
	New(&Options{Endpoint: "http://example.invalid", Model: "m", Timeout: time.Second, HTTPClient: shared})
	if shared.Timeout != 99*time.Second {
		t.Errorf("shared client timeout became %v", shared.Timeout)
	}
}

func TestTrailingSlashOnEndpoint(t *testing.T) {
	var path string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		_, _ = w.Write([]byte(realResponse))
	}))
	defer srv.Close()
	c := New(&Options{Endpoint: srv.URL + "/", Model: "clef-flash:latest"})
	if _, err := c.Decide(context.Background(), "state", nil, schema()); err != nil {
		t.Fatalf("Decide: %v", err)
	}
	if path != "/v1/systemone" {
		t.Errorf("path = %q, want /v1/systemone", path)
	}
}

func TestContextCancellationIsHonoured(t *testing.T) {
	// The handler needs an escape hatch that is not the request context. A client that
	// gives up on a timeout does not reliably cancel the server side promptly, so a
	// handler parked on r.Context().Done() leaves the connection "in state active" and
	// httptest.Server.Close, which waits for outstanding requests, never returns. This
	// deadlocked the package for 321 seconds before the release channel was added.
	release := make(chan struct{})
	defer close(release) // runs before the t.Cleanup that closes the server

	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := c.Decide(ctx, "state", nil, schema()); err == nil {
		t.Fatal("want an error when the context expires")
	}
}
