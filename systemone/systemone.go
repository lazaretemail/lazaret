// SPDX-License-Identifier: AGPL-3.0-only

// Package systemone is a client for decision models that answer a typed schema of
// questions in one forward pass.
//
// "System One" is Cloudflare's name for the class: a model that picks among options and
// returns a calibrated probability for each, rather than generating text. The practical
// consequences are that it charges for input only, answers every question in a request
// together, and comes back in well under a second.
//
// # Why there is no provider plugin layer here
//
// The wire shape *is* the abstraction. Ollama, Cloudflare Workers AI and ollaya all
// serve `POST /v1/systemone` with the same request and response bodies, so pointing this
// client at a different host is the whole of switching provider. A plugin interface over
// three implementations of one JSON contract would be indirection with nothing behind it.
//
// # Nothing leaves the deployment unless it is configured
//
// An empty Endpoint is not an error, it is an unavailable capability — the same choice
// services/ml/translate.go makes for its backend. A caller that has not been given a
// model must be able to run, report that it could not decide, and not be mistaken for a
// caller that decided the message was fine.
package systemone

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
)

// Question types, as the endpoint names them.
const (
	// TypeNoul is a yes/no question. The answer is P(true), from 0 to 1.
	//
	// "noul" is the endpoint's own spelling, kept verbatim rather than renamed to
	// "bool": a caller reading the upstream documentation should find the same word.
	TypeNoul = "noul"

	// TypeChoice picks one of 2 to 26 named options and returns a probability for each.
	TypeChoice = "choice"

	// TypeScore places the input on an ordered scale of 2 to 10 levels and returns the
	// probability-weighted average of the zero-based level indices. A 4-level scale
	// therefore answers somewhere in [0,3].
	TypeScore = "score"
)

// Bounds the endpoint enforces. Checked here so a bad schema fails locally, with a
// message naming the question, instead of as an opaque 400 from a remote host.
const (
	MinChoices = 2
	MaxChoices = 26
	MinLevels  = 2
	MaxLevels  = 10

	MaxImages     = 4
	MaxImageBytes = 4 << 20
	MaxTotalImage = 8 << 20
)

// ErrNotConfigured is returned when a client has no endpoint.
//
// Callers inside this repo wrap it in enrich.Unavailable rather than surfacing it: a
// capability nobody configured and a capability that is broken are the same thing to a
// rule, and neither is a reason to call a message clean.
var ErrNotConfigured = errors.New("systemone: no endpoint configured")

// A Question is one thing to decide about the state.
type Question struct {
	Type         string `json:"type"`
	Instructions string `json:"instructions"`

	// Criteria is an object of name to description for noul and choice, and an ordered
	// array of descriptions, lowest first, for score.
	//
	// The three shapes are the endpoint's, not ours. Use Noul, Choice and Score to build
	// them rather than filling this in by hand.
	Criteria any `json:"criteria,omitempty"`
}

// Noul builds a yes/no question. Both descriptions are required by the endpoint: they
// are what the model is actually comparing, so "true"/"false" alone decides nothing.
func Noul(instructions, whenFalse, whenTrue string) Question {
	return Question{
		Type:         TypeNoul,
		Instructions: instructions,
		Criteria:     map[string]string{"false": whenFalse, "true": whenTrue},
	}
}

// Choice builds a classification question from option name to description.
func Choice(instructions string, options map[string]string) Question {
	return Question{Type: TypeChoice, Instructions: instructions, Criteria: options}
}

// Score builds an ordered-scale question. Levels run lowest to highest and the answer is
// an index into them, so the caller keeps the mapping by position.
func Score(instructions string, levels ...string) Question {
	return Question{Type: TypeScore, Instructions: instructions, Criteria: levels}
}

// Validate reports whether a question is one the endpoint will accept.
func (q Question) Validate(name string) error {
	if strings.TrimSpace(q.Instructions) == "" {
		return fmt.Errorf("systemone: question %q has no instructions", name)
	}
	switch q.Type {
	case TypeNoul:
		m, ok := q.Criteria.(map[string]string)
		if !ok {
			return fmt.Errorf("systemone: question %q is noul but its criteria is not an object", name)
		}
		for _, k := range []string{"false", "true"} {
			if strings.TrimSpace(m[k]) == "" {
				return fmt.Errorf("systemone: noul question %q has no %q description", name, k)
			}
		}
	case TypeChoice:
		m, ok := q.Criteria.(map[string]string)
		if !ok {
			return fmt.Errorf("systemone: question %q is choice but its criteria is not an object", name)
		}
		if len(m) < MinChoices || len(m) > MaxChoices {
			return fmt.Errorf("systemone: choice question %q has %d options, outside %d-%d",
				name, len(m), MinChoices, MaxChoices)
		}
		for k, v := range m {
			if strings.TrimSpace(v) == "" {
				return fmt.Errorf("systemone: choice question %q option %q has no description", name, k)
			}
		}
	case TypeScore:
		l, ok := q.Criteria.([]string)
		if !ok {
			return fmt.Errorf("systemone: question %q is score but its criteria is not an array", name)
		}
		if len(l) < MinLevels || len(l) > MaxLevels {
			return fmt.Errorf("systemone: score question %q has %d levels, outside %d-%d",
				name, len(l), MinLevels, MaxLevels)
		}
		for i, v := range l {
			if strings.TrimSpace(v) == "" {
				return fmt.Errorf("systemone: score question %q level %d has no description", name, i)
			}
		}
	case "":
		return fmt.Errorf("systemone: question %q has no type", name)
	default:
		return fmt.Errorf("systemone: question %q has unknown type %q", name, q.Type)
	}
	return nil
}

// An Answer is one decision. Which fields are filled depends on Type.
type Answer struct {
	Type string `json:"type"`

	// Choice is the selected option, for TypeChoice.
	Choice string `json:"choice,omitempty"`

	// Noul is P(true), for TypeNoul.
	Noul float64 `json:"noul,omitempty"`

	// Score is the probability-weighted level index, for TypeScore.
	Score float64 `json:"score,omitempty"`

	// Probabilities is per-option for choice and per-level for score. Absent for noul,
	// where Noul is already the probability.
	Probabilities map[string]float64 `json:"probabilities,omitempty"`

	// Legend echoes the score levels by index, which is useful in a stored record: the
	// meaning of 2.77 is not recoverable from the number alone.
	Legend map[string]string `json:"legend,omitempty"`

	// Confidence is the endpoint's own calibration of this answer. Measured against
	// 1,051 real emails it is worth trusting as a routing signal: above 0.95 it was
	// right essentially always, below 0.70 about four times in five.
	Confidence float64 `json:"confidence,omitempty"`
}

// Usage reports what the request cost. Output tokens are zero by construction: the model
// does not generate, which is the whole reason it is fast.
type Usage struct {
	InputTokens  int `json:"input_tokens"`
	OutputTokens int `json:"output_tokens"`
}

// A Result is one answered request.
type Result struct {
	Model   string            `json:"model"`
	Answers map[string]Answer `json:"answers"`
	Usage   Usage             `json:"usage"`
}

// Options configure a Client.
type Options struct {
	// Endpoint is the base URL of a System One server, for example
	// http://localhost:11434 for Ollama. Empty disables the client.
	Endpoint string

	// Model names the decision model, for example "clef-flash:latest".
	Model string

	// APIKey is sent as a bearer token when set. Local Ollama needs none.
	APIKey string

	// Timeout bounds one request. The model answers in well under a second on a warm
	// GPU, but a cold load costs around ten, so the default leaves room for one.
	Timeout time.Duration

	// HTTPClient lets a caller supply an instrumented client. Nil uses a plain one.
	HTTPClient *http.Client
}

// A Client asks a System One endpoint to decide things.
type Client struct {
	endpoint string
	model    string
	apiKey   string
	http     *http.Client
}

// New builds a client. A nil or endpoint-less Options yields a client whose Decide
// reports ErrNotConfigured, which is a usable state rather than a failure.
func New(o *Options) *Client {
	if o == nil {
		return &Client{}
	}
	timeout := o.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	hc := o.HTTPClient
	if hc == nil {
		hc = &http.Client{}
	}
	// Copy so a shared instrumented client's own timeout is not mutated.
	c := *hc
	c.Timeout = timeout
	return &Client{
		endpoint: strings.TrimRight(o.Endpoint, "/"),
		model:    o.Model,
		apiKey:   o.APIKey,
		http:     &c,
	}
}

// Configured reports whether this client has somewhere to send requests.
func (c *Client) Configured() bool { return c != nil && c.endpoint != "" && c.model != "" }

// Model is the configured model name, for recording alongside a stored decision.
func (c *Client) Model() string {
	if c == nil {
		return ""
	}
	return c.model
}

// Endpoint is the configured base URL, for a health report. It carries no credential.
func (c *Client) Endpoint() string {
	if c == nil {
		return ""
	}
	return c.endpoint
}

type request struct {
	Model     string              `json:"model"`
	State     string              `json:"state"`
	Images    [][]byte            `json:"images,omitempty"`
	Questions map[string]Question `json:"questions"`
}

// Decide answers every question about one state in a single round trip.
//
// Asking together is the point rather than an optimisation: the questions share one
// forward pass over the input, so five questions cost about what one does. Callers
// should assemble a whole schema instead of looping.
func (c *Client) Decide(ctx context.Context, state string, images [][]byte, questions map[string]Question) (*Result, error) {
	if !c.Configured() {
		return nil, ErrNotConfigured
	}
	if strings.TrimSpace(state) == "" {
		return nil, errors.New("systemone: empty state")
	}
	if len(questions) == 0 {
		return nil, errors.New("systemone: no questions")
	}
	// Sorted so the error is the same one every time for a schema with several faults.
	names := make([]string, 0, len(questions))
	for name := range questions {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if err := questions[name].Validate(name); err != nil {
			return nil, err
		}
	}
	if len(images) > MaxImages {
		return nil, fmt.Errorf("systemone: %d images, at most %d", len(images), MaxImages)
	}
	total := 0
	for i, img := range images {
		if len(img) > MaxImageBytes {
			return nil, fmt.Errorf("systemone: image %d is %d bytes, over the %d limit", i, len(img), MaxImageBytes)
		}
		total += len(img)
	}
	if total > MaxTotalImage {
		return nil, fmt.Errorf("systemone: %d bytes of images, over the %d limit", total, MaxTotalImage)
	}

	body, err := json.Marshal(request{Model: c.model, State: state, Images: images, Questions: questions})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint+"/v1/systemone", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("systemone: %s: %w", c.model, err)
	}
	defer resp.Body.Close()

	// Capped: this is an attacker-adjacent path in the sense that the state came from a
	// message, and a response is a handful of numbers.
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("systemone: reading response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("systemone: %s: %s: %s", c.model, resp.Status, firstLine(raw))
	}

	var out Result
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("systemone: decoding response: %w", err)
	}
	// An endpoint that answers 200 with an error body, which Ollama does for a model it
	// cannot load, decodes cleanly into an empty Result. Treat that as a failure rather
	// than as a set of zero decisions, because zero decisions reads as "nothing found".
	if len(out.Answers) == 0 {
		return nil, fmt.Errorf("systemone: %s: no answers: %s", c.model, firstLine(raw))
	}
	for name := range questions {
		if _, ok := out.Answers[name]; !ok {
			return nil, fmt.Errorf("systemone: %s: no answer for %q", c.model, name)
		}
	}
	return &out, nil
}

func firstLine(b []byte) string {
	s := strings.TrimSpace(string(b))
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	return s
}

// Level names the score level an answer landed on, by rounding to the nearest index.
//
// The score is a weighted average, so 2.77 on a four-level scale means "mostly the top
// level, with some weight on the one below". Rounding is for display and for a threshold;
// the raw score is what should be stored and compared.
func (a Answer) Level() string {
	if a.Type != TypeScore || len(a.Legend) == 0 {
		return ""
	}
	return a.Legend[fmt.Sprintf("%d", int(a.Score+0.5))]
}
