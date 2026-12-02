// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/lazaretemail/lazaret/systemone"
)

// TriageClassify answers ml.triage_classify with a System One decision model.
//
// This is the fast path for user-reported mail: one request, every question answered in
// a single forward pass, calibrated probabilities instead of prose. Measured on this
// project's hardware with clef-flash 9B fully GPU-resident, the median was 0.38s.
//
// # Why the questions live here and not in the caller
//
// The question schema *is* the classifier. There is no trained head, no label set baked
// into weights: the `criteria` strings are what the model compares against, so changing
// one sentence changes the detector. Keeping them server-side next to the measurement
// means a deployment cannot silently retune detection by editing a caller, and the wire
// shape stays `Request{Text, Image, Options, MDM}` with only a set *name* crossing it.
//
// # Nothing leaves the deployment unless configured
//
// With no endpoint this reports unavailable, exactly as Translate does. An operator who
// has not chosen a model gets reports that route to a human, which is the correct
// behaviour and not a degraded one.
type TriageClassify struct {
	client *systemone.Client
}

func NewTriageClassify(endpoint, apiKey, model string, timeout time.Duration) *TriageClassify {
	return &TriageClassify{client: systemone.New(&systemone.Options{
		Endpoint: strings.TrimRight(endpoint, "/"),
		Model:    model,
		APIKey:   apiKey,
		Timeout:  timeout,
	})}
}

func (t *TriageClassify) Capability() string { return "ml.triage_classify" }
func (t *TriageClassify) Close() error       { return nil }

// maxStateRunes bounds what is sent to the model.
//
// Latency is a function of input length rather than of the model, measured over 1,051
// real emails: 0.32s at 500-1,000 input tokens, 0.65s at 1,000-2,000, and 1.93s at
// 2,000-4,000. Holding the sub-500ms budget means holding the input down, and the
// question schema alone costs roughly 400 tokens before any message is added.
//
// 6,000 runes is about 1,700 tokens of English including the schema. The caller is
// expected to have truncated already; this is the backstop, because a caller that
// forgets turns a fast path into a slow one silently.
const maxStateRunes = 6000

// triageQuestions is the schema validated against 1,051 real emails.
//
// Do not reword casually. The wording below is what produced the measured numbers in the
// plan: zero of 550 unwanted messages called legitimate, severity separating every source
// monotonically (easy_ham median 0.11, spam ~1.3, phishing 2.11), and category confidence
// of 100% accuracy above 0.95 against ~80% below 0.70.
//
// # One boundary is known to be wrong
//
// 59 of 251 SpamAssassin hard_ham messages were classified spam_graymail: ZDNet, CNET
// Shopper, Tesco and Amazon marketing. That is *correct* by the wording below, which says
// "unwanted bulk, marketing", but it is wrong for a product where a newsletter the user
// subscribed to is legitimate. All 59 scored severity below 1.6 and mostly below 1.0, so
// they do not reach an analyst at the recommended threshold, which is why this ships as
// measured rather than hastily reworded.
//
// Fixing it means changing "unwanted bulk, marketing" and re-running the harness, because
// a reworded criterion invalidates every number above. That is a measured change, not an
// edit.
func triageQuestions() map[string]systemone.Question {
	return map[string]systemone.Question{
		"category": systemone.Choice("What kind of email is this?", map[string]string{
			"credential_phishing": "Tries to get the reader to enter a password or log in to a fake page",
			"bec":                 "Business email compromise: impersonates a colleague or executive to request money, data or a payment change",
			"malware":             "Carries or links to a malicious file",
			"spam_graymail":       "Unwanted bulk, marketing or scam mail that is not trying to steal credentials or impersonate anyone the reader knows",
			"legitimate":          "Genuine mail the recipient would expect, including mailing lists and notifications they subscribed to",
		}),
		// This wording conflates "references a brand" with "impersonates one", and it
		// shows. A genuine Anthropic billing notice scored 0.725 here, because it is
		// authentically about a well-known brand. Measured the other way the signal is
		// strong — 0.901 median across attack-class calls against 0.011 on easy_ham —
		// so it discriminates, but the false-positive tail is real brands talking about
		// themselves.
		//
		// Rewording it to contrast an imitation against an authentic sender needs the
		// harness re-run, so it is recorded rather than quietly changed. Until then,
		// treat this as corroborating evidence and never as a verdict on its own.
		"brand_impersonation": systemone.Noul(
			"Does this message impersonate a well-known brand or organisation?",
			"No brand is being impersonated",
			"A real brand is being imitated to gain the reader's trust"),
		"severity": systemone.Score("How much risk does this message pose to the recipient?",
			"None: harmless, no action needed",
			"Low: unwanted but not dangerous",
			"Medium: suspicious, worth an analyst looking",
			"High: active attack, remove from mailboxes now"),
	}
}

// questionSets are selectable by name through Request.Options["question_set"].
//
// One set today. The map exists because the alternative, a caller passing its own
// schema, is the thing this type is arranged to prevent: a schema is a detector, and a
// detector that arrives over the wire cannot be measured or reviewed.
var questionSets = map[string]func() map[string]systemone.Question{
	"":       triageQuestions, // the default
	"triage": triageQuestions,
}

// triageResult is the published shape of this capability.
//
// Probabilities and confidence are carried through rather than reduced to a label,
// because the routing decision belongs to the caller and because a stored record of
// "medium" is not reviewable while a stored 2.54 with its legend is.
type triageResult struct {
	Model      string  `json:"model,omitempty"`
	Category   string  `json:"category,omitempty"`
	Confidence float64 `json:"confidence,omitempty"`
	Severity   float64 `json:"severity,omitempty"`

	// BrandImpersonation is P(true), not a boolean. The caller thresholds it.
	BrandImpersonation float64 `json:"brand_impersonation,omitempty"`

	// Probabilities is per-category, so a near-tie is visible rather than hidden
	// behind the winner.
	Probabilities map[string]float64 `json:"probabilities,omitempty"`

	// SeverityLegend maps a level index to its description, so a stored severity is
	// interpretable later without this source file.
	SeverityLegend map[string]string `json:"severity_legend,omitempty"`

	InputTokens int `json:"input_tokens,omitempty"`

	// Unavailable is set when no model is configured or the model could not be
	// reached. It is never combined with a category: a report that could not be
	// classified must not look like one classified as harmless.
	Unavailable bool   `json:"unavailable,omitempty"`
	Reason      string `json:"reason,omitempty"`
}

func (t *TriageClassify) Infer(ctx context.Context, req Request) (any, error) {
	state := strings.TrimSpace(req.Text)
	if state == "" {
		return triageResult{Unavailable: true, Reason: "nothing to classify"}, nil
	}
	if r := []rune(state); len(r) > maxStateRunes {
		state = string(r[:maxStateRunes])
	}

	setName := req.Options["question_set"]
	build, ok := questionSets[setName]
	if !ok {
		// A named set that does not exist is a caller bug, and answering with the
		// default would hide it behind plausible numbers.
		return nil, fmt.Errorf("unknown question set %q (have %s)", setName, knownSets())
	}

	if !t.client.Configured() {
		return triageResult{Unavailable: true, Reason: "no decision model configured"}, nil
	}

	var images [][]byte
	if len(req.Image) > 0 {
		images = [][]byte{req.Image}
	}

	res, err := t.client.Decide(ctx, state, images, build())
	if err != nil {
		// Unavailable rather than an error, so a caller that asked for several things
		// keeps the rest. The engine turns this into enrich.Unavailable, which reaches
		// a verdict as indeterminate and never as clean.
		return triageResult{Unavailable: true, Reason: firstLineOf(err.Error())}, nil
	}

	cat := res.Answers["category"]
	sev := res.Answers["severity"]
	return triageResult{
		Model:              res.Model,
		Category:           cat.Choice,
		Confidence:         cat.Confidence,
		Probabilities:      cat.Probabilities,
		Severity:           sev.Score,
		SeverityLegend:     sev.Legend,
		BrandImpersonation: res.Answers["brand_impersonation"].Noul,
		InputTokens:        res.Usage.InputTokens,
	}, nil
}

func knownSets() string {
	names := make([]string, 0, len(questionSets))
	for n := range questionSets {
		if n != "" {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}

func firstLineOf(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 200 {
		s = s[:200] + "…"
	}
	return s
}
