package delivery

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// Each malformed declaration is refused at construction with the redacted
// ErrInvalidInput, before any message can render through it.
func TestTemplateRendererRefusesMalformedDeclarations(t *testing.T) {
	cases := map[string]func(*Template){
		"invalid required name": func(t *Template) { t.RequiredVariables = []string{"bad name"} },
		"duplicate schema name": func(t *Template) {
			t.RequiredVariables, t.VariableSchema = []string{"name", "other"}, []VariableSchema{{Name: "name", Kind: "text"}, {Name: "name", Kind: "text"}}
		},
		"invalid origin":             func(t *Template) { t.AllowedOrigins = []string{"http://example.invalid"} },
		"unparsable subject":         func(t *Template) { t.Subject = "Verify {{.name" },
		"html marker literal":        func(t *Template) { *t = htmlTemplate(); t.Body = `<p>` + markerPrefix + `0X</p>` },
		"html entity marker literal": func(t *Template) { *t = htmlTemplate(); t.Body = `<p>&#71;OLIBDELIVERYVAR</p>{{.name}}{{.link}}` },
		"html unparsable body":       func(t *Template) { *t = htmlTemplate(); t.Body = `<p>{{.name</p>` },
		"html unterminated tag":      func(t *Template) { *t = htmlTemplate(); t.Body = `<a href="{{.link}}">x</a><p title="{{.name}}"` },
		"html url in text":           func(t *Template) { *t = htmlTemplate(); t.Body = `<p title="{{.name}}">x{{.link}}</p>` },
		"html too many attributes": func(t *Template) {
			*t = htmlTemplate()
			t.Body = `<p` + manyAttributes(33) + ` title="{{.name}}"><a href="{{.link}}">x</a></p>`
		},
		"html oversized attribute": func(t *Template) {
			*t = htmlTemplate()
			t.Body = `<p class="` + strings.Repeat("c", 4097) + `" title="{{.name}}"><a href="{{.link}}">x</a></p>`
		},
		"html href off an anchor": func(t *Template) {
			*t = htmlTemplate()
			t.Body = `<p href="https://example.invalid" title="{{.name}}"><a href="{{.link}}">x</a></p>`
		},
		"html url in title":      func(t *Template) { *t = htmlTemplate(); t.Body = `<p title="{{.link}}">{{.name}}</p>` },
		"html variable in class": func(t *Template) { *t = htmlTemplate(); t.Body = `<p class="{{.name}}"><a href="{{.link}}">x</a></p>` },
		"html token budget": func(t *Template) {
			*t = htmlTemplate()
			t.Body = strings.Repeat("a<br>", 32769) + `<p title="{{.name}}"><a href="{{.link}}">x</a></p>`
		},
	}
	for name, mutate := range cases {
		template := plainTemplate()
		mutate(&template)
		if r, err := NewTemplateRenderer([]Template{template}); !errors.Is(err, ErrInvalidInput) || r != nil {
			t.Fatalf("%s: declaration accepted: %v", name, err)
		}
	}
}

// Code and timestamp variables render their exact values; a timestamp is
// RFC 3339 in UTC.
func TestTemplateRendererRendersCodeAndTimestamp(t *testing.T) {
	template := plainTemplate()
	template.Body = "Code {{.code}} until {{.until}}"
	template.Subject = "Code"
	template.RequiredVariables = []string{"code", "until"}
	template.VariableSchema = []VariableSchema{{Name: "code", Kind: "code", Sensitive: true}, {Name: "until", Kind: "timestamp"}}
	r, err := NewTemplateRenderer([]Template{template})
	if err != nil {
		t.Fatal(err)
	}
	m := validMessage()
	until := time.Date(2026, 12, 28, 9, 30, 0, 5, time.UTC)
	m.Variables = []TemplateVariable{{Name: "code", Kind: "code", CodeValue: "123456", Sensitive: true}, {Name: "until", Kind: "timestamp", TimeValue: until}}
	out, err := r.Render(context.Background(), m)
	if err != nil || out.Body != "Code 123456 until 2026-12-28T09:30:00.000000005Z" {
		t.Fatal("code or timestamp rendered differently", out.Body, err)
	}
}

// Render refuses an invalid message, a subject over its byte bound, an empty
// rendered body, and cancellation seen between segments.
func TestTemplateRendererRefusesUnrenderableMessages(t *testing.T) {
	r, err := NewTemplateRenderer([]Template{plainTemplate()})
	if err != nil {
		t.Fatal(err)
	}
	invalid := validMessage()
	invalid.Variables = append(invalid.Variables, TemplateVariable{Name: "bad name", Kind: "text"})
	if _, err := r.Render(context.Background(), invalid); err != ErrInvalidInput {
		t.Fatal("a message with an invalid variable rendered", err)
	}
	if invalid.Validate() != ErrInvalidInput {
		t.Fatal("a message with an invalid variable validated")
	}
	if _, err := r.Render(&flipContext{Context: context.Background(), after: 2}, validMessage()); !errors.Is(err, context.Canceled) {
		t.Fatal("a render cancelled between segments returned content", err)
	}
	long := plainTemplate()
	long.MaxRenderedBytes = 16
	empty := plainTemplate()
	empty.Version, empty.Subject, empty.Body = 2, "Verify", "{{.name}}"
	r, err = NewTemplateRenderer([]Template{long, empty})
	if err != nil {
		t.Fatal(err)
	}
	m := validMessage()
	m.Variables[0].TextValue = strings.Repeat("n", 32)
	if _, err := r.Render(context.Background(), m); err != ErrInvalidInput {
		t.Fatal("a subject over its byte bound rendered", err)
	}
	m = validMessage()
	m.TemplateVersion = 2
	m.Variables[0].TextValue = ""
	if out, err := r.Render(context.Background(), m); err != ErrInvalidInput || out.Body != "" {
		t.Fatal("an empty body rendered", err)
	}
}

// A cancelled caller gets the context error from a constructed executor.
func TestOutcomeQueryHonoursCancellationOnEntry(t *testing.T) {
	executor, err := NewOutcomeQueryExecutor(time.Second, 1, outcomeQuerierFunc(func(context.Context, OutcomeQuery) (OutcomeObservation, error) {
		t.Fatal("a cancelled query reached the provider")
		return OutcomeObservation{}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	q := OutcomeQuery{TenantID: "tenant", IntentID: "synthetic-intent-0001", Generation: 3, ProviderIdempotencyKey: "synthetic-provider-key", Checkpoint: "synthetic-cursor"}
	if _, err := executor.Query(cancelledContext(), q); !errors.Is(err, context.Canceled) {
		t.Fatal("a cancelled query was not the context error", err)
	}
}

type outcomeQuerierFunc func(context.Context, OutcomeQuery) (OutcomeObservation, error)

func (f outcomeQuerierFunc) QueryOutcome(ctx context.Context, q OutcomeQuery) (OutcomeObservation, error) {
	return f(ctx, q)
}

// manyAttributes returns n distinct attributes; the tokenizer drops repeated
// names, so each needs its own. The closed vocabulary allows at most 18
// distinct names on one element, so no 33-attribute tag can be otherwise
// valid: the limit check runs before the per-attribute checks, and this row
// proves only that such a tag is refused.
func manyAttributes(n int) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, ` data-a%d="c"`, i)
	}
	return b.String()
}
