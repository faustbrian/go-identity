//go:build integration

package passwordpostgres

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	password "github.com/faustbrian/go-identity/password"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

func testResetRequestLocales(t *testing.T, ctx context.Context, previous *ResetService, keys *keyring.Provider, mail resetRequestDeliveryPreparation, mailCrypto *envelope.Service, base password.ResetRequestRequest) {
	t.Helper()
	c := previous.config()
	request := *c.Request
	c.Request = &request
	c.ConfigurationID += "-locales"
	c.Request.Delivery.RequestLocales = true
	c.Request.Delivery.Locales = []string{"en", "fi"}
	template := delivery.Template{ID: mail.template, Version: uint64(mail.templateVersion), Channel: delivery.ChannelEmail, Locale: "en", Body: "Default: {{.link}}", ContentType: "text/plain", RequiredVariables: []string{"link"}, VariableSchema: []delivery.VariableSchema{{Name: "link", Kind: "url", Sensitive: true}}, AllowedOrigins: []string{"https://identity.test"}, MaxRenderedBytes: 4096}
	finnish := template
	finnish.Locale, finnish.Body = "fi", "Reset: {{.link}}"
	renderer, err := delivery.NewTemplateRenderer([]delivery.Template{template, finnish})
	if err != nil {
		t.Fatal(err)
	}
	c.Request.Delivery.Renderer = renderer
	for _, locales := range [][]string{{"FI"}, {"fi", "fi"}, {"en_US"}, {"en", "fi", "sv", "da", "de", "fr", "es", "it", "pt"}} {
		invalid := c
		invalidRequest := *c.Request
		invalid.Request = &invalidRequest
		invalid.Request.Delivery.Locales = locales
		if _, err := NewResetService(previous.pool, invalid, keys); err == nil {
			t.Fatal("noncanonical or unbounded selected locale allowlist admitted")
		}
	}
	service, err := NewResetService(previous.pool, c, keys)
	if err != nil {
		t.Fatal("request-selected reset composition", err)
	}
	r := base
	r.CommandID, _ = identity.NewCommandID()
	r.Caller = base.Caller.Clone()
	r.Caller.CorrelationID = string(r.CommandID)
	r.IdempotencyKey, _ = identity.NewIdempotencyKey([]byte("synthetic-public-reset-locale-request"))
	r.DeliveryLocales = []string{"fi"}
	accepted, err := service.ResetRequest(ctx, r)
	if err != nil || accepted.Validate() != nil || !accepted.Accepted {
		t.Fatal("request-selected native reset failed", err)
	}
	command, _ := base64.RawURLEncoding.DecodeString(string(accepted.CommandID))
	assertEffects := func(command []byte, id identity.CommandID, want int) {
		t.Helper()
		var messages, grants int
		if err := service.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.delivery_intents WHERE command_id=$1),(SELECT count(*) FROM capability_identity_one_use WHERE origin_command_id=$2)`, command, string(id)).Scan(&messages, &grants); err != nil || messages != want || grants != want {
			t.Fatal("selected locale changed original issuance/delivery effects", err)
		}
	}
	assertEffects(command, accepted.CommandID, 1)
	restarted, err := NewResetService(previous.pool, c, keys)
	if err != nil {
		t.Fatal("localized reset restart", err)
	}
	if replay, err := restarted.ResetRequest(ctx, r); err != nil || replay != accepted {
		t.Fatal("localized reset replay replaced original command", err)
	}
	changed := r
	changed.DeliveryLocales = []string{"en"}
	var conflict identity.ConflictError
	if _, err := restarted.ResetRequest(ctx, changed); !errors.As(err, &conflict) {
		t.Fatal("changed effective locale reused original request key", err)
	}
	assertEffects(command, accepted.CommandID, 1)
	// The capture accepts only "Reset: " bodies. The static default's English
	// template emits "Default: ", so this crosses the real renderer and sealed
	// delivery worker rather than merely asserting the requested locale field.
	proof := captureResetDelivery(t, ctx, service.pool, mail, c.Coordinator, string(r.Identifier), mailCrypto)
	defer proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil })
	for _, locales := range [][]string{{"fi"}, {"en"}} {
		suppressed := r
		suppressed.CommandID, _ = identity.NewCommandID()
		suppressed.Caller = r.Caller.Clone()
		suppressed.Caller.CorrelationID = string(suppressed.CommandID)
		suppressed.IdempotencyKey, _ = identity.NewIdempotencyKey([]byte("synthetic-reset-locale-suppressed-" + locales[0]))
		suppressed.Identifier = "missing-localized-reset@example.test"
		suppressed.DeliveryLocales = locales
		result, err := restarted.ResetRequest(ctx, suppressed)
		if err != nil || !result.Accepted || result.Outcome != accepted.Outcome {
			t.Fatal("locale selection enumerated a suppressed recipient", err)
		}
		id, _ := base64.RawURLEncoding.DecodeString(string(result.CommandID))
		assertEffects(id, result.CommandID, 0)
	}
}
