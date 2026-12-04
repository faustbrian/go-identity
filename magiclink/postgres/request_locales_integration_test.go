//go:build integration

package magiclinkpostgres

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	"github.com/faustbrian/go-identity/magiclink"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

func testNativeMagicLinkRequestLocales(t *testing.T, ctx context.Context, pool *database.Pool, c RequestConfig, keys *keyring.Provider, crypto *envelope.Service, r magiclink.RequestRequest, historyInstalled bool) {
	t.Helper()
	c.ConfigurationID += "-locales"
	c.Delivery.RequestLocales = true
	c.Delivery.Locales = []string{"en", "fi"}
	template := delivery.Template{ID: c.Delivery.TemplateID, Version: uint64(c.Delivery.TemplateVersion), Channel: delivery.ChannelEmail, Locale: "en", Body: "Sign in: {{.link}}", ContentType: "text/plain", RequiredVariables: []string{"link"}, VariableSchema: []delivery.VariableSchema{{Name: "link", Kind: "url", Sensitive: true}}, AllowedOrigins: []string{"https://app.test"}, MaxRenderedBytes: 4096}
	finnish := template
	finnish.Locale, finnish.Body = "fi", "Kirjaudu: {{.link}}"
	renderer, err := delivery.NewTemplateRenderer([]delivery.Template{template, finnish})
	if err != nil {
		t.Fatal(err)
	}
	c.Delivery.Renderer = renderer
	partialCatalog := c
	partialCatalog.Delivery.Renderer, err = delivery.NewTemplateRenderer([]delivery.Template{template})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewRequestService(pool, partialCatalog, keys); err == nil {
		t.Fatal("selected Finnish delivery admitted with only an English template")
	}
	smallFinnish := finnish
	smallFinnish.MaxRenderedBytes = 96
	undersizedCatalog := c
	undersizedCatalog.Delivery.Renderer, err = delivery.NewTemplateRenderer([]delivery.Template{template, smallFinnish})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewRequestService(pool, undersizedCatalog, keys); err == nil {
		t.Fatal("selected Finnish delivery admitted without capacity for its bounded link")
	}
	for _, locales := range [][]string{{"FI"}, {"fi", "fi"}, {"en_US"}, {"en", "fi", "sv", "da", "de", "fr", "es", "it", "pt"}} {
		invalid := c
		invalid.Delivery.Locales = locales
		if _, err := NewRequestService(pool, invalid, keys); err == nil {
			t.Fatal("noncanonical or unbounded selected locale configuration admitted")
		}
	}
	service, err := NewRequestService(pool, c, keys)
	if err != nil {
		t.Fatal("localized native composition", err)
	}
	static := c
	static.Delivery.RequestLocales = false
	legacy, err := NewRequestService(pool, static, keys)
	if err != nil || legacy.configuration != service.configuration {
		t.Fatal("delivery selection changed the credential profile", err)
	}
	r.DeliveryLocales = []string{"fi"}
	original, err := service.Request(ctx, r)
	if err != nil || original.Validate() != nil || !original.Accepted {
		t.Fatal("localized request failed", err)
	}
	restarted, err := NewRequestService(pool, c, keys)
	if err != nil {
		t.Fatal("localized native restart", err)
	}
	if replay, err := restarted.Request(ctx, r); err != nil || replay != original {
		t.Fatal("same effective chain changed original request", err)
	}
	changed := r
	changed.DeliveryLocales = []string{"en"}
	_, err = restarted.Request(ctx, changed)
	if _, ok := errors.AsType[identity.ConflictError](err); !ok {
		t.Fatal("changed effective chain reused the original request key", err)
	}
	query := identity.RecoveryQuery{TenantID: r.TenantID, CommandID: original.CommandID, AnonymousFlowID: string(r.PreAuthID), ActorID: identity.ActorID(r.Caller.Request.Subject.ID), ActorKind: r.Caller.Request.Subject.Kind, OperationID: "identity.magic-link.request"}
	if recovered, err := restarted.RecoverRequest(ctx, query, r.Caller); err != nil || recovered != original {
		t.Fatal("localized request changed proof-free recovery", err)
	}
	var messages, grants int
	if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.delivery_intents WHERE command_id=$1),(SELECT count(*) FROM capability_identity_one_use WHERE origin_command_id=$2)`, mustCommandBytes(t, original.CommandID), string(original.CommandID)).Scan(&messages, &grants); err != nil || messages != 1 || grants != 1 {
		t.Fatal("locale replay or conflict replaced original issuance/delivery", err)
	}
	proof := captureMagicLinkDeliveryFor(t, ctx, pool, c, crypto, string(r.Email), historyInstalled, "Kirjaudu: ")
	if proof.ValidateBounds(32, c.Issuer.Crypto.Limits.MaxTokenBytes) != nil {
		t.Fatal("real localized delivery lost original link custody")
	}
	if replay, err := restarted.Request(ctx, r); err != nil || replay != original {
		t.Fatal("post-delivery retry changed the original request", err)
	}
}
