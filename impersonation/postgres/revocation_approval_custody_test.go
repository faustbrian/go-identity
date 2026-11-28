package impersonationpostgres

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
	secretenvelope "github.com/faustbrian/go-secret-envelope/v2"
)

func TestRevocationApprovalReasonOpensBothRetainedFormatsWithoutActivationAuthority(t *testing.T) {
	for _, fixture := range revocationApprovalReasonFixtures(t) {
		t.Run(fixture.name, func(t *testing.T) {
			got, err := openRevocationApprovalReason(t.Context(), fixture.service, fixture.grant, fixture.decision)
			if err != nil || got != fixture.reason {
				t.Fatal("retained approval reason did not round trip", err)
			}
			if bytes.Contains(fixture.decision.payload, []byte(fixture.reason.StorageText())) {
				t.Fatal("retained approval envelope exposed its reason")
			}
			if fixture.name == "legacy-v1" {
				reason, epoch, err := openActivationApproval(t.Context(), fixture.service, fixture.grant, fixture.decision)
				if err == nil || reason != (impersonation.Reason{}) || epoch != (approvalEpoch{}) {
					t.Fatal("reading a legacy reason invented activation authority")
				}
			}
		})
	}
}

func TestRevocationApprovalReasonRejectsForeignTupleAndInvalidInput(t *testing.T) {
	for _, fixture := range revocationApprovalReasonFixtures(t) {
		for _, variant := range []struct {
			name  string
			alter func(*grantRecord, *approvalRecord)
		}{
			{"tenant", func(g *grantRecord, _ *approvalRecord) { g.tenant = "other-tenant" }},
			{"grant", func(g *grantRecord, _ *approvalRecord) { g.id = "AwMDAwMDAwMDAwMDAwMDAw" }},
			{"requester", func(g *grantRecord, _ *approvalRecord) { g.requester = "other-requester" }},
			{"target", func(g *grantRecord, _ *approvalRecord) { g.target = "other-target" }},
			{"approver", func(_ *grantRecord, a *approvalRecord) { a.approver = "other-approver" }},
			{"digest", func(g *grantRecord, _ *approvalRecord) { g.digest[0] ^= 1 }},
			{"zero-digest", func(g *grantRecord, _ *approvalRecord) { g.digest = [32]byte{} }},
			{"empty-command", func(_ *grantRecord, a *approvalRecord) { a.commandID = "" }},
			{"invalid-command", func(_ *grantRecord, a *approvalRecord) { a.commandID = "not-a-command" }},
			{"grant-command-collision", func(g *grantRecord, a *approvalRecord) { a.commandID = identity.CommandID(g.id) }},
			{"empty-envelope", func(_ *grantRecord, a *approvalRecord) { a.payload = nil }},
			{"oversized-envelope", func(_ *grantRecord, a *approvalRecord) { a.payload = make([]byte, maximumCustodyEnvelope+1) }},
			{"malformed-envelope", func(_ *grantRecord, a *approvalRecord) { a.payload = []byte("not-an-envelope") }},
			{"tampered-envelope", func(_ *grantRecord, a *approvalRecord) {
				a.payload = bytes.Clone(a.payload)
				a.payload[len(a.payload)-1] ^= 1
			}},
		} {
			t.Run(fixture.name+"/"+variant.name, func(t *testing.T) {
				grant, decision := fixture.grant, fixture.decision
				variant.alter(&grant, &decision)
				before := fixture.provider.calls
				got, err := openRevocationApprovalReason(t.Context(), fixture.service, grant, decision)
				if err == nil || got != (impersonation.Reason{}) {
					t.Fatal("foreign or invalid approval custody yielded a reason")
				}
				assertCustodyTestRedacted(t, err, fixture.reason.StorageText(), "custody-v1")
				if strings.Contains(variant.name, "command") && fixture.provider.calls != before {
					t.Fatal("invalid command reached decryption")
				}
			})
		}
		for _, variant := range []string{"nil-context", "canceled-context", "expired-context", "nil-service", "provider-failure"} {
			t.Run(fixture.name+"/"+variant, func(t *testing.T) {
				ctx, service := t.Context(), fixture.service
				switch variant {
				case "nil-context":
					ctx = nil
				case "canceled-context":
					var cancel context.CancelFunc
					ctx, cancel = context.WithCancel(ctx)
					cancel()
				case "expired-context":
					var cancel context.CancelFunc
					ctx, cancel = context.WithDeadline(ctx, time.Unix(0, 0))
					defer cancel()
				case "nil-service":
					service = nil
				case "provider-failure":
					fixture.provider.failure = errors.New("private provider detail")
					defer func() { fixture.provider.failure = nil }()
				}
				got, err := openRevocationApprovalReason(ctx, service, fixture.grant, fixture.decision)
				if err == nil || got != (impersonation.Reason{}) {
					t.Fatal("unavailable approval custody yielded a reason")
				}
				assertCustodyTestRedacted(t, err, fixture.reason.StorageText(), "private provider detail", "custody-v1")
			})
		}
		if fixture.name == "rich-v2" {
			decision := fixture.decision
			decision.commandID = "AwMDAwMDAwMDAwMDAwMDAw"
			if got, err := openRevocationApprovalReason(t.Context(), fixture.service, fixture.grant, decision); err == nil || got != (impersonation.Reason{}) {
				t.Fatal("rich approval accepted another historical command")
			}
		}
	}
}

func TestRevocationApprovalReasonRejectsAuthenticatedNoncanonicalLegacyPayloads(t *testing.T) {
	fixture := revocationApprovalReasonFixtures(t)[1]
	binding, err := custodyBinding("approval-reason", fixture.grant.tenant, fixture.grant.id, fixture.grant.requester, fixture.grant.target, fixture.decision.approver, fixture.grant.digest)
	if err != nil {
		t.Fatal(err)
	}
	for _, variant := range []struct{ name, wire string }{
		{"unknown-version", `{"version":2,"reason":"private retained reason"}`},
		{"unknown-field", `{"version":1,"reason":"private retained reason","authority":1}`},
		{"duplicate-field", `{"version":1,"reason":"other reason","reason":"private retained reason"}`},
		{"reordered-fields", `{"reason":"private retained reason","version":1}`},
		{"whitespace", ` {"version":1,"reason":"private retained reason"}`},
		{"trailing-value", `{"version":1,"reason":"private retained reason"}{}`},
		{"malformed-json", `{"version":1,"reason":`},
		{"empty-reason", `{"version":1,"reason":""}`},
		{"oversized-reason", `{"version":1,"reason":"` + strings.Repeat("x", 1025) + `"}`},
		{"oversized-plaintext", strings.Repeat("x", maximumApprovalPlaintext+1)},
	} {
		t.Run(variant.name, func(t *testing.T) {
			decision := fixture.decision
			decision.payload, err = encryptCustody(t.Context(), fixture.service, "custody-v1", binding, []byte(variant.wire), maximumApprovalPlaintext+1)
			if err != nil {
				t.Fatal("seal authenticated rejected legacy fixture", err)
			}
			got, err := openRevocationApprovalReason(t.Context(), fixture.service, fixture.grant, decision)
			if err == nil || got != (impersonation.Reason{}) {
				t.Fatal("authenticated invalid legacy payload yielded a reason")
			}
			assertCustodyTestRedacted(t, err, fixture.reason.StorageText(), "custody-v1")
		})
	}
}

type revocationApprovalReasonFixture struct {
	name     string
	service  *secretenvelope.Service
	provider *custodyTestProvider
	grant    grantRecord
	decision approvalRecord
	reason   impersonation.Reason
}

func revocationApprovalReasonFixtures(t *testing.T) []revocationApprovalReasonFixture {
	t.Helper()
	service, provider := newCustodyTestService(t)
	original := custodyTestOriginal(t).request
	grant := grantRecord{tenant: original.Tenant(), id: "AQEBAQEBAQEBAQEBAQEBAQ", requester: original.Actor().User(), target: original.Target().User(), digest: original.Digest()}
	decision := approvalRecord{commandID: "AgICAgICAgICAgICAgICAg", approver: "review-admin"}
	reason, err := impersonation.NewReason("private retained reason")
	if err != nil {
		t.Fatal(err)
	}
	epoch := approvalEpoch{userVersion: 5, authorizationVersion: 8, namespace: "admin-policy"}
	rich, err := sealActivationApproval(t.Context(), service, "custody-v1", grant, decision, reason, epoch)
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := sealApprovalReason(t.Context(), service, "custody-v1", grant.tenant, grant.id, grant.requester, grant.target, decision.approver, grant.digest, reason)
	if err != nil {
		t.Fatal(err)
	}
	decision.payload = rich
	fixtures := []revocationApprovalReasonFixture{{"rich-v2", service, provider, grant, decision, reason}}
	decision.payload = legacy
	return append(fixtures, revocationApprovalReasonFixture{"legacy-v1", service, provider, grant, decision, reason})
}
