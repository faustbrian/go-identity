package postgres

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func oidcLocalOriginFixture(t *testing.T, index int) (identity.CommandBinding, commandObservation, CommandPlan, []byte, [5][32]byte) {
	t.Helper()
	op := oidcLocalDispositionOriginOperation(index)
	b := featureCodecSpec().Binding
	raw := [16]byte{byte(index + 1)}
	b.CommandID = identity.CommandID(base64.RawURLEncoding.EncodeToString(raw[:]))
	b.OperationID, b.SchemaID, b.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	b.RecordID = "provider-original"
	b.UserID = identity.UserID("historical-administrator-" + strconv.Itoa(index))
	b.ActorID, b.ActorKind = identity.ActorID(b.UserID), authorization.SubjectUser
	b.CorrelationID = string(b.CommandID)
	reg := oidcLocalDispositionOriginRegistration(index)
	events := [...]string{"sso.provider_credentials_rotated.v1", "sso.provider_enabled.v1", "enterprise_provider.disabled.v1", "enterprise_provider.deletion_requested.v1"}
	var p CommandPlan
	if index == 4 {
		b, p = ssoOIDCSigninPlanFixture(t)
	} else {
		life := LifecyclePlan{EventType: events[index], BeforeVersion: uint64(index + 1), AfterVersion: uint64(index + 2)}
		p = CommandPlan{Contributors: []ContributorDescriptor{
			{Owner: "identity/postgres", ContractID: "identity.domain", Version: 1},
			{Owner: "identity/risk/postgres", ContractID: "identity.risk.store", Version: 1},
			{Owner: "audit/postgres", ContractID: "identity.security_audit", Version: 1},
			{Owner: "outbox/postgres", ContractID: "identity.lifecycle", Version: 1}, reg.Contributor,
		}, Feature: &reg, SubjectType: "sso_provider", Lifecycle: &life, CommandCounters: &CommandCounterPlan{PolicyVersion: 1, Fingerprint: [32]byte{1}},
			Audits: []AuditPlan{{EventType: op.OperationID, SchemaVersion: 1, Required: true, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionClass: "protected", RetentionPolicyVersion: 1, BindingDigest: [32]byte{9}}}}
	}
	// This is an immutable native fingerprint fixture, not a reconstruction
	// of unavailable historical browser/session credentials.
	fp := [32]byte{7}
	wire, err := encodeFeaturePlan(b, fp, p)
	if err != nil {
		t.Fatal(err)
	}
	safe := commandSafeFields(b, &op)
	result := identity.CommandResult{Binding: b, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "audit-original",
		Feature: &identity.FeatureReceipt{Operation: op, BeforeVersion: p.Lifecycle.BeforeVersion, AfterVersion: p.Lifecycle.AfterVersion}}
	body, err := encodeJournalResult(claimRequest{safeFields: safe, feature: &op}, result)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	state, class, version := "committed", "committed", int32(1)
	o := commandObservation{tenant: string(b.TenantID), purpose: op.OperationID, scope: safe, fingerprint: fp[:], fingerprintKeyVersion: 1,
		state: &state, class: &class, resultVersion: &version, result: body, plan: wire, until: &now, now: now}
	type storedBinding identity.CommandBinding
	native, err := json.Marshal(storedBinding(b))
	if err != nil {
		t.Fatal(err)
	}
	var digests [5][32]byte
	digestIndex := index
	if index == 3 {
		digestIndex = 4
	}
	if index == 4 {
		digestIndex = 3
	}
	digests[digestIndex] = sha256.Sum256(body)
	return b, o, p, native, digests
}

func TestOIDCLocalDispositionOriginalsPreserveIndependentHistoricalActors(t *testing.T) {
	for index := range 5 {
		t.Run(strconv.Itoa(index), func(t *testing.T) {
			b, o, _, native, digests := oidcLocalOriginFixture(t, index)
			if err := validateOIDCLocalDispositionOrigin(b, index, digests, o, o.fingerprint, native); err != nil {
				t.Fatal("exact native committed original denied", err)
			}
			// The current administrator is intentionally not an input to original
			// receipt validation; replacing the historical actor is still denied.
			changed := b
			changed.ActorID = "current-replacement-administrator"
			if index < 4 {
				changed.UserID = identity.UserID(changed.ActorID)
			}
			if err := validateOIDCLocalDispositionOrigin(changed, index, digests, o, o.fingerprint, native); err == nil {
				t.Fatal("historical actor replaced")
			}
		})
	}
}

func TestOIDCLocalDispositionOriginRejectsIncompleteAndExchangedEvidence(t *testing.T) {
	for index := range 5 {
		for name, mutate := range map[string]func(*commandObservation){
			"retired":                   func(o *commandObservation) { o.retired = true },
			"pending":                   func(o *commandObservation) { v := "pending"; o.state = &v },
			"aborted":                   func(o *commandObservation) { v := "aborted"; o.state = &v },
			"missing receipt":           func(o *commandObservation) { o.result = nil },
			"missing frozen plan":       func(o *commandObservation) { o.plan = nil },
			"foreign tenant":            func(o *commandObservation) { o.tenant = "other" },
			"changed keyed fingerprint": func(o *commandObservation) { o.fingerprint = bytes.Repeat([]byte{8}, 32) },
			"proof-free callback":       func(o *commandObservation) { o.plan = []byte{0xa0} },
		} {
			t.Run(strconv.Itoa(index)+"/"+name, func(t *testing.T) {
				b, o, _, native, digests := oidcLocalOriginFixture(t, index)
				fp := bytes.Clone(o.fingerprint)
				mutate(&o)
				if err := validateOIDCLocalDispositionOrigin(b, index, digests, o, fp, native); err == nil {
					t.Fatal("incomplete original accepted")
				}
			})
		}
		b, o, p, native, digests := oidcLocalOriginFixture(t, index)
		if index < 4 {
			wrong := bytes.Clone(o.fingerprint)
			wrong[0] ^= 1
			if err := validateOIDCLocalDispositionOrigin(b, index, digests, o, wrong, native); err == nil {
				t.Fatal("foreign native keyed intent accepted")
			}
			p.Lifecycle.AfterVersion++
			if validOIDCLocalDispositionOriginPlan(index, p) {
				t.Fatal("noncontiguous provider lineage accepted")
			}
		}
		digests = [5][32]byte{}
		if err := validateOIDCLocalDispositionOrigin(b, index, digests, o, o.fingerprint, native); err == nil {
			t.Fatal("exchanged native receipt accepted")
		}
	}
}

func TestOIDCLocalDispositionOriginNeedsExactLiveWork(t *testing.T) {
	var w Work
	if err := w.RequireSSOOIDCLocalDispositionOrigins(t.Context(), nil, identity.Command{}, SSOOIDCLocalDispositionOrigins{}); err == nil {
		t.Fatal("detached original reader accepted")
	}
}

func TestOIDCLocalDispositionDepositKeepsOriginalPreparationAcrossCommittedTakeover(t *testing.T) {
	callback, observed, _, native, digests := oidcLocalOriginFixture(t, 4)
	if err := validateOIDCLocalDispositionOrigin(callback, 4, digests, observed, observed.fingerprint, native); err != nil {
		t.Fatal("native committed callback proof rejected", err)
	}
	for _, current := range []string{"3", "4"} {
		if !oidcLocalDispositionDepositGeneration(callback.CommandID, 3, "3", current, "3", string(callback.CommandID)) {
			t.Fatal("original preparation generation was replaced by committed ownership", current)
		}
	}
	for _, tc := range []struct {
		name                              string
		expected                          uint64
		started, current, deposit, origin string
	}{
		{"substituted current provenance", 4, "3", "4", "3", string(callback.CommandID)},
		{"wrong original output", 3, "4", "4", "3", string(callback.CommandID)},
		{"different deposited output", 3, "3", "4", "4", string(callback.CommandID)},
		{"missing immutable marker", 3, "", "4", "3", string(callback.CommandID)},
		{"foreign callback lineage", 3, "3", "4", "3", "YwAAAAAAAAAAAAAAAAAAAA"},
		{"missing committed owner", 3, "3", "0", "3", string(callback.CommandID)},
		{"noncanonical original", 3, "03", "4", "3", string(callback.CommandID)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if oidcLocalDispositionDepositGeneration(callback.CommandID, tc.expected, tc.started, tc.current, tc.deposit, tc.origin) {
				t.Fatal("unproved original deposit generation accepted")
			}
		})
	}
}

func TestOIDCLocalDispositionCallbackMatchesOriginalAuthenticatedGrant(t *testing.T) {
	b, o, p, _, _ := oidcLocalOriginFixture(t, 4)
	if err := validateOIDCLocalDispositionCallbackGrant(b, o, *p.Capability); err != nil {
		t.Fatal("original frozen callback consumption rejected", err)
	}
	for name, mutate := range map[string]func(*CapabilityPlan){
		"foreign state":    func(p *CapabilityPlan) { p.CapabilityID = "other-state" },
		"foreign proof":    func(p *CapabilityPlan) { p.ProofFingerprint[0] ^= 1 },
		"foreign replay":   func(p *CapabilityPlan) { p.ReplayDigest[0] ^= 1 },
		"foreign key":      func(p *CapabilityPlan) { p.ReplayKeyVersion++ },
		"foreign expiry":   func(p *CapabilityPlan) { p.ExpiresAt = p.ExpiresAt.Add(time.Second) },
		"foreign protocol": func(p *CapabilityPlan) { p.Purpose = "identity.sso.oauth-callback" },
		"reusable state":   func(p *CapabilityPlan) { p.MaxUses = 2 },
	} {
		t.Run(name, func(t *testing.T) {
			changed := *p.Capability
			mutate(&changed)
			if err := validateOIDCLocalDispositionCallbackGrant(b, o, changed); err == nil {
				t.Fatal("exchanged original proof plan accepted")
			}
		})
	}
}

func oidcLocalStartObservationFixture(t *testing.T) (identity.CommandBinding, identity.CommandBinding, commandObservation, CommandPlan) {
	t.Helper()
	start, _, p := enterpriseOIDCStartPlans(t)
	p.Lifecycle = &LifecyclePlan{EventType: "oauth.rp_transaction.created.v1", AfterVersion: 1}
	p.Contributors[1] = ContributorDescriptor{Owner: "audit/postgres", ContractID: "identity.security_audit", Version: 1}
	p.Audits[0] = AuditPlan{EventType: "identity.sso.login", SchemaVersion: 1, Required: true, RequiredRecordCount: 1,
		MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionClass: "protected", RetentionPolicyVersion: 1, BindingDigest: [32]byte{9}}
	callback := start
	raw := [16]byte{99}
	callback.CommandID = identity.CommandID(base64.RawURLEncoding.EncodeToString(raw[:]))
	op := ssoOIDCSigninOperation()
	callback.OperationID, callback.SchemaID, callback.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	callback.CorrelationID = string(callback.CommandID)
	fp := [32]byte{7}
	wire, err := encodeFeaturePlan(start, fp, p)
	if err != nil {
		t.Fatal(err)
	}
	startOp := ssoOIDCStartOperation()
	safe := commandSafeFields(start, &startOp)
	body, err := encodeJournalResult(claimRequest{safeFields: safe, feature: &startOp}, identity.CommandResult{Binding: start,
		Outcome: identity.CommitOutcomeCommitted, AuditEventID: "audit-start", Feature: &identity.FeatureReceipt{Operation: startOp, AfterVersion: 1}})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	state, class, version := "committed", "committed", int32(1)
	o := commandObservation{tenant: string(start.TenantID), purpose: start.OperationID, scope: safe, fingerprint: fp[:], fingerprintKeyVersion: 1,
		state: &state, class: &class, resultVersion: &version, result: body, plan: wire, until: &now, now: now}
	return start, callback, o, p
}

func TestOIDCLocalDispositionStartOwnsExactRetainedIssuance(t *testing.T) {
	start, callback, o, p := oidcLocalStartObservationFixture(t)
	grant, err := validateOIDCLocalDispositionStartGrant(start, callback, o)
	if err != nil || grant != p.CapabilityIssuance.Grants[0] {
		t.Fatal("exact native committed start issuance rejected", err)
	}
	_, consumption := ssoOIDCSigninPlanFixture(t)
	consumption.Capability = &grant
	callbackFingerprint := [32]byte{7}
	callbackWire, err := encodeFeaturePlan(callback, callbackFingerprint, consumption)
	if err != nil {
		t.Fatal(err)
	}
	callbackObservation := commandObservation{fingerprint: callbackFingerprint[:], plan: callbackWire, state: o.state}
	if err := validateOIDCLocalDispositionCallbackGrant(callback, callbackObservation, grant); err != nil {
		t.Fatal("original issuance cannot prove its exact frozen consumption", err)
	}
	foreign := grant
	foreign.CapabilityID = "other-native-start"
	if err := validateOIDCLocalDispositionCallbackGrant(callback, callbackObservation, foreign); err == nil {
		t.Fatal("sibling start issuance accepted for selected consumption")
	}
	for name, mutate := range map[string]func(*commandObservation){
		"pruned issuance":       func(o *commandObservation) { o.plan = nil },
		"retired start":         func(o *commandObservation) { o.retired = true },
		"pending start":         func(o *commandObservation) { v := "pending"; o.state = &v },
		"foreign start receipt": func(o *commandObservation) { o.result = []byte{0xa0} },
		"foreign tenant":        func(o *commandObservation) { o.tenant = "other-tenant" },
		"changed keyed start":   func(o *commandObservation) { o.fingerprint = bytes.Repeat([]byte{9}, 32) },
	} {
		t.Run(name, func(t *testing.T) {
			_, _, changed, _ := oidcLocalStartObservationFixture(t)
			mutate(&changed)
			if grant, err := validateOIDCLocalDispositionStartGrant(start, callback, changed); err == nil || grant != (CapabilityPlan{}) {
				t.Fatal("unproved start accepted")
			}
		})
	}
	for name, mutate := range map[string]func(*identity.CommandBinding){
		"foreign original actor": func(b *identity.CommandBinding) { b.ActorID = "other-native-service" },
		"foreign original flow":  func(b *identity.CommandBinding) { b.AnonymousFlowID = "other-flow" },
		"foreign start":          func(b *identity.CommandBinding) { b.RecordID = string(b.CommandID) },
		"foreign policy":         func(b *identity.CommandBinding) { b.PolicyVersion++ },
	} {
		t.Run(name, func(t *testing.T) {
			changed := callback
			mutate(&changed)
			if validOIDCLocalDispositionStartBinding(start, changed) {
				t.Fatal("original start lineage exchanged")
			}
		})
	}
}
