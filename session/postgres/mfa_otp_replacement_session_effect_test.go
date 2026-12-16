package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func TestMFAOTPReplacementSessionSourceUsesCompleteCanonicalRecord(t *testing.T) {
	effect, command, _, _ := otpReplacementSessionEffectFixture(t)
	spec, _ := command.Feature()
	original, effectDigest, err := effect.original(command, spec.Binding)
	if err != nil {
		t.Fatal(err)
	}
	source, err := MFAOTPReplacementSessionSource(original)
	if err != nil {
		t.Fatal(err)
	}
	bindings, _ := original.Bindings()
	wire, _, err := encodeRecord(original)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	if source.SessionID != bindings.SessionID || source.SessionVersion != bindings.Version || source.RecordDigest != sha256.Sum256(wire) || source.RecordDigest != effectDigest {
		t.Fatal("original source tuple differs from the native effect's full canonical record")
	}
	restored, err := decodeRecord(wire)
	if err != nil {
		t.Fatal(err)
	}
	again, err := MFAOTPReplacementSessionSource(restored)
	if err != nil || again != source {
		t.Fatal("source correlation changed after canonical reconstruction", err)
	}

	source.SessionID = "other"
	source.SessionVersion++
	source.RecordDigest[0] ^= 1
	again, err = MFAOTPReplacementSessionSource(original)
	if err != nil || again.SessionID != bindings.SessionID || again.SessionVersion != bindings.Version || again.RecordDigest != effectDigest {
		t.Fatal("returned source tuple mutated the original session", err)
	}
	if got, err := MFAOTPReplacementSessionSource(session.Session{}); !errors.Is(err, ErrInvalidRecord) || got != (kernel.OTPReplacementSessionSource{}) {
		t.Fatal("invalid original returned usable source correlation", err)
	}
}

func TestMFAOTPReplacementSessionSourceDigestRejectsSameIDVersionSubstitution(t *testing.T) {
	for _, test := range []struct {
		name     string
		original session.Session
		mutate   func(*storedRecord)
	}{
		{"activity", testSession(t), func(s *storedRecord) { s.LastActivityAt = s.LastActivityAt.Add(time.Nanosecond) }},
		{"lookup", testSession(t), func(s *storedRecord) { s.Lookup.Sum[len(s.Lookup.Sum)-1] ^= 1 }},
		{"authority", testSession(t), func(s *storedRecord) { s.Authority.Global.Version-- }},
		{"proof-bounds", testSession(t), func(s *storedRecord) {
			s.Authentication.Proof.ExpiresAt = s.Authentication.Proof.ExpiresAt.Add(time.Nanosecond)
		}},
		{"csrf", csrfSessionFixture(t), func(s *storedRecord) { s.CSRF.Digest[0] ^= 1 }},
		{"otp-provenance", otpRecordFixture(t, true), func(s *storedRecord) { s.OTP.ChallengeID += "-other" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			before, err := MFAOTPReplacementSessionSource(test.original)
			if err != nil {
				t.Fatal(err)
			}
			wire, _, err := encodeRecord(test.original)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(wire)
			var record storedRecord
			if err := json.Unmarshal(wire, &record); err != nil {
				t.Fatal(err)
			}
			test.mutate(&record)
			changed, err := json.Marshal(record)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(changed)
			restored, err := decodeRecord(changed)
			if err != nil {
				t.Fatal("substituted record must remain structurally valid", err)
			}
			after, err := MFAOTPReplacementSessionSource(restored)
			if err != nil || after.SessionID != before.SessionID || after.SessionVersion != before.SessionVersion || after.RecordDigest == before.RecordDigest {
				t.Fatal("same ID/version substitution escaped complete source correlation", err)
			}
		})
	}
}

type mfaOTPReplacementDispositionRows struct {
	source, chain, binding, result []byte
	record                         []byte
	count                          int64
	noActive                       bool
	rowCount, cursor               int
	scanErr, rowErr                error
	closed                         bool
}

func (r *mfaOTPReplacementDispositionRows) Next() bool {
	r.cursor++
	return r.cursor <= r.rowCount
}

func (r *mfaOTPReplacementDispositionRows) Scan(dest ...any) error {
	if r.scanErr != nil {
		return r.scanErr
	}
	*dest[0].(*[]byte) = append([]byte(nil), r.source...)
	*dest[1].(*int64) = r.count
	*dest[2].(*[]byte) = append([]byte(nil), r.chain...)
	*dest[3].(*[]byte) = append([]byte(nil), r.binding...)
	*dest[4].(*[]byte) = append([]byte(nil), r.result...)
	*dest[5].(*[]byte) = append([]byte(nil), r.record...)
	*dest[6].(*bool) = r.noActive
	return nil
}

func (r *mfaOTPReplacementDispositionRows) Err() error { return r.rowErr }
func (r *mfaOTPReplacementDispositionRows) Close()     { r.closed = true }

type mfaOTPReplacementDispositionQuery struct {
	rows  *mfaOTPReplacementDispositionRows
	calls int
}

func (q *mfaOTPReplacementDispositionQuery) Query(context.Context, string, ...any) (*mfaOTPReplacementDispositionRows, error) {
	q.calls++
	return q.rows, nil
}

func TestMFAOTPReplacementSessionReadbackRequiresCompleteRetainedDisposition(t *testing.T) {
	for _, mutation := range []string{"valid", "missing", "extra", "scan-error", "row-error", "count-zero", "count-overflow", "source", "binding", "result", "short-result", "chain", "active-sibling", "original-record"} {
		t.Run(mutation, func(t *testing.T) {
			effect, command, _, life := otpReplacementSessionEffectFixture(t)
			spec, _ := command.Feature()
			original, source, err := effect.original(command, spec.Binding)
			if err != nil {
				t.Fatal(err)
			}
			binding, err := mfaRecoveryEffectBinding(command, life)
			if err != nil {
				t.Fatal(err)
			}
			s, _ := original.Bindings()
			chain := resetSessionNext(resetSessionChain(), s.SessionID, s.Version)
			result := mfaRecoveryEffectResult(binding, source, chain, 1, life.BeforeVersion, life.AfterVersion)
			wire, _, err := encodeRecord(original)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(wire)
			var jsonb map[string]json.RawMessage
			if err := json.Unmarshal(wire, &jsonb); err != nil {
				t.Fatal(err)
			}
			stored, err := json.Marshal(jsonb)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(stored)
			rows := &mfaOTPReplacementDispositionRows{source: source[:], chain: chain[:], binding: binding[:], result: result[:], record: stored, count: 1, noActive: true, rowCount: 1}
			switch mutation {
			case "missing":
				rows.rowCount = 0
			case "extra":
				rows.rowCount = 2
			case "scan-error":
				rows.scanErr = errors.New("scan failed")
			case "row-error":
				rows.rowErr = errors.New("cursor failed")
			case "count-zero":
				rows.count = 0
			case "count-overflow":
				rows.count = 1025
			case "source":
				rows.source = make([]byte, 32)
			case "binding":
				rows.binding = make([]byte, 32)
			case "result":
				rows.result = make([]byte, 32)
			case "short-result":
				rows.result = rows.result[:31]
			case "chain":
				rows.chain = make([]byte, 32)
			case "active-sibling":
				rows.noActive = false
			case "original-record":
				var record storedRecord
				if err := json.Unmarshal(wire, &record); err != nil {
					t.Fatal(err)
				}
				record.LastActivityAt = record.LastActivityAt.Add(time.Nanosecond)
				rows.record, err = json.Marshal(record)
				if err != nil {
					t.Fatal(err)
				}
				defer clear(rows.record)
			}
			q := &mfaOTPReplacementDispositionQuery{rows: rows}
			got, err := readMFARecoverySessionDisposition(t.Context(), q, effect.schema, spec, life, original, source, binding)
			if !rows.closed || q.calls != 1 {
				t.Fatal("native disposition readback did not close its only cursor")
			}
			if mutation == "valid" {
				if err != nil || got != result {
					t.Fatal("exact JSONB disposition did not preserve the applied result", err)
				}
			} else if err == nil || got != ([32]byte{}) {
				t.Fatal("incomplete or divergent disposition produced a usable result", mutation)
			}
		})
	}
}

func TestMFAOTPReplacementSessionStaticReadbackRejectsUnboundEvidenceBeforeSQL(t *testing.T) {
	effect, command, _, _ := otpReplacementSessionEffectFixture(t)
	spec, _ := command.Feature()
	original, _, err := effect.original(command, spec.Binding)
	if err != nil {
		t.Fatal(err)
	}
	for _, mutation := range []string{"zero-evidence", "nil-context", "nil-query", "invalid-config", "invalid-original", "cancelled"} {
		t.Run(mutation, func(t *testing.T) {
			q := &mfaOTPReplacementDispositionQuery{}
			selected := q
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			config, expected := effect.config, original
			switch mutation {
			case "nil-context":
				ctx = nil
			case "nil-query":
				selected = nil
			case "invalid-config":
				config.Schema = "public"
			case "invalid-original":
				expected = session.Session{}
			case "cancelled":
				cancel()
			}
			if err := RequireMFAOTPReplacementSessionDisposition(ctx, selected, config, spec, expected, kernel.OTPReplacementSessionEvidence{}); err == nil || q.calls != 0 {
				t.Fatal("unbound static readback reached SQL or granted disposition", err)
			}
		})
	}
}

func otpReplacementSessionEffectFixture(t *testing.T) (*MFARecoverySessionEffect, identity.Command, kernel.FeatureRegistration, kernel.LifecyclePlan) {
	t.Helper()
	guard, input := mfaActionSessionFixture(t)
	effect, err := NewMFAOTPReplacementSessionEffect(guard.config, guard.profile)
	if err != nil {
		t.Fatal(err)
	}
	spec, _ := input.Command.Feature()
	bearer, _ := input.Command.SessionToken()
	spec.Binding.OperationID, spec.Binding.SchemaID = "identity.mfa.otp-verify", "mfa-otp-enrollment-confirm"
	spec.Operation.OperationID, spec.Operation.SchemaID = spec.Binding.OperationID, spec.Binding.SchemaID
	parent, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	spec.Fields = append(spec.Fields,
		identity.FeatureField{Name: "factor.parent-command", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(parent)}},
		identity.FeatureField{Name: "factor.parent-purpose", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "identity.mfa.factor-update"}},
		identity.FeatureField{Name: "factor.otp.channel", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "email"}},
	)
	command, err := identity.NewFeatureSessionCommand(spec, bearer)
	if err != nil {
		t.Fatal(err)
	}
	feature := kernel.FeatureRegistration{Contributor: kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}, Operation: spec.Operation}
	return effect, command, feature, kernel.LifecyclePlan{EventType: "factor.enrolled.v1", BeforeVersion: 1, AfterVersion: 2}
}

func TestMFAOTPReplacementSessionEffectRequiresExactSeparateSelection(t *testing.T) {
	effect, command, feature, life := otpReplacementSessionEffectFixture(t)
	spec, _ := command.Feature()
	if !effect.acceptsScope(spec.Binding, feature, life) {
		t.Fatal("explicit OTP replacement activation cannot select native session disposition")
	}
	for _, other := range []*MFARecoverySessionEffect{{}, {replacement: true}, {factorManagement: true}, {disable: true}} {
		if other.acceptsScope(spec.Binding, feature, life) {
			t.Fatal("existing disposition profile borrowed OTP replacement scope")
		}
	}
	for _, mutation := range []string{"totp", "send", "step-up", "enable", "unknown-schema", "foreign-owner", "foreign-contract", "foreign-operation-owner", "zero-version", "foreign-lifecycle", "zero-before", "max-before", "skipped-version", "user-record", "malformed-record"} {
		t.Run(mutation, func(t *testing.T) {
			binding, registration, lifecycle := spec.Binding, feature, life
			switch mutation {
			case "totp":
				binding.OperationID, binding.SchemaID = "identity.mfa.totp-verify", "mfa-totp-enrollment-confirm"
			case "send":
				binding.OperationID, binding.SchemaID = "identity.mfa.otp-send", "mfa-otp-send"
			case "step-up":
				binding.SchemaID = "mfa-otp-step-up"
			case "enable":
				binding.OperationID, binding.SchemaID = "identity.mfa.enable", "mfa-enable"
			case "unknown-schema":
				binding.SchemaID = "foreign"
			case "foreign-owner":
				registration.Contributor.Owner = "application"
			case "foreign-contract":
				registration.Contributor.ContractID = "foreign"
			case "foreign-operation-owner":
				registration.Operation.Owner = "application"
			case "zero-version":
				binding.SchemaVersion = 0
			case "foreign-lifecycle":
				lifecycle.EventType = "factor.updated.v1"
			case "zero-before":
				lifecycle.BeforeVersion = 0
			case "max-before":
				lifecycle.BeforeVersion, lifecycle.AfterVersion = math.MaxUint64, 0
			case "skipped-version":
				lifecycle.AfterVersion++
			case "user-record":
				binding.RecordID = string(binding.UserID)
			case "malformed-record":
				binding.RecordID = "bad"
			}
			registration.Operation.OperationID, registration.Operation.SchemaID = binding.OperationID, binding.SchemaID
			registration.Operation.SchemaVersion = binding.SchemaVersion
			if effect.acceptsScope(binding, registration, lifecycle) {
				t.Fatal("foreign scope selected OTP replacement session disposition")
			}
		})
	}
}

func TestMFAOTPReplacementSessionEffectRetainsOriginalAndRejectsEnableProvenance(t *testing.T) {
	effect, command, _, _ := otpReplacementSessionEffectFixture(t)
	spec, _ := command.Feature()
	original, digest, err := effect.original(command, spec.Binding)
	if err != nil || digest == [32]byte{} {
		t.Fatal("exact replacement lost original session custody", err)
	}
	admission, err := effect.primaryAdmission(original, spec.Binding)
	if err != nil || admission.credential == nil || admission.identifier != nil {
		t.Fatal("exact selected replacement lost native original primary mapping", err)
	}
	bound, _ := original.Bindings()
	if admission.credential.Credential.ID != identity.CredentialID(bound.Authentication.CredentialID) || admission.credential.Credential.Version != bound.Authentication.CredentialVersion {
		t.Fatal("selected replacement reconstructed another credential")
	}
	for _, mutation := range []string{"actor", "tenant", "user", "ordinary-enable"} {
		binding := spec.Binding
		switch mutation {
		case "actor":
			binding.ActorID = "other"
		case "tenant":
			binding.TenantID = "other"
		case "user":
			binding.UserID = "other"
		case "ordinary-enable":
			binding.OperationID, binding.SchemaID = "identity.mfa.enable", "mfa-enable"
		}
		if _, err := effect.primaryAdmission(original, binding); err == nil {
			t.Fatal("selected replacement borrowed foreign primary authority", mutation)
		}
	}
	for _, mutation := range []string{"ordinary-enable", "wrong-purpose", "same-command", "same-factor", "malformed-parent", "wrong-channel", "missing-channel", "nontext-purpose"} {
		t.Run(mutation, func(t *testing.T) {
			changed, _ := command.Feature()
			fields := make([]identity.FeatureField, 0, len(changed.Fields))
			for _, field := range changed.Fields {
				switch {
				case field.Name == "factor.parent-purpose" && mutation == "ordinary-enable":
					continue
				case field.Name == "factor.parent-purpose" && mutation == "wrong-purpose":
					field.Value.Text = "identity.mfa.enable"
				case field.Name == "factor.parent-purpose" && mutation == "nontext-purpose":
					field.Value = identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 1}
				case field.Name == "factor.parent-command" && mutation == "same-command":
					field.Value.Text = string(changed.Binding.CommandID)
				case field.Name == "factor.parent-command" && mutation == "same-factor":
					field.Value.Text = changed.Binding.RecordID
				case field.Name == "factor.parent-command" && mutation == "malformed-parent":
					field.Value.Text = "bad"
				case field.Name == "factor.otp.channel" && mutation == "wrong-channel":
					field.Value.Text = "sms"
				case field.Name == "factor.otp.channel" && mutation == "missing-channel":
					continue
				}
				fields = append(fields, field)
			}
			changed.Fields = fields
			bearer, _ := command.SessionToken()
			bad, err := identity.NewFeatureSessionCommand(changed, bearer)
			if err != nil {
				t.Fatal("invalid test command", err)
			}
			if _, _, err := effect.original(bad, changed.Binding); err == nil {
				t.Fatal("unapproved parent provenance returned original session")
			}
		})
	}
	for _, ctx := range []context.Context{nil, t.Context()} {
		if err := effect.Apply(ctx, kernel.Work{}, nil, command); err == nil {
			t.Fatal("caller-built replacement markers granted native Work authority")
		}
		if err := effect.Check(ctx, kernel.Work{}, nil, command); err == nil {
			t.Fatal("caller-built replacement markers granted commit authority")
		}
	}
	if effect, err := NewMFAOTPReplacementSessionEffect(Config{}, IdentifierAdmissionConfig{}); err == nil || effect != nil {
		t.Fatal("unowned OTP replacement effect constructed")
	}
}

func TestMFAOTPReplacementSessionMigrationRetainsForwardAllocation(t *testing.T) {
	source := MFAOTPReplacementSessionMigrationSource{Schema: "session_store", Version: 85, ValidationVersion: 86}
	history, err := source.Load(t.Context())
	if err != nil || len(history) != 2 || history[0].Version() != 85 || history[1].Version() != 86 || history[0].DownSQL() != "" || history[1].DownSQL() != "" {
		t.Fatal("missing independently allocated forward OTP disposition extension", err)
	}
	for _, source := range []MFAOTPReplacementSessionMigrationSource{{}, {Schema: "public", Version: 85, ValidationVersion: 86}, {Schema: "unsafe;schema", Version: 85, ValidationVersion: 86}, {Schema: "session_store"}, {Schema: "session_store", Version: 85}, {Schema: "session_store", Version: 85, ValidationVersion: 85}, {Schema: "session_store", Version: 85, ValidationVersion: 84}} {
		if steps, err := source.Load(t.Context()); err == nil || steps != nil {
			t.Fatal("invalid migration allocation returned SQL")
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	cancel()
	if steps, err := source.Load(ctx); err != context.Canceled || steps != nil {
		t.Fatal("migration lost cancellation", err)
	}
}
