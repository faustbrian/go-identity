package postgres

import (
	"context"
	"encoding/binary"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
)

func domainChallengeCommandFixture(t *testing.T) (identity.FeatureCommandSpec, SSODomainChallengeIntent) {
	t.Helper()
	op := SSODomainChallengeOperation()
	b := codecBinding()
	b.OperationID, b.SchemaID, b.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	b.ActorID, b.RecordID = identity.ActorID(b.UserID), "original-claim"
	intent := SSODomainChallengeIntent{OrganizationID: "original-org", ClaimID: b.RecordID, Domain: "example.com", OwnershipVersion: 9, ClaimVersion: 1, Method: "dns", Generation: 3}
	fields, err := SSODomainChallengeFields(intent)
	if err != nil {
		t.Fatal(err)
	}
	return identity.FeatureCommandSpec{Binding: b, Operation: op, Fields: fields}, intent
}

func TestSSODomainChallengePreservesNativeCounterProjection(t *testing.T) {
	for _, name := range []string{"complete", "without counters", "missing session", "unknown field", "capability field", "subject field", "device field", "wrong network kind", "noncanonical network", "mapped ipv4", "unspecified network", "multicast network", "nonempty session", "wrong timestamp kind", "fractional timestamp", "wrong versions kind", "partial version", "zero version", "duplicate version", "ascending versions", "too many versions", "duplicate field"} {
		t.Run(name, func(t *testing.T) {
			spec, want := domainChallengeCommandFixture(t)
			versions := make([]byte, 8)
			binary.BigEndian.PutUint32(versions, 2)
			binary.BigEndian.PutUint32(versions[4:], 1)
			fields := []identity.FeatureField{
				{Name: "counter.network", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "192.0.2.10"}},
				{Name: "counter.session", Value: identity.FeatureValue{Kind: identity.FeatureText}},
				{Name: "counter.prepared-at", Value: identity.FeatureValue{Kind: identity.FeatureTime, Time: time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)}},
				{Name: "counter.key-versions", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: versions}},
			}
			switch name {
			case "without counters":
				fields = nil
			case "missing session":
				fields = append(fields[:1], fields[2:]...)
			case "unknown field", "capability field", "subject field", "device field":
				field := map[string]string{"unknown field": "other", "capability field": "capability", "subject field": "subject", "device field": "device"}[name]
				fields = append(fields, identity.FeatureField{Name: "counter." + field, Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "unselected"}})
			case "wrong network kind":
				fields[0].Value = identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 1}
			case "noncanonical network":
				fields[0].Value.Text = "2001:0db8::1"
			case "mapped ipv4":
				fields[0].Value.Text = "::ffff:192.0.2.10"
			case "unspecified network":
				fields[0].Value.Text = "0.0.0.0"
			case "multicast network":
				fields[0].Value.Text = "224.0.0.1"
			case "nonempty session":
				fields[1].Value.Text = "unselected-session-dimension"
			case "wrong timestamp kind":
				fields[2].Value = identity.FeatureValue{Kind: identity.FeatureText, Text: "2030-01-02T03:04:05Z"}
			case "fractional timestamp":
				fields[2].Value.Time = fields[2].Value.Time.Add(time.Nanosecond)
			case "wrong versions kind":
				fields[3].Value = identity.FeatureValue{Kind: identity.FeatureText, Text: "2,1"}
			case "partial version":
				fields[3].Value.Bytes = versions[:3]
			case "zero version":
				fields[3].Value.Bytes = make([]byte, 4)
			case "duplicate version":
				binary.BigEndian.PutUint32(versions[4:], 2)
			case "ascending versions":
				binary.BigEndian.PutUint32(versions, 1)
				binary.BigEndian.PutUint32(versions[4:], 2)
			case "too many versions":
				fields[3].Value.Bytes = make([]byte, 20)
			case "duplicate field":
				fields = append(fields, fields[0])
			}
			spec.Fields = append(spec.Fields, fields...)
			command, err := identity.NewFeatureSessionCommand(spec, authentication.NewBearerCredential("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))
			if err != nil {
				if name == "duplicate field" || name == "fractional timestamp" {
					return
				}
				t.Fatal("construct bounded typed command", err)
			}
			got, valid := SSODomainChallengeCommandIntent(command)
			allowed := name == "complete" || name == "without counters"
			if valid != allowed || valid && got != want {
				t.Fatal("native counter projection changed intent selection", valid)
			}
		})
	}
}

func TestSSODomainChallengeRequiresClosedIntentAndOriginalSessionCustody(t *testing.T) {
	for _, name := range []string{"original", "no session", "preauth instead", "foreign record", "provider authority", "wrong value kind", "unrelated operation", "source metadata"} {
		t.Run(name, func(t *testing.T) {
			spec, want := domainChallengeCommandFixture(t)
			switch name {
			case "foreign record":
				spec.Binding.RecordID = "other-claim"
			case "provider authority":
				spec.Fields = append(spec.Fields, identity.FeatureField{Name: "sso.domain-provider", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "caller-provider"}})
			case "wrong value kind":
				spec.Fields[0].Value = identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 1}
			case "unrelated operation":
				spec.Operation.OperationID, spec.Binding.OperationID = "identity.sso.domain-verify", "identity.sso.domain-verify"
			case "source metadata":
				spec.Fields = append(spec.Fields, identity.FeatureField{Name: "source-session.session-id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "observed-session"}})
			}
			credential := authentication.NewBearerCredential("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
			command, err := identity.NewFeatureSessionCommand(spec, credential)
			if name == "no session" {
				command, err = identity.NewFeatureCommand(spec)
			}
			if name == "preauth instead" {
				command, err = identity.NewFeaturePreAuthCommand(spec, credential)
			}
			if err != nil {
				t.Fatal("structural command", err)
			}
			got, valid := SSODomainChallengeCommandIntent(command)
			allowed := name == "original" || name == "source metadata"
			if valid != allowed || valid && got != want {
				t.Fatal("incorrect closed challenge selection", valid)
			}
		})
	}
}

func TestSSODomainChallengeRejectsInvalidDomainVersionsAndMethod(t *testing.T) {
	for _, name := range []string{"uppercase", "trailing dot", "url", "ip", "empty label", "zero ownership", "zero claim", "maximum ownership", "zero generation", "maximum generation", "unknown method", "https"} {
		t.Run(name, func(t *testing.T) {
			_, intent := domainChallengeCommandFixture(t)
			switch name {
			case "uppercase":
				intent.Domain = "Example.com"
			case "trailing dot":
				intent.Domain = "example.com."
			case "url":
				intent.Domain = "https://example.com"
			case "ip":
				intent.Domain = "127.0.0.1"
			case "empty label":
				intent.Domain = "example..com"
			case "zero ownership":
				intent.OwnershipVersion = 0
			case "zero claim":
				intent.ClaimVersion = 0
			case "maximum ownership":
				intent.OwnershipVersion = ^uint64(0)
			case "zero generation":
				intent.Generation = 0
			case "maximum generation":
				intent.Generation = ^uint64(0)
			case "unknown method":
				intent.Method = "email"
			case "https":
				intent.Method = "https"
			}
			_, err := SSODomainChallengeFields(intent)
			allowed := name == "https" || name == "maximum ownership" || name == "maximum generation"
			if (err == nil) != allowed {
				t.Fatal("incorrect domain intent validation", err)
			}
		})
	}
}

type domainChallengeOwner struct{ scopeFeatureParticipant }

func (*domainChallengeOwner) Descriptor() ContributorDescriptor {
	return SSODomainChallengeDescriptor()
}

func TestSSODomainChallengeWorkRequiresExactOwnerAndOpaqueCommand(t *testing.T) {
	for _, name := range []string{"apply", "commit", "foreign owner", "reconstructed", "other generation", "other ownership", "wrong registration", "outside execution"} {
		t.Run(name, func(t *testing.T) {
			spec, intent := domainChallengeCommandFixture(t)
			original, err := identity.NewFeatureSessionCommand(spec, authentication.NewBearerCredential("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))
			if err != nil {
				t.Fatal(err)
			}
			owner := &domainChallengeOwner{}
			registration := FeatureRegistration{Operation: spec.Operation, Contributor: owner.Descriptor()}
			lifecycle := SSODomainChallengeLifecycle(intent.Generation)
			plan := &admittedKernelPlan{binding: spec.Binding, feature: &registration, lifecycle: &lifecycle, fingerprint: [32]byte{7}}
			w := Work{state: &workState{ctx: t.Context(), binding: spec.Binding, generation: 3, feature: &registration, lifecycle: &workLifecycle{plan: lifecycle}, subjectType: "sso_domain_challenge", featureInvocation: owner, featureApplying: true, featureApplyCommand: &original, execution: &domainExecution{reservation: &reservationState{plan: plan, journal: journalReservation{generation: 3}}}}}
			candidate := original
			switch name {
			case "commit":
				w.state.featureApplying, w.state.featureCommitting, w.state.featureApplyCommand, w.state.featureCommitCommand = false, true, nil, &original
			case "foreign owner":
				w.state.featureInvocation = &domainChallengeOwner{}
			case "reconstructed":
				candidate, err = identity.NewFeatureSessionCommand(spec, authentication.NewBearerCredential("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))
			case "other generation":
				intent.Generation++
			case "other ownership":
				intent.OwnershipVersion++
			case "wrong registration":
				registration.Contributor.ContractID = "sso.provider"
			case "outside execution":
				w.state.featureApplying, w.state.featureApplyCommand = false, nil
			}
			if err != nil {
				t.Fatal(err)
			}
			err = w.RequireSSODomainChallenge(context.Background(), owner, candidate, intent)
			allowed := name == "apply" || name == "commit"
			if (err == nil) != allowed {
				t.Fatal("incorrect native Work admission", err)
			}
			if !allowed && w.usable() == nil {
				t.Fatal("denial did not poison live Work")
			}
		})
	}
}
