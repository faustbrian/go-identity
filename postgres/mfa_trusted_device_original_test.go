package postgres

import (
	"strings"
	"testing"
	"time"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
)

func TestMFATrustedDeviceOriginalSeparatesOnlyNativeCounters(t *testing.T) {
	c, _, _ := coordinatorFixture(t)
	b, p := mfaCompletionPlanFixture(t, "trusted-device-use")
	op := p.Feature.Operation
	spec := identity.FeatureCommandSpec{Binding: b, Operation: op, Fields: []identity.FeatureField{{Name: "device.lookup", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: []byte{1, 2, 3}}}}}
	makeCommand := func(spec identity.FeatureCommandSpec, cookie string) identity.Command {
		t.Helper()
		command, err := identity.NewFeaturePreAuthCommand(spec, bearerauth.NewBearerCredential(cookie))
		if err != nil {
			t.Fatal(err)
		}
		return command
	}
	original := makeCommand(spec, strings.Repeat("A", 43))
	mapped := spec
	mapped.Fields = append(append([]identity.FeatureField(nil), spec.Fields...), []identity.FeatureField{
		{Name: "counter.network", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "127.0.0.1"}},
		{Name: "counter.session", Value: identity.FeatureValue{Kind: identity.FeatureText}},
		{Name: "counter.subject", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(p.MFACompletion.UserID)}},
		{Name: "counter.capability", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: p.Capability.CapabilityID}},
		{Name: "counter.prepared-at", Value: identity.FeatureValue{Kind: identity.FeatureTime, Time: time.Now().UTC().Truncate(time.Microsecond)}},
		{Name: "counter.key-versions", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: []byte{0, 0, 0, 1}}},
	}...)
	prepared := makeCommand(mapped, strings.Repeat("A", 43))
	owner := &mfaCompletionValidationParticipant{magicLinkPreparationParticipant: magicLinkPreparationParticipant{outputPreparationParticipant: outputPreparationParticipant{scopeFeatureParticipant{operations: []identity.FeatureOperation{op}}}, expected: prepared, proof: *p.Capability}, completion: *p.MFACompletion}
	registry, err := NewContributorRegistry([]Contributor{&Repository{}, &riskPassiveProbe{registryContributor{p.Contributors[1]}}, &riskPassiveProbe{registryContributor{p.Contributors[2]}}, owner, &magicLinkPreparationCounter{}, &capabilityExecutionProbe{}})
	if err != nil {
		t.Fatal(err)
	}
	c.registry, p.Contributors = registry, registry.Descriptors()
	p.CommandCounters = &CommandCounterPlan{PolicyVersion: 3, Fingerprint: [32]byte{9}}
	seed, err := securityMutationAudit(t.Context(), b, 0, 0, time.Now().UTC().Truncate(time.Microsecond), "committed", p.Audits[0].EventType, p.SubjectType, b.AnonymousFlowID, "protected", true)
	if err != nil {
		t.Fatal(err)
	}
	p.Audits[0].BindingDigest, err = FeatureAuditBindingDigest(b, op, p.SubjectType, seed)
	if err != nil {
		t.Fatal(err)
	}
	separated, err := c.PrepareMFATrustedDeviceFeaturePlanWithOriginal(original, prepared, p)
	if err != nil {
		t.Fatal("cookie-only trusted-device intent cannot retain original journal identity", err)
	}
	claim, _ := prepareClaim(original, c.keys.retained[c.keys.current])
	digest, err := FeaturePlanDigest(b, claimFingerprint(c.keys.retained[c.keys.current], claim.canonical), separated)
	if err != nil || digest != separated.Digest {
		t.Fatal("prepared counters replaced original identity", err)
	}
	if _, _, _, err := c.prepareRestoredFeature(b, prepared, p); err != nil {
		t.Fatal("exact prepared-output closure rejected native device command", err)
	}
	for _, mode := range []string{"cookie", "device", "extra counter", "extra field", "missing counter"} {
		t.Run(mode, func(t *testing.T) {
			changed := mapped
			changed.Fields = append([]identity.FeatureField(nil), mapped.Fields...)
			cookie := strings.Repeat("A", 43)
			switch mode {
			case "cookie":
				cookie = strings.Repeat("B", 42) + "A"
			case "device":
				changed.Fields[0].Value.Bytes = []byte{9}
			case "extra counter":
				changed.Fields = append(changed.Fields, identity.FeatureField{Name: "counter.extra", Value: identity.FeatureValue{Kind: identity.FeatureBool}})
			case "extra field":
				changed.Fields = append(changed.Fields, identity.FeatureField{Name: "public.extra", Value: identity.FeatureValue{Kind: identity.FeatureBool}})
			case "missing counter":
				changed.Fields = changed.Fields[:len(changed.Fields)-1]
			}
			candidate := makeCommand(changed, cookie)
			owner.expected = candidate
			if _, err := c.PrepareMFATrustedDeviceFeaturePlanWithOriginal(original, candidate, p); err == nil {
				t.Fatal("changed original device/cookie or unrecognized enrichment admitted")
			}
		})
	}
}
