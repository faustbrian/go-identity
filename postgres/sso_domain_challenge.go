package postgres

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/netip"
	"strings"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

const ssoDomainChallengeID = "identity.sso.domain-challenge"

// SSODomainChallengeOperation identifies only challenge issuance for an existing
// organization-owned claim. RecordID is that immutable claim, never a provider
// or an authority supplied by the caller. Registration is not authorization.
func SSODomainChallengeOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "sso", OperationID: ssoDomainChallengeID,
		SchemaID: "identity.sso.domain-challenge.request.v1", SchemaVersion: 1,
		RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectUser}
}

// SSODomainChallengeDescriptor selects the native SSO challenge owner, not the
// proof observation engine or organization claim-transition owner.
func SSODomainChallengeDescriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.domain-challenge", Version: 1}
}

// SSODomainChallengeIntent freezes an existing claim and independent SSO issuance
// generation. OwnershipVersion is the organization snapshot's monotonic version,
// not ClaimVersion: a withdrawn domain can be reserved under another claim whose
// requested version is again one. The native organization owner must recheck both
// inside Work. These fields contain neither provider-routing rights nor proof,
// cookie, CSRF or current authorization evidence.
type SSODomainChallengeIntent struct {
	OrganizationID, ClaimID, Domain string
	OwnershipVersion, ClaimVersion  uint64
	Method                          string
	Generation                      uint64
	// This explicit optional profile binds an actual installed disabled
	// provider snapshot. Empty/zero preserves the domain-only original bytes;
	// the native SSO owner must fence the provider, not trust these scalars.
	ProviderID      string `json:",omitempty"`
	ProviderVersion uint64 `json:",omitempty"`
}

// SSODomainChallengeFields encodes only the closed first-order intent. Native
// composition separately appends the session owner's complete OriginalSessionFields
// and freezes the original cookie with identity.NewFeatureSessionCommand. None
// of those scalar fields establish possession, active state or current authority.
func SSODomainChallengeFields(i SSODomainChallengeIntent) ([]identity.FeatureField, error) {
	if !queryScopeText(i.OrganizationID) || !queryScopeText(i.ClaimID) || !canonicalSSODomain(i.Domain) ||
		i.OwnershipVersion == 0 || i.ClaimVersion == 0 || i.Generation == 0 || i.Method != "dns" && i.Method != "https" {
		return nil, invalidPlan()
	}
	if (i.ProviderID == "") != (i.ProviderVersion == 0) || i.ProviderID != "" && !queryScopeText(i.ProviderID) {
		return nil, invalidPlan()
	}
	text := func(name, value string) identity.FeatureField {
		return identity.FeatureField{Name: name, Value: identity.FeatureValue{Kind: identity.FeatureText, Text: value}}
	}
	number := func(name string, value uint64) identity.FeatureField {
		return identity.FeatureField{Name: name, Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: value}}
	}
	fields := []identity.FeatureField{
		text("sso.domain-canonical", i.Domain), number("sso.domain-challenge-generation", i.Generation),
		text("sso.domain-claim", i.ClaimID), number("sso.domain-claim-version", i.ClaimVersion),
		text("sso.domain-organization", i.OrganizationID), number("sso.domain-ownership-version", i.OwnershipVersion),
		text("sso.domain-proof-method", i.Method),
	}
	if i.ProviderID != "" {
		fields = append(fields, text("sso.domain-provider", i.ProviderID), number("sso.domain-provider-version", i.ProviderVersion))
	}
	return fields, nil
}

// Match organization.CanonicalDomain's exact lowercase ASCII output, without
// normalizing command bytes. The organization owner remains the claim authority;
// importing its adapter here would invert the dependency boundary.
func canonicalSSODomain(domain string) bool {
	if len(domain) < 3 || len(domain) > 253 {
		return false
	}
	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return strings.ContainsAny(labels[len(labels)-1], "abcdefghijklmnopqrstuvwxyz")
}

// SSODomainChallengeCommandIntent extracts the closed intent only from an exact
// session-custody command. It does not authenticate that session. source-session.
// metadata is reserved for the native session owner, which must decode its full
// canonical projection and enforce original cookie/CSRF plus current authority in
// the same Work. This parser never converts scalar metadata into such evidence.
// Before counter preparation the structural command has no counter fields. Once
// present, only risk/postgres's complete four-field privileged projection is
// accepted. Parsing it grants no policy selection, reservation or allowance; the
// final native plan still requires the exact original risk counter owner.
// Only the explicit complete provider ID/version pair is additionally accepted;
// neither it nor ordinary intent permits request keys or alternate credentials.
func SSODomainChallengeCommandIntent(command identity.Command) (SSODomainChallengeIntent, bool) {
	spec, ok := command.Feature()
	_, token := command.SessionToken()
	_, preauth := command.PreAuthCookie()
	_, code := command.OneTimeCode()
	_, recovery := command.RecoveryCode()
	if !ok || !token || preauth || code || recovery || spec.Operation != SSODomainChallengeOperation() ||
		spec.Binding.ValidateFor(spec.Operation) != nil || spec.Binding.ActorKind != authorization.SubjectUser ||
		string(spec.Binding.ActorID) != string(spec.Binding.UserID) {
		return SSODomainChallengeIntent{}, false
	}
	if !validSSODomainChallengeCounterFields(spec.Fields) {
		return SSODomainChallengeIntent{}, false
	}
	var i SSODomainChallengeIntent
	var intentFields []identity.FeatureField
	for _, field := range spec.Fields {
		if strings.HasPrefix(field.Name, "source-session.") || strings.HasPrefix(field.Name, "counter.") {
			continue
		}
		intentFields = append(intentFields, field)
		switch field.Name {
		case "sso.domain-organization":
			i.OrganizationID = field.Value.Text
		case "sso.domain-claim":
			i.ClaimID = field.Value.Text
		case "sso.domain-canonical":
			i.Domain = field.Value.Text
		case "sso.domain-ownership-version":
			i.OwnershipVersion = field.Value.Uint64
		case "sso.domain-claim-version":
			i.ClaimVersion = field.Value.Uint64
		case "sso.domain-proof-method":
			i.Method = field.Value.Text
		case "sso.domain-challenge-generation":
			i.Generation = field.Value.Uint64
		case "sso.domain-provider":
			i.ProviderID = field.Value.Text
		case "sso.domain-provider-version":
			i.ProviderVersion = field.Value.Uint64
		default:
			return SSODomainChallengeIntent{}, false
		}
	}
	expected, err := SSODomainChallengeFields(i)
	if err != nil || spec.Binding.RecordID != i.ClaimID || len(intentFields) != len(expected) {
		return SSODomainChallengeIntent{}, false
	}
	for j, field := range expected {
		a, b := intentFields[j], field
		if a.Name != b.Name || a.Value.Kind != b.Value.Kind || a.Value.Text != b.Value.Text || a.Value.Uint64 != b.Value.Uint64 ||
			a.Value.Int64 != b.Value.Int64 || a.Value.Bool != b.Value.Bool || !a.Value.Time.Equal(b.Value.Time) || !bytes.Equal(a.Value.Bytes, b.Value.Bytes) {
			return SSODomainChallengeIntent{}, false
		}
	}
	return i, true
}

// The grammar is the exact privileged projection emitted and restored by
// risk/postgres/counter_command.go. Importing that native owner would introduce
// a dependency cycle. Do not admit its unrelated device/capability/subject
// profiles or treat these fields as a counter reservation or policy proof.
func validSSODomainChallengeCounterFields(fields []identity.FeatureField) bool {
	var present uint8
	for _, field := range fields {
		if !strings.HasPrefix(field.Name, "counter.") {
			continue
		}
		var bit uint8
		switch field.Name {
		case "counter.network":
			bit = 1
			address, err := netip.ParseAddr(field.Value.Text)
			if field.Value.Kind != identity.FeatureText || err != nil || address.Zone() != "" || address.IsUnspecified() || address.IsMulticast() || address.Unmap().String() != field.Value.Text {
				return false
			}
		case "counter.session":
			bit = 2
			if field.Value.Kind != identity.FeatureText || field.Value.Text != "" {
				return false
			}
		case "counter.prepared-at":
			bit = 4
			if field.Value.Kind != identity.FeatureTime || !postgresExactTime(field.Value.Time) || field.Value.Time.Location() != time.UTC {
				return false
			}
		case "counter.key-versions":
			bit = 8
			versions := field.Value.Bytes
			if field.Value.Kind != identity.FeatureBytes || len(versions) < 4 || len(versions) > 16 || len(versions)%4 != 0 {
				return false
			}
			var previous uint32
			for offset := 0; offset < len(versions); offset += 4 {
				version := binary.BigEndian.Uint32(versions[offset:])
				if version == 0 || offset > 0 && previous <= version {
					return false
				}
				previous = version
			}
		default:
			return false
		}
		if present&bit != 0 {
			return false
		}
		present |= bit
	}
	return present == 0 || present == 15
}

// SSODomainChallengeLifecycle records only the SSO challenge generation. It does
// not advance or verify the organization-owned claim or select a provider route.
// A zero generation returns an invalid zero lifecycle, never an underflow.
func SSODomainChallengeLifecycle(generation uint64) LifecyclePlan {
	if generation == 0 {
		return LifecyclePlan{}
	}
	return LifecyclePlan{EventType: "sso.domain_challenge.issued.v1", BeforeVersion: generation - 1, AfterVersion: generation}
}

// RequireSSODomainChallenge checks exact native participant, immutable command
// custody and sealed intent during Apply or its final check. It poisons live
// Work on denial. This local guard performs no I/O and supplies no cookie/CSRF,
// organization, policy or reveal-once authorization; their native owners must
// enforce those fences before protected work and retain them through commit.
func (w Work) RequireSSODomainChallenge(ctx context.Context, owner FeatureExecutionContributor, command identity.Command, intent SSODomainChallengeIntent) error {
	if err := w.usable(); err != nil {
		return err
	}
	if ctx == nil {
		return w.fail(w.state.ctx, invalidWork())
	}
	if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
		return err
	}
	binding, feature, lifecycle, err := w.FeatureScope(owner)
	if err != nil || feature != (FeatureRegistration{Operation: SSODomainChallengeOperation(), Contributor: SSODomainChallengeDescriptor()}) ||
		w.state.subjectType != "sso_domain_challenge" || lifecycle != SSODomainChallengeLifecycle(intent.Generation) || w.state.featurePreparationPlan != nil {
		return w.fail(ctx, invalidWork())
	}
	got, valid := SSODomainChallengeCommandIntent(command)
	spec, _ := command.Feature()
	if !valid || binding != spec.Binding || got != intent {
		return w.fail(ctx, invalidPlan())
	}
	return nil
}
