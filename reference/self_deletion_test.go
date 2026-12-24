package reference

import (
	"context"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func selfDeletionTestState() *selfDeletionState {
	return &selfDeletionState{policyID: "self-delete", policyVersion: 3, retention: 7, manifest: sha256.Sum256([]byte("manifest")), keyAuthority: [32]byte{41}}
}

// The confirmation rebuilds the request intent from its issuance origin;
// it must be byte for byte the intent the request froze, and any moved
// field must not match the grant.
func TestSelfDeletionConfirmationRebuildsTheExactRequestIntent(t *testing.T) {
	s := selfDeletionTestState()
	origin, err := s.commandID(selfDeletionRequestKeyLabel, []byte("tenant-a"), []byte("user-a"), []byte("session-a"), []byte("key"))
	if err != nil {
		t.Fatal(err)
	}
	subject := selfDeletionSubject{tenant: "tenant-a", user: "user-a", session: "session-a", version: 2}
	state := kernel.DeletionRequestState{UserVersion: 4, AuthorityVersion: 5, PrivacyEpoch: 6, LegalHoldVersion: 7}
	requested := s.spec(origin, subject, state)
	if _, err := identity.NewDeletionRequestCommand(requested); err != nil {
		t.Fatal("request spec invalid", err)
	}
	issued := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	payload, err := identity.BuildDeletionConfirmationPayload(requested, "https://issuer.example.test", "self-deletion", issued, issued.Add(5*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	rebuilt := s.spec(origin, subject, state)
	want, _ := identity.DeletionIntentDigest(requested)
	got, err := identity.DeletionIntentDigest(rebuilt)
	if err != nil || got != want || rebuilt != requested || !matchesDeletionGrant(rebuilt, payload) {
		t.Fatal("rebuilt intent differs from the original", err)
	}
	for name, move := range map[string]func(*selfDeletionState, *identity.CommandID, *selfDeletionSubject, *kernel.DeletionRequestState){
		"origin": func(_ *selfDeletionState, id *identity.CommandID, _ *selfDeletionSubject, _ *kernel.DeletionRequestState) {
			*id, _ = identity.NewCommandID()
		},
		"tenant": func(_ *selfDeletionState, _ *identity.CommandID, b *selfDeletionSubject, _ *kernel.DeletionRequestState) {
			b.tenant = "tenant-b"
		},
		"user": func(_ *selfDeletionState, _ *identity.CommandID, b *selfDeletionSubject, _ *kernel.DeletionRequestState) {
			b.user = "user-b"
		},
		"session": func(_ *selfDeletionState, _ *identity.CommandID, b *selfDeletionSubject, _ *kernel.DeletionRequestState) {
			b.session = "session-b"
		},
		"session version": func(_ *selfDeletionState, _ *identity.CommandID, b *selfDeletionSubject, _ *kernel.DeletionRequestState) {
			b.version++
		},
		"user version": func(_ *selfDeletionState, _ *identity.CommandID, _ *selfDeletionSubject, v *kernel.DeletionRequestState) {
			v.UserVersion++
		},
		"authority version": func(_ *selfDeletionState, _ *identity.CommandID, _ *selfDeletionSubject, v *kernel.DeletionRequestState) {
			v.AuthorityVersion++
		},
		"privacy epoch": func(_ *selfDeletionState, _ *identity.CommandID, _ *selfDeletionSubject, v *kernel.DeletionRequestState) {
			v.PrivacyEpoch++
		},
		"legal hold": func(_ *selfDeletionState, _ *identity.CommandID, _ *selfDeletionSubject, v *kernel.DeletionRequestState) {
			v.LegalHoldVersion++
		},
		"policy": func(s *selfDeletionState, _ *identity.CommandID, _ *selfDeletionSubject, _ *kernel.DeletionRequestState) {
			s.policyID = "other"
		},
		"policy version": func(s *selfDeletionState, _ *identity.CommandID, _ *selfDeletionSubject, _ *kernel.DeletionRequestState) {
			s.policyVersion++
		},
		"retention": func(s *selfDeletionState, _ *identity.CommandID, _ *selfDeletionSubject, _ *kernel.DeletionRequestState) {
			s.retention++
		},
		"manifest": func(s *selfDeletionState, _ *identity.CommandID, _ *selfDeletionSubject, _ *kernel.DeletionRequestState) {
			s.manifest[0] ^= 1
		},
	} {
		t.Run(name, func(t *testing.T) {
			moved, id, b, v := *s, origin, subject, state
			move(&moved, &id, &b, &v)
			if matchesDeletionGrant(moved.spec(id, b, v), payload) {
				t.Fatal("a moved field still matched the confirmation")
			}
		})
	}
}

// Command IDs are a pure function of their label and parts, and labels
// keep request and confirmation IDs apart.
func TestSelfDeletionCommandIDsAreStableAndSeparated(t *testing.T) {
	s := selfDeletionTestState()
	a, _ := s.commandID(selfDeletionRequestKeyLabel, []byte("tenant-a"), []byte("user-a"))
	b, _ := s.commandID(selfDeletionRequestKeyLabel, []byte("tenant-a"), []byte("user-a"))
	confirm, _ := s.commandID(selfDeletionConfirmKeyLabel, []byte("tenant-a"), []byte("user-a"))
	shifted, _ := s.commandID(selfDeletionRequestKeyLabel, []byte("tenant-au"), []byte("ser-a"))
	other := selfDeletionTestState()
	other.keyAuthority[0]++
	keyed, _ := other.commandID(selfDeletionRequestKeyLabel, []byte("tenant-a"), []byte("user-a"))
	if _, err := identity.ParseCommandID(string(a)); err != nil || a != b || a == confirm || a == shifted || a == keyed {
		t.Fatal("derived command IDs are not stable, canonical and separated", err)
	}
}

func TestSelfDeletionSelectionRequiresItsOwners(t *testing.T) {
	contracts := map[string]kernel.StatusConsumerContract{}
	for i, id := range identity.DeletionConsumers() {
		contracts[id] = kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{byte(i + 1)}}
	}
	policy, other := &selfDeletionTestPolicy{}, &selfDeletionTestPolicy{}
	valid := func() StoreConfiguration {
		return StoreConfiguration{Session: &SessionConfiguration{}, UserAnonymization: &UserAnonymizationConfiguration{}, OTP: &OTPSendConfiguration{RequestKeys: kernel.RequestKeyConfig{Policy: kernel.CommandQueryPolicy{PolicyVersion: 9, Authorization: policy}}},
			PasswordVerification: &PasswordVerificationConfiguration{Native: passwordpg.ReauthenticationConfig{Coordinator: kernel.CoordinatorConfig{QueryPolicy: &kernel.CommandQueryPolicy{PolicyVersion: 9, Authorization: policy}, AdmissionPolicy: &kernel.CommandQueryPolicy{PolicyVersion: 9, Authorization: policy}}, Targets: []passwordpg.ReauthenticationTarget{{Purpose: "identity.password.verify", Action: identity.DeletionRequestOperation, Audience: "self-deletion"}}}, CSRFKeys: make([]session.CSRFKey, 1)},
			SelfDeletion:         &SelfDeletionConfiguration{PolicyID: "self-delete", RetentionPolicyVersion: 7, ConsumerContracts: contracts, ProofAudience: "self-deletion", ProofMaximumAge: time.Minute, KeyAuthority: [32]byte{1}, Organizations: OrganizationsAbsent}}
	}
	if err := validateSelfDeletionSelection(valid()); err != nil {
		t.Fatal("complete selection refused", err)
	}
	shared := valid()
	shared.SelfDeletion.Organizations = OrganizationsShared
	if err := validateSelfDeletionSelection(shared); err != nil {
		t.Fatal("shared organizations refused", err)
	}
	for name, mutate := range map[string]func(*StoreConfiguration){
		"no session":              func(c *StoreConfiguration) { c.Session = nil },
		"no anonymization":        func(c *StoreConfiguration) { c.UserAnonymization = nil },
		"no cookie proofs":        func(c *StoreConfiguration) { c.PasswordVerification.CSRFKeys = nil },
		"no proof target":         func(c *StoreConfiguration) { c.SelfDeletion.ProofAudience = "other" },
		"stale proof age":         func(c *StoreConfiguration) { c.SelfDeletion.ProofMaximumAge = 6 * time.Minute },
		"no key authority":        func(c *StoreConfiguration) { c.SelfDeletion.KeyAuthority = [32]byte{} },
		"no organizations choice": func(c *StoreConfiguration) { c.SelfDeletion.Organizations = 0 },
		"unknown organizations":   func(c *StoreConfiguration) { c.SelfDeletion.Organizations = OrganizationsAbsent + 1 },
		"absent beside the organization owner": func(c *StoreConfiguration) {
			c.Organization = &OrganizationConfiguration{}
		},
		"partial manifest":    func(c *StoreConfiguration) { delete(c.SelfDeletion.ConsumerContracts, "audit") },
		"no admission policy": func(c *StoreConfiguration) { c.PasswordVerification.Native.Coordinator.AdmissionPolicy = nil },
		"no query policy":     func(c *StoreConfiguration) { c.PasswordVerification.Native.Coordinator.QueryPolicy = nil },
		"policy versions differ": func(c *StoreConfiguration) {
			c.PasswordVerification.Native.Coordinator.QueryPolicy = &kernel.CommandQueryPolicy{PolicyVersion: 8, Authorization: policy}
		},
		"other query authorization": func(c *StoreConfiguration) {
			c.PasswordVerification.Native.Coordinator.QueryPolicy = &kernel.CommandQueryPolicy{PolicyVersion: 9, Authorization: other}
		},
		"other admission authorization": func(c *StoreConfiguration) {
			c.PasswordVerification.Native.Coordinator.AdmissionPolicy = &kernel.CommandQueryPolicy{PolicyVersion: 9, Authorization: other}
		},
		"routes without session http": func(c *StoreConfiguration) {
			c.SelfDeletion.HTTP = &SelfDeletionHTTPConfiguration{Origin: "https://tenant.example"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := valid()
			c.SelfDeletion.ConsumerContracts = map[string]kernel.StatusConsumerContract{}
			for k, v := range contracts {
				c.SelfDeletion.ConsumerContracts[k] = v
			}
			mutate(&c)
			if validateSelfDeletionSelection(c) == nil {
				t.Fatal("incomplete self-deletion selection admitted")
			}
		})
	}
}

// A policy no request command could carry fails at startup.
func TestSelfDeletionProbeRefusesAnUnusablePolicy(t *testing.T) {
	s := selfDeletionTestState()
	if err := s.probe(); err != nil {
		t.Fatal("usable policy refused", err)
	}
	for _, policy := range []string{"self delete", string(make([]byte, 129))} {
		bad := selfDeletionTestState()
		bad.policyID = policy
		if bad.probe() == nil {
			t.Fatal("unusable policy admitted", len(policy))
		}
	}
	bad := selfDeletionTestState()
	bad.policyVersion = 0
	if bad.probe() == nil {
		t.Fatal("zero policy version admitted")
	}
}

type selfDeletionTestPolicy struct{ _ byte }

func (*selfDeletionTestPolicy) Decide(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
	return authorization.Decision{}, authorization.ErrDecisionUnavailable
}
