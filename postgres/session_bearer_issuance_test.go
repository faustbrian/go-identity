package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func bearerKernelRegistration(issue bool) FeatureRegistration {
	r := FeatureRegistration{
		Contributor: ContributorDescriptor{Owner: "identity/session/postgres", ContractID: "identity.session.bearer-authorization", Version: 1},
		Operation: identity.FeatureOperation{Owner: "identity/session", OperationID: "identity.session.bearer-authorize", SchemaID: "session-bearer-authorize", SchemaVersion: 1,
			RecordRequirement: identity.FeatureRecordRequired, VersionPolicy: identity.FeatureVersionSequentialOrUnchanged},
	}
	if issue {
		r.Contributor.ContractID = "identity.session.bearer-issuance"
		r.Operation.OperationID, r.Operation.SchemaID = "identity.session.bearer-issue", "session-bearer-issue"
	}
	return r
}

func bearerKernelPlans(t *testing.T, issue bool) (identity.CommandBinding, CommandPlan, CommandPlan) {
	t.Helper()
	b, initial, final := sessionTokenProofPreparationFixture(t)
	r := bearerKernelRegistration(issue)
	b.OperationID, b.SchemaID, b.SchemaVersion = r.Operation.OperationID, r.Operation.SchemaID, r.Operation.SchemaVersion
	b.RecordID = "original-browser-session"
	for _, p := range []*CommandPlan{&initial, &final} {
		*p.Feature = r
		p.Contributors[3] = r.Contributor
		p.Contributors = append(append([]ContributorDescriptor(nil), p.Contributors[:2]...), p.Contributors[3:]...)
		p.SubjectType = "session"
		p.SessionBearerSourceVersion = 7
		p.Audits[0].EventType = "identity.session.authorize_bearer"
		p.Lifecycle = nil
		if issue {
			p.Audits[0].EventType = "identity.session.issue_bearer"
		}
		p.Audits[0].BindingDigest = securityAuditScopeDigest(b, &r.Operation, p.SubjectType, b.RecordID, audit.ActorHuman, "identity-feature-audit-binding-v1")
	}
	final.CapabilityIssuance.Grants[0].Purpose = "identity.session.bearer-issue"
	if issue {
		proof := final.CapabilityIssuance.Grants[0]
		for _, p := range []*CommandPlan{&initial, &final} {
			copy := proof
			p.Capability = &copy
			p.CapabilityIssuance = nil
			p.Contributors = append(append([]ContributorDescriptor(nil), p.Contributors[:4]...), (&capabilityExecutionProbe{}).Descriptor())
		}
	}
	return b, initial, final
}

func TestSessionBearerAuthorizeAttachesOnlyOriginalIssueProof(t *testing.T) {
	b, original, final := bearerKernelPlans(t, false)
	if !preparationFinalDeclaration(b, original, final) {
		t.Fatal("original bearer authorization cannot attach its dedicated one-use issuance continuation")
	}
	for name, mutate := range map[string]func(*identity.CommandBinding, *CommandPlan, *CommandPlan){
		"no proof": func(_ *identity.CommandBinding, _, p *CommandPlan) {
			p.CapabilityIssuance = nil
			p.Contributors = p.Contributors[:4]
		},
		"transfer substitute": func(_ *identity.CommandBinding, _, p *CommandPlan) {
			p.CapabilityIssuance.Grants[0].Purpose = "identity.session.transfer-consume"
		},
		"password substitute": func(_ *identity.CommandBinding, _, p *CommandPlan) {
			p.CapabilityIssuance.Grants[0].Purpose = "identity.password.reset-complete"
		},
		"multiple uses": func(_ *identity.CommandBinding, _, p *CommandPlan) { p.CapabilityIssuance.Grants[0].MaxUses = 2 },
		"another recipient": func(_ *identity.CommandBinding, _, p *CommandPlan) {
			p.CapabilityIssuance.RegistrationUserID = "another-user"
		},
		"unbound proof": func(_ *identity.CommandBinding, _, p *CommandPlan) {
			p.CapabilityIssuance.Grants[0].ProofFingerprint = [32]byte{}
		},
		"multiple grants": func(_ *identity.CommandBinding, _, p *CommandPlan) {
			other := p.CapabilityIssuance.Grants[0]
			other.CapabilityID = "other-continuation"
			other.ReplayDigest[0]++
			p.CapabilityIssuance.Grants = append(p.CapabilityIssuance.Grants, other)
		},
		"changed counter":   func(_ *identity.CommandBinding, _, p *CommandPlan) { p.CommandCounters.Fingerprint[0]++ },
		"no counters":       func(_ *identity.CommandBinding, a, z *CommandPlan) { a.CommandCounters, z.CommandCounters = nil, nil },
		"foreign actor":     func(b *identity.CommandBinding, _, _ *CommandPlan) { b.ActorID = "other-user" },
		"service actor":     func(b *identity.CommandBinding, _, _ *CommandPlan) { b.ActorKind = authorization.SubjectServiceAccount },
		"no source session": func(b *identity.CommandBinding, _, _ *CommandPlan) { b.RecordID = "" },
		"wrong audit": func(_ *identity.CommandBinding, a, z *CommandPlan) {
			a.Audits[0].EventType = "identity.session.transfer-generate"
			z.Audits[0].EventType = a.Audits[0].EventType
		},
	} {
		t.Run(name, func(t *testing.T) {
			b, original, final := bearerKernelPlans(t, false)
			mutate(&b, &original, &final)
			if preparationFinalDeclaration(b, original, final) {
				t.Fatal("changed bearer authorization attached a continuation")
			}
		})
	}
}

func TestSessionBearerIssueRetainsExactStrongProofInHistory(t *testing.T) {
	b, original, final := bearerKernelPlans(t, true)
	fp := [32]byte{1}
	wire, err := encodeFeaturePlan(b, fp, original)
	if err != nil {
		t.Fatal("original dedicated bearer issuance plan cannot be frozen", err)
	}
	got, err := decodeFeaturePlan(b, fp, wire)
	if err != nil || got.Feature == nil || *got.Feature != *original.Feature || got.Capability == nil || *got.Capability != *original.Capability || got.CommandCounters == nil || *got.CommandCounters != *original.CommandCounters || got.Digest != sha256.Sum256(wire) {
		t.Fatal("bearer issuance history lost its original binding or proof", err)
	}
	canonical, err := encodeFeaturePlan(b, fp, got)
	if err != nil || !bytes.Equal(canonical, wire) {
		t.Fatal("bearer issuance history was not canonical", err)
	}
	if !consumptionAuthenticationPreparation(original) || !preparationFinalDeclaration(b, original, final) {
		t.Fatal("native preparation cannot retain the original one-use bearer continuation")
	}
	for i := range wire {
		if _, err := decodeFeaturePlan(b, fp, wire[:i]); err == nil {
			t.Fatal("truncated bearer issuance history accepted")
		}
	}
	final.Capability.ProofFingerprint[0]++
	if preparationFinalDeclaration(b, original, final) {
		t.Fatal("preparation replaced original signed proof identity")
	}
}

func TestSessionBearerPlansRejectBorrowedProfilesAndAuthority(t *testing.T) {
	for _, issue := range []bool{false, true} {
		for name, mutate := range map[string]func(*identity.CommandBinding, *CommandPlan){
			"missing counters":                 func(_ *identity.CommandBinding, p *CommandPlan) { p.CommandCounters = nil },
			"zero counter policy":              func(_ *identity.CommandBinding, p *CommandPlan) { p.CommandCounters.PolicyVersion = 0 },
			"unbound counters":                 func(_ *identity.CommandBinding, p *CommandPlan) { p.CommandCounters.Fingerprint = [32]byte{} },
			"foreign actor":                    func(b *identity.CommandBinding, _ *CommandPlan) { b.ActorID = "another-user" },
			"service actor":                    func(b *identity.CommandBinding, _ *CommandPlan) { b.ActorKind = authorization.SubjectServiceAccount },
			"no source":                        func(b *identity.CommandBinding, _ *CommandPlan) { b.RecordID = "" },
			"unprotected audit":                func(_ *identity.CommandBinding, p *CommandPlan) { p.Audits[0].RetentionClass = "standard" },
			"operation substituted for action": func(b *identity.CommandBinding, p *CommandPlan) { p.Audits[0].EventType = b.OperationID },
			"other owner": func(_ *identity.CommandBinding, p *CommandPlan) {
				p.Feature.Contributor.ContractID = "identity.session.transfer"
				p.Contributors[2] = p.Feature.Contributor
			},
			"future schema": func(b *identity.CommandBinding, p *CommandPlan) {
				b.SchemaVersion++
				p.Feature.Operation.SchemaVersion++
			},
			"delivery": func(_ *identity.CommandBinding, p *CommandPlan) { p.Delivery = deliveryTestPlan() },
			"invented lifecycle": func(_ *identity.CommandBinding, p *CommandPlan) {
				p.Lifecycle = &LifecyclePlan{EventType: "session.created.v1", AfterVersion: 1}
			},
			"wrong proof purpose": func(_ *identity.CommandBinding, p *CommandPlan) {
				if p.Capability != nil {
					p.Capability.Purpose = "identity.session.transfer-consume"
				} else {
					p.CapabilityIssuance.Grants[0].Purpose = "identity.session.transfer-consume"
				}
			},
			"multiple uses": func(_ *identity.CommandBinding, p *CommandPlan) {
				if p.Capability != nil {
					p.Capability.MaxUses = 2
				} else {
					p.CapabilityIssuance.Grants[0].MaxUses = 2
				}
			},
		} {
			mode := "authorize/"
			if issue {
				mode = "issue/"
			}
			t.Run(mode+name, func(t *testing.T) {
				b, _, p := bearerKernelPlans(t, issue)
				mutate(&b, &p)
				if _, err := FeaturePlanDigest(b, [32]byte{1}, p); err == nil {
					t.Fatal("different bearer authority or borrowed plan profile admitted")
				}
			})
		}
	}
}

func TestSessionBearerAuthorizeHistoryRetainsOnlyItsDeclaredContinuation(t *testing.T) {
	b, initial, final := bearerKernelPlans(t, false)
	fp := [32]byte{1}
	for _, p := range []CommandPlan{initial, final} {
		wire, err := encodeFeaturePlan(b, fp, p)
		if err != nil {
			t.Fatal("freeze original audit-only authorization declaration", err)
		}
		got, err := decodeFeaturePlan(b, fp, wire)
		if err != nil || got.Feature == nil || *got.Feature != *p.Feature || got.Lifecycle != nil || got.CommandCounters == nil || *got.CommandCounters != *p.CommandCounters {
			t.Fatal("authorization history changed the source declaration", err)
		}
		if p.CapabilityIssuance == nil {
			if got.CapabilityIssuance != nil {
				t.Fatal("unprepared history acquired issuance")
			}
		} else if got.CapabilityIssuance == nil || len(got.CapabilityIssuance.Grants) != 1 || got.CapabilityIssuance.Grants[0] != p.CapabilityIssuance.Grants[0] {
			t.Fatal("prepared history changed the continuation")
		}
	}
}

func TestSessionBearerRegistrationCannotBeClaimedBySameOwnerAliases(t *testing.T) {
	for _, issue := range []bool{false, true} {
		for name, mutate := range map[string]func(*FeatureRegistration){
			"exact":                            func(*FeatureRegistration) {},
			"other contract":                   func(r *FeatureRegistration) { r.Contributor.ContractID = "identity.session" },
			"other schema":                     func(r *FeatureRegistration) { r.Operation.SchemaID = "generic-session" },
			"other operation with same schema": func(r *FeatureRegistration) { r.Operation.OperationID = "identity.session.transfer-consume" },
			"other operation and schema with bearer owner": func(r *FeatureRegistration) {
				r.Operation.OperationID, r.Operation.SchemaID = "identity.session.other", "session-other"
			},
			"future contract": func(r *FeatureRegistration) { r.Contributor.Version++ },
			"future schema":   func(r *FeatureRegistration) { r.Operation.SchemaVersion++ },
			"anonymous":       func(r *FeatureRegistration) { r.Operation.SubjectRequirement = identity.FeatureSubjectAnonymousFlow },
			"omitted source":  func(r *FeatureRegistration) { r.Operation.RecordRequirement = identity.FeatureRecordOmitted },
		} {
			mode := "authorize/"
			if issue {
				mode = "issue/"
			}
			t.Run(mode+name, func(t *testing.T) {
				r := bearerKernelRegistration(issue)
				mutate(&r)
				owner := &featureRegistryContributor{descriptor: r.Contributor, operations: []identity.FeatureOperation{r.Operation}}
				_, err := NewContributorRegistry([]Contributor{owner})
				if (err == nil) != (name == "exact") {
					t.Fatal("bearer registration did not retain the exact native owner and schema", err)
				}
			})
		}
	}
}

type bearerKernelFeature struct {
	sessionTokenProofPreparationFeature
	registration FeatureRegistration
}

func (p *bearerKernelFeature) Descriptor() ContributorDescriptor { return p.registration.Contributor }

type bearerKernelFinalFeature struct{ bearerKernelFeature }

func (*bearerKernelFinalFeature) CheckFeatureCommit(context.Context, Work, identity.Command) error {
	return nil
}

func TestSessionBearerPreparationRequiresOriginalCustodyAndFinalOwner(t *testing.T) {
	for _, issue := range []bool{false, true} {
		name := "authorize"
		if issue {
			name = "issue"
		}
		t.Run(name, func(t *testing.T) {
			b, original, final := bearerKernelPlans(t, issue)
			op := original.Feature.Operation
			owner := bearerKernelFeature{
				sessionTokenProofPreparationFeature: sessionTokenProofPreparationFeature{sessionTokenCapabilityFeature{scopeFeatureParticipant{operations: []identity.FeatureOperation{op}}}},
				registration:                        *original.Feature,
			}
			commitOwner := &bearerKernelFinalFeature{owner}
			registry := func(phase Contributor) *ContributorRegistry {
				t.Helper()
				entries := []Contributor{&Repository{},
					&sessionTokenCapabilityAudit{planAuditContributor{registryContributor{original.Contributors[1]}}},
					phase, &sessionTokenCapabilityCounter{}}
				if issue {
					entries = append(entries, &capabilityExecutionProbe{})
				} else {
					entries = append(entries, &issuancePlanProbe{})
				}
				r, err := NewContributorRegistry(entries)
				if err != nil {
					t.Fatal("register exact bearer native owner", err)
				}
				return r
			}
			c, _, _ := coordinatorFixture(t)
			c.registry = registry(commitOwner)
			spec := identity.FeatureCommandSpec{Binding: b, Operation: op, Fields: []identity.FeatureField{
				{Name: "session-bearer.source-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: original.SessionBearerSourceVersion}},
			}}
			command := featureCodecCommand(t, spec)
			spec.Fields[0].Value.Uint64++
			mismatch := featureCodecCommand(t, spec)
			if _, err := c.PrepareFeaturePreparationPlan(mismatch, original); err == nil {
				t.Fatal("preparation admitted a different command source version")
			}
			prepared, err := c.PrepareFeaturePreparationPlan(command, original)
			if err != nil || prepared.CommandCounters == nil || *prepared.CommandCounters != *original.CommandCounters {
				t.Fatal("original bearer preparation cannot retain admission", err)
			}
			fp := [32]byte{1}
			final.Digest, err = FeaturePlanDigest(b, fp, final)
			if err != nil {
				t.Fatal("freeze final bearer declaration", err)
			}
			if _, err := c.registry.admitFeaturePlanMode(b, fp, final, false); err != nil {
				t.Fatal("final native owner cannot admit original bearer declaration", err)
			}
			if _, err := registry(&owner).admitFeaturePlanMode(b, fp, final, false); err == nil {
				t.Fatal("bearer declaration omitted its final authority fence")
			}
			if err := validateFeatureCommand(commitOwner, command, final); err != nil {
				t.Fatal("exact native bearer command fell through to another workflow", err)
			}
			if err := validateFeatureCommand(commitOwner, mismatch, final); err == nil {
				t.Fatal("Apply admitted a command source version different from retained preparation")
			}
			if err := validateFeatureCommand(&owner, command, final); err == nil {
				t.Fatal("command omitted its final authority fence")
			}
			if issue {
				if _, err := c.PrepareCommandPlan(b, command, final); err == nil {
					t.Fatal("ordinary preparation bypassed original retained bearer custody")
				}
				ctx, cancel := context.WithCancel(t.Context())
				cancel()
				var invalid identity.InvalidInputError
				if _, _, err := c.ReserveCommand(ctx, b, command, final); !errors.As(err, &invalid) {
					t.Fatal("ordinary reservation reached authority or I/O before rejecting bearer issuance", err)
				}
			}
		})
	}
}

func TestSessionBearerRetainsUnchangedSourceVersion(t *testing.T) {
	for _, issue := range []bool{false, true} {
		name := "authorize"
		if issue {
			name = "issue"
		}
		t.Run(name, func(t *testing.T) {
			binding, initial, final := bearerKernelPlans(t, issue)
			operation := final.Feature.Operation
			result := identity.CommandResult{Binding: binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "protected-bearer-audit",
				Feature: &identity.FeatureReceipt{Operation: operation, BeforeVersion: 7, AfterVersion: 7}}
			if err := result.Validate(); err != nil {
				t.Fatal("an original source-session observation must not require a fictitious increment", err)
			}
			initial.SessionBearerSourceVersion, final.SessionBearerSourceVersion = 7, 7
			fingerprint := [32]byte{1}
			encoded, err := encodeFeaturePlan(binding, fingerprint, final)
			if err != nil {
				t.Fatal("the exact current-source version must freeze in the native plan", err)
			}
			retained, err := decodeFeaturePlan(binding, fingerprint, encoded)
			if err != nil || retained.SessionBearerSourceVersion != 7 {
				t.Fatal("recover the original source version from the authenticated plan", err)
			}
			if !preparationFinalDeclaration(binding, initial, final) {
				t.Fatal("the original plan and prepared plan must keep the same source version")
			}
			final.SessionBearerSourceVersion++
			if preparationFinalDeclaration(binding, initial, final) {
				t.Fatal("preparation must not advance or refresh the reserved source version")
			}
			final.SessionBearerSourceVersion = 0
			if _, err := encodeFeaturePlan(binding, fingerprint, final); err == nil {
				t.Fatal("a native bearer profile must reject missing source-version evidence")
			}
		})
	}
}
