package postgres

import (
	"context"
	"encoding/base64"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

type oidcDispositionRecheckParticipant struct{ scopeFeatureParticipant }

func (*oidcDispositionRecheckParticipant) Descriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.provider-oidc-local-token-disposition", Version: 1}
}

func (*oidcDispositionRecheckParticipant) CheckFeatureCommit(context.Context, Work, identity.Command) error {
	return nil
}

// Stop at the first protected native database boundary. This test supplies no
// historical journal, successful receipt, rows, transaction or erasure effect.
// Actual custody success remains covered by the native PostgreSQL producer.
type oidcDispositionRecheckBoundary struct {
	pgx.Tx
	reached bool
}

type oidcDispositionRecheckReached struct{}

func (tx *oidcDispositionRecheckBoundary) Conn() *pgx.Conn {
	tx.reached = true
	panic(oidcDispositionRecheckReached{})
}

func oidcDispositionRecheckFixture(t *testing.T, phase string) (Work, *oidcDispositionRecheckParticipant, identity.Command, SSOOIDCLocalDispositionOrigins, *oidcDispositionRecheckBoundary) {
	t.Helper()
	start, callback, _, _ := oidcLocalStartObservationFixture(t)
	scope := SSOOIDCLocalDispositionOrigins{OrganizationID: "organization-original", ProviderID: "provider-original", Generation: 1,
		Start: start, Callback: callback, CallbackGeneration: 3}
	cascade := [16]byte{102}
	scope.CascadeID = identity.CascadeID(base64.RawURLEncoding.EncodeToString(cascade[:]))
	scope.Rotation, _, _, _, _ = oidcLocalOriginFixture(t, 0)
	scope.Enable, _, _, _, _ = oidcLocalOriginFixture(t, 1)
	scope.Disable, _, _, _, _ = oidcLocalOriginFixture(t, 2)
	scope.Deletion, _, _, _, _ = oidcLocalOriginFixture(t, 3)
	for i := range scope.JournalDigests {
		scope.JournalDigests[i][0] = byte(i + 1)
	}
	op := identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.provider-deletion.erase-oidc-token-local",
		SchemaID: "sso-provider-oidc-local-token-disposition-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired,
		SubjectRequirement: identity.FeatureSubjectUser, VersionPolicy: identity.FeatureVersionSequential}
	binding := featureCodecSpec().Binding
	current := [16]byte{100}
	binding.CommandID = identity.CommandID(base64.RawURLEncoding.EncodeToString(current[:]))
	binding.OperationID, binding.SchemaID, binding.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	binding.UserID, binding.ActorID, binding.ActorKind = "replacement-administrator", "replacement-administrator", authorization.SubjectUser
	binding.RecordID, binding.CorrelationID = string(callback.CommandID), string(binding.CommandID)
	var fields []identity.FeatureField
	for name, value := range map[string]string{
		"provider.organization": scope.OrganizationID, "provider.id": scope.ProviderID, "provider.cascade": string(scope.CascadeID),
		"oidc-local.rotation": string(scope.Rotation.CommandID), "oidc-local.enable": string(scope.Enable.CommandID),
		"oidc-local.disable": string(scope.Disable.CommandID), "oidc-local.deletion": string(scope.Deletion.CommandID),
		"oidc-local.callback": string(callback.CommandID), "oidc-local.start": string(start.CommandID),
	} {
		fields = append(fields, identity.FeatureField{Name: name, Value: identity.FeatureValue{Kind: identity.FeatureText, Text: value}})
	}
	fields = append(fields,
		identity.FeatureField{Name: "provider.generation", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 1}},
		identity.FeatureField{Name: "oidc-local.callback-generation", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 3}})
	for i, digest := range scope.JournalDigests {
		fields = append(fields, identity.FeatureField{Name: "oidc-local.journal-" + strconv.Itoa(i), Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}})
	}
	spec := identity.FeatureCommandSpec{Operation: op, Binding: binding, Fields: fields}
	command, err := identity.NewFeatureCommand(spec)
	if err != nil {
		t.Fatal(err)
	}
	if !scope.matches(spec) {
		t.Fatal("phase fixture does not match the exact native scope")
	}
	owner := &oidcDispositionRecheckParticipant{scopeFeatureParticipant{operations: []identity.FeatureOperation{op}}}
	registry, err := NewContributorRegistry([]Contributor{owner})
	if err != nil {
		t.Fatal(err)
	}
	coordinator := &Coordinator{registry: registry}
	registration := FeatureRegistration{Contributor: owner.Descriptor(), Operation: op}
	lifecycle := LifecyclePlan{EventType: "sso.oidc_token_custody.erased_local.v1", AfterVersion: 1}
	plan := &admittedKernelPlan{binding: binding, feature: &registration, lifecycle: &lifecycle, fingerprint: [32]byte{7}}
	reservation := &reservationState{plan: plan, journal: journalReservation{generation: 1}}
	tx := &oidcDispositionRecheckBoundary{}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	t.Cleanup(cancel)
	w := Work{state: &workState{ctx: ctx, tx: tx, binding: binding, generation: 1,
		feature: &registration, lifecycle: &workLifecycle{plan: lifecycle}, subjectType: "sso_oidc_local_token_custody",
		featureInvocation: owner, registry: registry.state,
		execution: &domainExecution{coordinator: coordinator, reservation: reservation}}}
	if phase == "apply" {
		w.state.featureApplying, w.state.featureApplyCommand = true, &command
	} else {
		w.state.featureCommitting, w.state.featureCommitCommand = true, &command
	}
	return w, owner, command, scope, tx
}

func TestOIDCLocalDispositionOriginalsAllowExactApplyAndFinalRecheck(t *testing.T) {
	for _, phase := range []string{"apply", "final-check"} {
		for _, mode := range []string{"original", "reconstructed", "foreign-owner", "outside-phase", "changed-scope"} {
			t.Run(phase+"/"+mode, func(t *testing.T) {
				w, owner, command, scope, tx := oidcDispositionRecheckFixture(t, phase)
				candidate, participant := command, FeatureExecutionContributor(owner)
				switch mode {
				case "reconstructed":
					spec, _ := command.Feature()
					var err error
					candidate, err = identity.NewFeatureCommand(spec)
					if err != nil {
						t.Fatal(err)
					}
				case "foreign-owner":
					participant = &oidcDispositionRecheckParticipant{owner.scopeFeatureParticipant}
				case "outside-phase":
					w.state.featureApplying, w.state.featureCommitting = false, false
				case "changed-scope":
					scope.ProviderID = "other-provider"
				}
				var err error
				func() {
					defer func() {
						if stopped := recover(); stopped != nil {
							if _, ok := stopped.(oidcDispositionRecheckReached); !ok {
								panic(stopped)
							}
						}
					}()
					err = w.RequireSSOOIDCLocalDispositionOrigins(t.Context(), participant, candidate, scope)
				}()
				if mode == "original" {
					if !tx.reached || w.state.failed != nil {
						t.Fatal("exact native phase must reach unchanged historical reader", err)
					}
				} else if tx.reached || err == nil || w.state.failed == nil {
					t.Fatal("foreign custody or scope reached original history")
				}
			})
		}
	}
}
