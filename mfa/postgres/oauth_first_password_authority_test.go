package mfapostgres

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	authproof "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	primitive "github.com/faustbrian/go-password/v2"
)

func oauthFirstPasswordFactorCommand(t *testing.T, record session.SessionSpec) (identity.Command, identity.FeatureCommandSpec) {
	t.Helper()
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	op := identity.OAuthFirstPasswordOperation()
	spec := identity.FeatureCommandSpec{Binding: identity.CommandBinding{
		CommandID: id, TenantID: record.TenantID, UserID: record.UserID, ActorKind: authorization.SubjectUser, ActorID: identity.ActorID(record.UserID),
		RecordID: "initial-password", OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion,
		PolicyID: "policy", PolicyVersion: 1, CorrelationID: string(id),
	}, Operation: op}
	hash, err := primitive.ParseEncodedHash("$argon2id$v=19$m=8,t=1,p=1$c3ludGhldGljLXNhbHQ$c3ludGhldGljLWRpZ2VzdC1vbmx5", primitive.Limits{EncodedHashBytes: 16384, MemoryKiB: 8, Argon2Time: 1, Parallelism: 1, SaltBytes: 64, OutputBytes: 64})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 14, 8, 0, 0, 123456789, time.UTC)
	proof := authproof.ReauthenticationProof{Proof: authproof.Proof{
		ID: "abcdefghijklmnopqrstuv", Tenant: string(record.TenantID), Subject: string(record.UserID), Method: "oauth",
		Assurance: authproof.AssuranceSingleFactor, Purpose: "identity.password.set", Audience: record.Audience, IssuedAt: now, ExpiresAt: now.Add(time.Minute),
	}, SessionID: string(record.SessionID), SessionVersion: record.Version, Action: op.OperationID}
	cookie := auth.NewBearerCredential(base64.RawURLEncoding.EncodeToString(make([]byte, 32)))
	command, err := identity.NewFeatureOAuthFirstPasswordCommand(spec, hash, cookie, proof)
	if err != nil {
		t.Fatal(err)
	}
	return command, spec
}

func TestOAuthFirstPasswordFactorScopeRetainsOriginalSessionAndExactInitialWrite(t *testing.T) {
	record, _, err := oauthSessionFactors(oauthReauthenticationFactorSession(t))
	if err != nil {
		t.Fatal(err)
	}
	registration := kernel.FeatureRegistration{Contributor: kernel.FirstPasswordRegistration().Contributor, Operation: identity.OAuthFirstPasswordOperation()}
	life := kernel.LifecyclePlan{EventType: "password.set.v1", AfterVersion: 1}
	for _, version := range []uint64{1, 1<<53 + 1, 1 << 63, ^uint64(0)} {
		record.Version = version
		command, spec := oauthFirstPasswordFactorCommand(t, record)
		projection, _ := command.OAuthFirstPasswordFeature()
		projection.Binding.TenantID = "changed-projection"
		_, _, proof, _ := command.OAuthFirstPasswordCustody()
		proof.SessionID, proof.SessionVersion = "changed-projection", 0
		if err := oauthFirstPasswordFactorScope(command, spec.Binding, registration, life, record); err != nil {
			t.Fatal("original dedicated custody or exact session epoch denied", err)
		}
	}
}

func TestOAuthFirstPasswordFactorScopeRejectsSubstitutedOwnerActionLifecycleAndSession(t *testing.T) {
	for _, mode := range []string{"foreign-owner", "foreign-contract", "contract-version", "RP-start", "RP-callback", "OTP-first-password", "password-change", "schema-version", "record-omitted", "event-type", "event-index", "before-version", "after-version", "foreign-binding", "foreign-tenant", "foreign-user", "foreign-session", "session-version", "service-actor", "other-actor", "anonymous-flow", "metadata-only", "empty-command"} {
		t.Run(mode, func(t *testing.T) {
			record, _, err := oauthSessionFactors(oauthReauthenticationFactorSession(t))
			if err != nil {
				t.Fatal(err)
			}
			command, spec := oauthFirstPasswordFactorCommand(t, record)
			binding := spec.Binding
			registration := kernel.FeatureRegistration{Contributor: kernel.FirstPasswordRegistration().Contributor, Operation: identity.OAuthFirstPasswordOperation()}
			life := kernel.LifecyclePlan{EventType: "password.set.v1", AfterVersion: 1}
			switch mode {
			case "foreign-owner":
				registration.Contributor.Owner = "identity/oauth/postgres"
			case "foreign-contract":
				registration.Contributor.ContractID = "identity.oauth.reauthentication"
			case "contract-version":
				registration.Contributor.Version++
			case "RP-start":
				registration.Operation = kernel.OAuthRPReauthenticationStartOperation()
			case "RP-callback":
				registration.Operation = identity.OAuthReauthenticationOperation()
			case "OTP-first-password":
				registration.Operation = kernel.FirstPasswordRegistration().Operation
			case "password-change":
				registration.Operation.OperationID = "identity.password.change"
			case "schema-version":
				registration.Operation.SchemaVersion++
			case "record-omitted":
				registration.Operation.RecordRequirement = identity.FeatureRecordOmitted
			case "event-type":
				life.EventType = "oauth.reauthenticated.v1"
			case "event-index":
				life.EventIndex++
			case "before-version":
				life.BeforeVersion = 1
			case "after-version":
				life.AfterVersion++
			case "foreign-binding":
				binding.RecordID = "other-password"
			case "foreign-tenant":
				record.TenantID = "other-tenant"
			case "foreign-user":
				record.UserID = "other-user"
			case "foreign-session":
				record.SessionID = "other-session"
			case "session-version":
				record.Version++
			case "service-actor":
				binding.ActorKind = authorization.SubjectServiceAccount
			case "other-actor":
				binding.ActorID = "other-user"
			case "anonymous-flow":
				binding.AnonymousFlowID = "other-flow"
			case "metadata-only":
				command, err = identity.NewFeatureCommand(spec)
				if err != nil {
					t.Fatal(err)
				}
			case "empty-command":
				command = identity.Command{}
			}
			if err := oauthFirstPasswordFactorScope(command, binding, registration, life, record); err == nil {
				t.Fatal("substituted scope or proof/session binding admitted")
			}
		})
	}
}

func TestOAuthFirstPasswordFactorsRequireOriginalActiveCommand(t *testing.T) {
	record := oauthReauthenticationFactorSession(t)
	spec, err := record.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	command, _ := oauthFirstPasswordFactorCommand(t, spec)
	owner := &firstPasswordFactorUnavailableOwner{}
	for _, candidate := range []identity.Command{command, {}} {
		if err := RequireOAuthFirstPasswordFactors(t.Context(), kernel.Work{}, owner, candidate, record); err == nil {
			t.Fatal("unowned Work acquired known-empty factors from command shape")
		}
	}
	if err := RequireOAuthFirstPasswordFactors(nil, kernel.Work{}, owner, command, record); err == nil {
		t.Fatal("nil caller acquired factor authority")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := RequireOAuthFirstPasswordFactors(ctx, kernel.Work{}, owner, command, record); !errors.Is(err, context.Canceled) {
		t.Fatal("original cancellation was lost", err)
	}
	expired, stop := context.WithDeadline(t.Context(), time.Unix(1, 0))
	defer stop()
	if err := RequireOAuthFirstPasswordFactors(expired, kernel.Work{}, owner, command, record); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("original deadline was lost", err)
	}
}
