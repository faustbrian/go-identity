//go:build integration

package postgres

import (
	"bytes"
	"context"
	"net/http"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

type m38TransferGenerationSourceFixture struct {
	// SourceRequest.Credential owns the original unrevealed source cookie.
	SourceRequest session.GetRequest
	Source        session.GetResult
	// SourceStored is structural primary data, never authentication evidence.
	SourceStored  StoredSession
	SourceCSRF    session.CSRFToken
	SourceCSRFKey session.CSRFKey
	// Target.Cookie retains host-only attributes; Target.Token still owns its
	// original Reveal permission. No populated credential cookie is copied.
	Target          session.PreAuthIssueResult
	TargetCommand   session.PreAuthIssueCommand
	TargetBinding   session.PreAuthBinding
	TargetLookupKey session.DigestKey
}

func newM38TransferGenerationSourceFixture(
	t *testing.T,
	ctx context.Context,
	pool *database.Pool,
	execution IssueExecutorConfig,
	reader *session.SessionService,
	csrfKey session.CSRFKey,
	issue func(*testing.T) (session.GetRequest, session.GetResult, session.CSRFToken),
) m38TransferGenerationSourceFixture {
	t.Helper()
	input, source, csrf := issue(t)
	sourceSpec, err := source.Session.Bindings()
	if err != nil || !source.Authenticated || source.ValidateAt(execution.Clock.Now()) != nil || input.Credential.Kind() != session.CredentialCookie || input.TenantID != sourceSpec.TenantID || sourceSpec.Authentication.Kind != session.AuthenticationVerified || sourceSpec.Authentication.Proof.Method != "password" || sourceSpec.Authentication.Proof.Assurance != authentication.AssuranceSingleFactor {
		t.Fatal("source fixture requires the committed password cookie and native admission", err)
	}
	csrfBinding := session.CSRFBinding{TenantID: sourceSpec.TenantID, SessionID: sourceSpec.SessionID, SessionVersion: sourceSpec.Version}
	if err := source.Session.CSRFState().Check(csrfBinding, csrf, csrfKey); err != nil {
		t.Fatal("source fixture lost its issuance-owned synchronizer", err)
	}

	const targetOrigin = "https://transfer-target.test"
	targetKey, err := session.NewDigestKey(23, bytes.Repeat([]byte{23}, 32))
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_flow", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	coordinator := execution.Coordinator
	coordinator.FinalAuthentication = nil
	native, err := NewPreAuthIssueExecutor(pool, PreAuthIssueExecutorConfig{
		Repository: execution.Repository, Coordinator: coordinator,
		Authorization: execution.Authorization, Clock: execution.Clock,
		ActorID: "transfer-target-service", Action: session.SessionTransferConsumeAction,
		Origin: targetOrigin, Purpose: session.PreAuthSessionTransfer,
		PolicyID: execution.PolicyID, PolicyVersion: execution.PolicyVersion,
		AuditRetentionVersion: execution.AuditRetentionVersion,
	})
	if err != nil {
		t.Fatal("compose independent native target initiation", err)
	}
	issuer, err := session.NewPreAuthIssuer(native, session.PreAuthIssuerConfig{
		ActorID: "transfer-target-service", Action: session.SessionTransferConsumeAction,
		Origin: targetOrigin, Purpose: session.PreAuthSessionTransfer,
		PolicyID: execution.PolicyID, PolicyVersion: execution.PolicyVersion,
		Clock: execution.Clock, MaximumDuration: 2 * time.Second,
		FlowTTL: 2 * time.Minute, LookupKey: targetKey, TokenSize: 32, Cookie: cookie,
	})
	if err != nil {
		t.Fatal(err)
	}
	commandID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := issuer.Prepare(session.PreAuthPrepareInput{CommandID: commandID, TenantID: sourceSpec.TenantID, CorrelationID: "m38-transfer-target-fixture"})
	if err != nil {
		t.Fatal(err)
	}
	command, ok := prepared.Command()
	if !ok {
		t.Fatal("missing original target command")
	}
	target, err := issuer.Issue(ctx, prepared)
	if err != nil || target.CommitOutcome != identity.CommitOutcomeCommitted || target.Replayed || target.Flow != command.Record {
		t.Fatal("target must commit independently before generation preparation", err)
	}
	if target.Cookie.Name != "__Host-identity_flow" || target.Cookie.Domain != "" || target.Cookie.Path != "/" || target.Cookie.Value != "" || !target.Cookie.Secure || !target.Cookie.HttpOnly || target.Cookie.SameSite != http.SameSiteLaxMode || target.Cookie.MaxAge <= 0 {
		t.Fatal("committed target lost host-only cookie custody")
	}
	targetSpec, err := command.Record.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := ReadPreAuth(ctx, pool.Raw(), execution.Repository, sourceSpec.TenantID, targetSpec.Binding.ID)
	loadedSpec, bindingErr := loaded.Bindings()
	digest, digestErr := target.Token.PreAuthDigest(targetKey, targetSpec.Binding)
	if err != nil || bindingErr != nil || digestErr != nil || loadedSpec != targetSpec || digest != targetSpec.Cookie || loaded.Check(execution.Clock.Now(), targetSpec.Binding, digest) != nil {
		t.Fatal("independent target primary read lost original cookie commitment", err, bindingErr, digestErr)
	}

	// Obtain genuine fresh source evidence after target commitment; this is a
	// new primary read, not an extension of the earlier evidence's deadline.
	source, err = reader.Get(ctx, input)
	if err != nil || !source.Authenticated || source.ValidateAt(execution.Clock.Now()) != nil {
		t.Fatal("source ceased to be eligible while opening target", err)
	}
	nativeSource, err := NewRepository(pool, execution.Repository)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := nativeSource.Get(ctx, sourceSpec.TenantID, sourceSpec.SessionID)
	if err != nil || stored.Revoked || stored.FamilyRevoked || stored.CurrentFamilyVersion != sourceSpec.FamilyVersion {
		t.Fatal("source primary record or family is not active", err)
	}
	before, _, err := encodeRecord(source.Session)
	if err != nil {
		t.Fatal(err)
	}
	after, _, err := encodeRecord(stored.Session)
	if err != nil || !bytes.Equal(before, after) || stored.Session.CSRFState().Check(csrfBinding, csrf, csrfKey) != nil {
		t.Fatal("source primary projection lost original session or synchronizer", err)
	}
	return m38TransferGenerationSourceFixture{
		SourceRequest: input, Source: source, SourceStored: stored,
		SourceCSRF: csrf, SourceCSRFKey: csrfKey,
		Target: target, TargetCommand: command, TargetBinding: targetSpec.Binding,
		TargetLookupKey: targetKey,
	}
}
