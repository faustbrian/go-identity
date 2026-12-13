//go:build integration

package passwordpostgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-identifier/v2"
	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// The documented envelope provider boundary pauses the native output seal,
// after admission and artifact generation but before any output is retained.
type resetOutputRetentionBarrier struct {
	envelope.KeyProvider
	once    sync.Once
	reached chan envelope.Context
	resume  chan struct{}
}

func (p *resetOutputRetentionBarrier) GenerateDataKey(ctx context.Context, reference string, aad envelope.Context) (envelope.DataKey, error) {
	if aad.Values()["profile"] == "identity-password-reset-request-output-v1" {
		p.once.Do(func() {
			p.reached <- aad
			select {
			case <-p.resume:
			case <-ctx.Done():
			}
		})
	}
	if err := ctx.Err(); err != nil {
		return envelope.DataKey{}, err
	}
	return p.KeyProvider.GenerateDataKey(ctx, reference, aad)
}

func testAnonymousEmailResetSuspensionBeforeOutputRetention(t *testing.T, parent context.Context, previous *ResetService, keys *keyring.Provider, canonical string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	service, err := NewResetService(previous.pool, previous.config(), keys)
	if err != nil {
		t.Fatal("compose anonymous email reset suspension witness", err)
	}
	barrier := &resetOutputRetentionBarrier{KeyProvider: keys, reached: make(chan envelope.Context, 1), resume: make(chan struct{})}
	service.crypto, err = envelope.NewService(barrier)
	if err != nil {
		t.Fatal("compose output-retention boundary", err)
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewIdempotencyKey([]byte("synthetic-anonymous-email-reset-suspension"))
	if err != nil {
		t.Fatal(err)
	}
	caller := authorization.DecisionContext{PolicyRevision: 3, CorrelationID: string(id), Request: authorization.Request{Tenant: signinTestTenant, Action: "identity.password.reset-request", Subject: authorization.Subject{ID: signinTestActor, Kind: authorization.SubjectServiceAccount}, Resource: authorization.Resource{Type: "identity.request-admission", ID: "identity.password.reset-request"}}}
	request := password.ResetRequestRequest{TenantID: signinTestTenant, CommandID: id, Identifier: identifier.Input(canonical), CallbackURL: "https://identity.test/reset", IdempotencyKey: key, Caller: caller, Origin: "https://identity.test", Network: "192.0.2.1", Device: "synthetic-device"}
	var user, version, authority string
	if err := service.pool.Raw().QueryRow(ctx, `SELECT u.user_id,u.version::text,u.authority_version::text FROM identity.users u JOIN identity.identifiers i USING(tenant_id,user_id) WHERE u.tenant_id=$1 AND i.canonical_value=$2 AND u.status='active'`, signinTestTenant, canonical).Scan(&user, &version, &authority); err != nil {
		t.Fatal("select active synthetic reset recipient", err)
	}
	defer func() {
		if _, err := service.pool.Raw().Exec(parent, `UPDATE identity.users SET status='active',version=$3::numeric,authority_version=$4::numeric WHERE tenant_id=$1 AND user_id=$2`, signinTestTenant, user, version, authority); err != nil {
			t.Error("restore synthetic recipient for the enclosing fixture", err)
		}
	}()
	type observation struct {
		result password.ResetRequestResult
		err    error
	}
	finished := make(chan observation, 1)
	var resume sync.Once
	release := func() { resume.Do(func() { close(barrier.resume) }) }
	observed := false
	defer func() {
		release()
		cancel()
		if !observed {
			select {
			case <-finished:
			case <-time.After(3 * time.Second):
				t.Error("anonymous reset did not stop with its context")
			}
		}
	}()
	go func() {
		result, err := service.ResetRequest(ctx, request)
		finished <- observation{result, err}
	}()
	var aad envelope.Context
	select {
	case aad = <-barrier.reached:
	case first := <-finished:
		observed = true
		t.Fatal("reset returned before native output retention boundary", first.err)
	case <-ctx.Done():
		t.Fatal("reset never reached native output retention boundary", ctx.Err())
	}
	pending, _ := service.ResetRequest(ctx, request)
	if pending.Validate() != nil || pending.CommandID == "" || pending.Accepted || pending.Outcome != identity.CommitOutcomeInProgress {
		t.Fatal("keyed retry did not retain the paused reset command")
	}
	query := identity.RecoveryQuery{TenantID: request.TenantID, CommandID: pending.CommandID, AnonymousFlowID: string(id), ActorID: signinTestActor, ActorKind: authorization.SubjectServiceAccount, OperationID: "identity.password.reset-request"}
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(pending.CommandID))
	if err != nil {
		t.Fatal("decode original pending reset command", err)
	}
	var preparationStarted, retained bool
	if err := service.pool.Raw().QueryRow(ctx, `SELECT preparation_started_generation=generation,preparation_ciphertext IS NOT NULL FROM identity.commands WHERE tenant_id=$1 AND command_id=$2 AND purpose='identity.password.reset-request' AND state='pending'`, signinTestTenant, command).Scan(&preparationStarted, &retained); err != nil || !preparationStarted || retained {
		t.Fatal("barrier did not follow anonymous admission before output retention", err)
	}
	suspended, err := service.pool.Raw().Exec(ctx, `UPDATE identity.users SET status='suspended',version=version+1,authority_version=authority_version+1 WHERE tenant_id=$1 AND user_id=$2 AND status='active' AND version=$3::numeric AND authority_version=$4::numeric`, signinTestTenant, user, version, authority)
	if err != nil || suspended.RowsAffected() != 1 {
		t.Fatal("commit concurrent administrative suspension", err)
	}
	release()
	var first observation
	select {
	case first = <-finished:
		observed = true
	case <-ctx.Done():
		t.Fatal("reset did not finish after concurrent suspension", ctx.Err())
	}
	if first.err != nil || first.result.Validate() != nil || !first.result.Accepted || first.result.Outcome != identity.CommitOutcomeCommitted || string(first.result.CommandID) != base64.RawURLEncoding.EncodeToString(command) {
		t.Fatal("concurrent suspension enumerated the anonymous reset recipient", first.err)
	}
	var ciphertext []byte
	var generation string
	if err := service.pool.Raw().QueryRow(ctx, `SELECT preparation_ciphertext,preparation_ciphertext_generation::text FROM identity.commands WHERE command_id=$1`, command).Scan(&ciphertext, &generation); err != nil || len(ciphertext) == 0 || generation != "1" {
		t.Fatal("accepted reset did not retain its original generation", err)
	}
	defer clear(ciphertext)
	sealed, err := envelope.ParseEnvelope(ciphertext)
	if err != nil {
		t.Fatal("parse retained reset output", err)
	}
	plain, err := service.crypto.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	defer clear(plain)
	if err != nil {
		t.Fatal("authenticate retained reset output with fixture keys", err)
	}
	var output resetStoredRequestOutput
	if err := json.Unmarshal(plain, &output); err != nil {
		t.Fatal("decode retained reset output", err)
	}
	wantRecipient := resetStoredRecipient{Query: output.Recipient.Query, Suppressed: true}
	if output.Recipient.Query.CanonicalValue != canonical || !reflect.DeepEqual(output.Recipient, wantRecipient) || output.Credential != (resetStoredCredential{}) || output.Enabled || output.Origin != (resetRecipientOrigin{}) || !reflect.DeepEqual(output.Issuance, resetStoredRequestIssuance{}) || len(output.IssuanceWire) != 0 || len(output.DeliveryWire) != 0 || output.Captcha != nil {
		t.Fatal("suspended anonymous reset retained a subject, credential, grant or delivery artifact")
	}
	digest := sha256.Sum256(ciphertext)
	assertEffects := func() {
		t.Helper()
		var grants, deliveries int
		var retained []byte
		if err := service.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM capability_identity_one_use WHERE origin_command_id=$2),(SELECT count(*) FROM identity.delivery_intents WHERE command_id=$1),(SELECT preparation_ciphertext FROM identity.commands WHERE command_id=$1)`, command, string(first.result.CommandID)).Scan(&grants, &deliveries, &retained); err != nil {
			t.Fatal("inspect suppressed reset effects", err)
		}
		defer clear(retained)
		if grants != 0 || deliveries != 0 || sha256.Sum256(retained) != digest {
			t.Fatal("suspended reset issued, delivered or replaced its neutral retained output")
		}
	}
	assertEffects()
	restarted, err := NewResetService(service.pool, service.config(), keys)
	if err != nil {
		t.Fatal("reconstruct neutral anonymous reset service", err)
	}
	for range 2 {
		retry := request
		retry.Caller = request.Caller.Clone()
		correlation, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		retry.Caller.CorrelationID = string(correlation)
		if again, err := restarted.ResetRequest(ctx, retry); err != nil || again != first.result {
			t.Fatal("suppressed anonymous reset retry changed its accepted receipt", err)
		}
		if recovered, err := restarted.RecoverResetRequest(ctx, query, retry.Caller); err != nil || recovered != first.result {
			t.Fatal("suppressed anonymous reset recovery changed its accepted receipt", err)
		}
		assertEffects()
	}
}
