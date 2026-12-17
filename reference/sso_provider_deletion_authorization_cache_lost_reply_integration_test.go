//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"sync/atomic"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	ssopg "github.com/faustbrian/go-sso/postgres"
	native "github.com/valkey-io/valkey-go"
)

func TestReferencePostgresSSOProviderDeletionAuthorizationCacheLostReply(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true,
		ssoProviderDeletionHTTPS: true, ssoProviderDeletionOrganization: true,
		ssoProviderDeletionAuthorization: true, ssoProviderDeletionAuthorizationCache: true,
		ssoProviderDeletionAuthorizationCacheLostReply: true})
}

// Only transport delivery is faulted. The configured native projection still
// sends its real Advance to the actual TLS Valkey and receives a successful
// result; the hook then models loss of that reply to the owner. It does not
// replace the projection, primary repository, authorization or proof signer.
type referenceAuthorizationCacheLostReplyClient struct {
	native.Client
	floorKey string
	armed    atomic.Bool
	executed atomic.Bool
	lost     atomic.Bool
}

func newReferenceAuthorizationCacheLostReplyClient(t *testing.T, client native.Client,
	selection reference.OrganizationRoleProjectionConfiguration,
) *referenceAuthorizationCacheLostReplyClient {
	t.Helper()
	frame, err := json.Marshal([]string{"reference.organization.role-projection.v1", selection.DeploymentID,
		string(selection.TenantID), string(selection.OrganizationID), "organization.effective-role.direct-provider.v1"})
	if err != nil {
		t.Fatal(err)
	}
	scope := sha256.Sum256(frame)
	return &referenceAuthorizationCacheLostReplyClient{Client: client,
		floorKey: "authorization:scoped-epoch:v1:{" + hex.EncodeToString(scope[:]) + "}:floor"}
}

func (c *referenceAuthorizationCacheLostReplyClient) Do(ctx context.Context, command native.Completed) native.ValkeyResult {
	// Commands are recycled by Do. Inspect the exact one-key EVAL target before
	// delegation and retain no command buffer, script, key arguments or payload.
	parts := command.Commands()
	advance := len(parts) == 5 && parts[0] == "EVAL" && parts[2] == "1" && parts[3] == c.floorKey
	loseReply := advance && c.armed.CompareAndSwap(true, false)
	result := c.Client.Do(ctx, command)
	if loseReply && result.Error() == nil {
		c.executed.Store(true)
		c.lost.Store(true)
		return native.NewErrorResult(io.ErrUnexpectedEOF)
	}
	return result
}

// A lost external result is not a committed or unknown durable command. Native
// SSO advances Valkey before opening its Work, so this exact failure must leave
// the cache row and original cascade unchanged and return no receipt/command.
func proveReferenceAuthorizationCacheLostReply(t *testing.T, ctx context.Context, f liveStores,
	scope reference.SSOProviderDeletionAuthorizationScope, client *referenceAuthorizationCacheLostReplyClient,
	warm referenceAuthorizationCacheWarmView,
	apply func() (ssopg.ProviderDeletionAuthorizationCacheApplicationResult, error),
) {
	t.Helper()
	raw, err := base64.RawURLEncoding.Strict().DecodeString(string(scope.CascadeID))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(raw)
	cacheState := func() string {
		t.Helper()
		var state string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT to_jsonb(u)::text FROM sso_providers.provider_deletion_consumers u
 WHERE cascade_id=$1 AND generation=$2 AND consumer_id='authorization/valkey'`, raw, scope.Generation).Scan(&state); err != nil {
			t.Fatal("observe the exact original native cache-consumer row", err)
		}
		return state
	}
	beforeCache, beforeOwners := cacheState(), referenceAuthorizationCachePreserved(t, ctx, f)
	if payload, hit, err := warm.projection.Read(ctx, warm.entry, warm.epoch); err != nil || !hit || !bytes.Equal(payload, warm.wire) {
		t.Fatal("reply-loss fixture requires the original actual warm projection before Advance", err)
	}
	client.armed.Store(true)
	failed, err := apply()
	if err == nil || !client.executed.Load() || !client.lost.Load() || client.armed.Load() ||
		failed.Acknowledgement.Valid() || failed.Command.Outcome == identity.CommitOutcomeCommitted || failed.Command.Binding.CommandID != "" {
		t.Fatal("actual Valkey reply loss disclosed a cache receipt or fabricated a durable command", err)
	}
	if cacheState() != beforeCache || referenceAuthorizationCachePreserved(t, ctx, f) != beforeOwners {
		t.Fatal("unknown external cache result changed the original pending consumer or primary owner history")
	}
	var pending bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT state='pending' AND applied_command_id IS NULL AND applied_at IS NULL
  AND authorization_cache_acknowledgement IS NULL
  FROM sso_providers.provider_deletion_consumers WHERE cascade_id=$1 AND generation=$2 AND consumer_id='authorization/valkey')
 AND (SELECT state='pending' FROM sso_providers.provider_deletion_cascades WHERE cascade_id=$1 AND generation=$2)
 AND NOT EXISTS(SELECT 1 FROM public.outbox_messages WHERE topic='enterprise_provider.deleted.v1')`, raw, scope.Generation).Scan(&pending); err != nil || !pending {
		t.Fatal("unknown external cache result was not visibly pending under the original admitted deletion", err)
	}
	// Confirm the external effect actually happened despite withholding its
	// reply. This rules out a fake failing cache or a failure before dispatch.
	if payload, hit, err := warm.projection.Read(ctx, warm.entry, warm.epoch); err != nil || hit || payload != nil {
		t.Fatal("lost-reply fixture did not actually advance the selected real Valkey floor", err)
	}
}
