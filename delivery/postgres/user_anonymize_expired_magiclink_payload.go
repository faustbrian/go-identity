package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeExpiredMagicLinkPayloadResult reports one committed window of
// original magic-link origins. Unclassified counts due historical messages
// whose original existing/prospective recipient class remains ambiguous; these
// messages are retained. More describes remaining origins, not due messages,
// and neither its absence nor an empty window acknowledges the consumer.
type UserAnonymizeExpiredMagicLinkPayloadResult struct {
	Erased, Unclassified int
	NextAfter            identity.CommandID
	More, Held           bool
}

// EraseExpiredUncertainMagicLink erases expired submitted or outcome-unknown
// magic-link message custody originally issued for the exact admitted existing
// account. Install Capability's optional magic-link origin index and native
// delivery state/protected audit schemas first. No additional expiry index is
// needed. Pass an empty after to begin and NextAfter when More is true; limit
// bounds each window to 1..16 origins. A hold leaves the window unchanged.
// Prospective and ambiguous historical recipients are not erased; proven
// historical sign-in-only recipients qualify as existing. Unexpired messages,
// original requests/grants, provider outcomes, lease generations and encrypted
// reconciliation cursors remain intact. No provider is contacted or consumer
// acknowledged. On error, retry the same scope and cursor.
func (s *UserAnonymizePayloadCleaner) EraseExpiredUncertainMagicLink(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, after identity.CommandID, limit int) (UserAnonymizeExpiredMagicLinkPayloadResult, error) {
	page, err := s.eraseMagicLinkPayloadWindow(ctx, scope, after, limit, s.lockedExpiredMagicLinkPayload, s.eraseExpiredPayload)
	return UserAnonymizeExpiredMagicLinkPayloadResult(page), err
}

// The retained Capability origin selects the original command and effect zero;
// the shared decoder authenticates its anonymous namespace. The native frozen
// recipient verifier then proves whether that origin belongs to this account.
const expiredMagicLinkPayloadCandidateSQL = `SELECT binding_aad,envelope_key_id,ciphertext
 FROM identity.delivery_intents
 WHERE deployment=$1 AND tenant_id=$2 AND effect_id=$3 AND command_id=$4
 AND command_purpose='identity.magic-link.request' AND effect_index=0
 AND state IN ('submitted','outcome-unknown') AND expires_at<=statement_timestamp()
 AND ciphertext IS NOT NULL AND envelope_key_id IS NOT NULL
 FOR UPDATE`

func (s *UserAnonymizePayloadCleaner) lockedExpiredMagicLinkPayload(ctx context.Context, tx pgx.Tx, tenant identity.TenantID, original identity.CommandID) (payloadBinding, bool, error) {
	return s.lockedOriginalMagicLinkPayload(ctx, tx, tenant, original, expiredMagicLinkPayloadCandidateSQL)
}
