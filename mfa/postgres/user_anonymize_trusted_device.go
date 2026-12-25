package mfapostgres

import (
	"context"
	"fmt"
	"math"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeTrustedDevicePage selects 1..64 retained native device payloads.
// Start with an empty After. Advance from NextAfter only after known commit;
// the cursor is trusted dispatch state, not evidence that preceding rows ran.
type UserAnonymizeTrustedDevicePage struct {
	After mfa.TrustedDeviceID
	Limit uint16
}

// Format prevents diagnostics from exposing correlated device cursors.
func (UserAnonymizeTrustedDevicePage) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.UserAnonymizeTrustedDevicePage(redacted)"))
}

// UserAnonymizeTrustedDevicePageResult is provisional until caller commit.
// Held has no progress. More=false ends this payload traversal only, not the
// account cascade or whole MFA cleanup. Empty/repeated pages return zero.
type UserAnonymizeTrustedDevicePageResult struct {
	NextAfter  mfa.TrustedDeviceID
	Held, More bool
	Erased     uint16
}

// Format prevents diagnostics from exposing correlated device cursors.
func (UserAnonymizeTrustedDevicePageResult) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.UserAnonymizeTrustedDevicePageResult(redacted)"))
}

// EraseUserAnonymizeTrustedDevicePage borrows a primary transaction and fences
// the exact committed pending anonymization, frozen identity/mfa contract and
// current hold before reading credentials. It disposes only device digest,
// continuation scope digest, session digest and session authority JSON. Active
// devices become generically revoked at their exact next version; existing
// revoked versions and original explicit revocation attribution are retained.
// No explicit revoke command, authority, acknowledgement or membership effect
// is created. Unknown original custody fails closed rather than disappearing.
//
// Install all UserAnonymizeTrustedDeviceMigrationSource stages before selecting
// this owner. Native issuance and optional installed revocation history are
// supported independently. The caller supplies a finite context, owns cursor
// persistence, commit/rollback and must roll back on every error. Retry an
// uncertain commit from the last confirmed cursor; counts need not repeat.
// This function owns no pool, transaction, scheduler or authentication route.
func EraseUserAnonymizeTrustedDevicePage(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection kernel.UserAnonymizeConsumerSelection, page UserAnonymizeTrustedDevicePage) (UserAnonymizeTrustedDevicePageResult, error) {
	var zero UserAnonymizeTrustedDevicePageResult
	invalid := identity.InvalidInputError{Field: "user_anonymize_trusted_device_page"}
	if ctx == nil || selection.ID != "identity/mfa" || page.Limit < 1 || page.Limit > 64 {
		return zero, invalid
	}
	if err := identity.CallerCause(ctx); err != nil {
		return zero, err
	}
	if _, ok := ctx.Deadline(); !ok {
		return zero, invalid
	}
	if page.After != "" {
		if _, err := identity.ParseCommandID(string(page.After)); err != nil {
			return zero, invalid
		}
	}
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	admission, err := kernel.LockUserAnonymizeConsumerAdmission(bounded, tx, scope, selection)
	if err != nil {
		return zero, err
	}
	if admission.Held {
		return UserAnonymizeTrustedDevicePageResult{Held: true}, nil
	}
	return eraseUserAnonymizeTrustedDevices(bounded, tx, scope, page)
}

func eraseUserAnonymizeTrustedDevices(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, page UserAnonymizeTrustedDevicePage) (UserAnonymizeTrustedDevicePageResult, error) {
	var zero UserAnonymizeTrustedDevicePageResult
	var ready bool
	if err := tx.QueryRow(ctx, userAnonymizeTrustedDeviceReadySQL).Scan(&ready); err != nil {
		return zero, err
	}
	if !ready {
		return zero, identity.UnavailableError{}
	}
	rows, err := tx.Query(ctx, userAnonymizeTrustedDevicePageSQL,
		string(scope.TenantID), string(scope.UserID), string(page.After), int32(page.Limit)+1)
	if err != nil {
		return zero, err
	}
	selected, err := readUserAnonymizeTrustedDevicePage(rows, page)
	if err != nil {
		return zero, err
	}
	result := UserAnonymizeTrustedDevicePageResult{More: len(selected) > int(page.Limit)}
	if result.More {
		selected = selected[:page.Limit]
	}
	for _, device := range selected {
		tag, err := tx.Exec(ctx, userAnonymizeTrustedDeviceEraseSQL,
			string(scope.TenantID), string(scope.UserID), string(device), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10))
		if err != nil {
			return zero, err
		}
		if tag.RowsAffected() != 1 {
			return zero, identity.ConflictError{}
		}
		result.Erased++
		result.NextAfter = device
	}
	if err := identity.CallerCause(ctx); err != nil {
		return zero, err
	}
	return result, nil
}

func readUserAnonymizeTrustedDevicePage(rows pgx.Rows, page UserAnonymizeTrustedDevicePage) ([]mfa.TrustedDeviceID, error) {
	defer rows.Close()
	selected := make([]mfa.TrustedDeviceID, 0, int(page.Limit)+1)
	after := string(page.After)
	for rows.Next() {
		var device, state, storedVersion string
		var materialValid, committed bool
		if err := rows.Scan(&device, &state, &storedVersion, &materialValid, &committed); err != nil {
			return nil, err
		}
		version, err := strconv.ParseUint(storedVersion, 10, 64)
		if err != nil || version == 0 || strconv.FormatUint(version, 10) != storedVersion ||
			!materialValid || !committed || device <= after || len(selected) == int(page.Limit)+1 ||
			(state != "active" && state != "revoked") {
			return nil, identity.UnavailableError{}
		}
		if _, err := identity.ParseCommandID(device); err != nil {
			return nil, identity.UnavailableError{}
		}
		if state == "active" && version == math.MaxUint64 {
			return nil, identity.ForbiddenError{}
		}
		selected = append(selected, mfa.TrustedDeviceID(device))
		after = device
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return selected, nil
}

const userAnonymizeTrustedDeviceReadySQL = `SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_index
 WHERE indexrelid=pg_catalog.to_regclass('identity_mfa.mfa_trusted_device_payload_by_user')
 AND indrelid=pg_catalog.to_regclass('identity_mfa.trusted_devices') AND indisvalid AND indisready)`

// Select custody before checking it. An inner journal join or material filter
// would silently hide unknown originals. Full lower/upper prefix bounds keep
// dense, sparse and exhausted pages on the same bounded partial-index path.
const userAnonymizeTrustedDevicePageSQL = `WITH selected AS MATERIALIZED (
 SELECT d.* FROM identity_mfa.trusted_devices d
 WHERE d.tenant_id=$1 AND d.user_id=$2 AND d.payload_erased_generation IS NULL
 AND (d.tenant_id,d.user_id,d.device_id)>($1::text COLLATE "C",$2::text COLLATE "C",$3::text COLLATE "C")
 AND (d.tenant_id,d.user_id)<=($1::text COLLATE "C",$2::text COLLATE "C")
 ORDER BY d.tenant_id,d.user_id,d.device_id LIMIT $4::integer FOR UPDATE OF d
)
 SELECT d.device_id,d.state,d.version::text,
 COALESCE(octet_length(d.digest)=32 AND d.digest<>decode(repeat('00',32),'hex')
 AND octet_length(d.continuation_scope_digest)=32 AND octet_length(d.session_digest)=32
 AND jsonb_typeof(d.session_authority)='object' AND octet_length(d.session_authority::text)<=8192,false),
 COALESCE(journal.committed,false)
 FROM selected d LEFT JOIN LATERAL (
 SELECT true committed FROM identity.commands c
 JOIN identity.identity_command_id_claims k ON (k.tenant_id,k.purpose,k.command_id)=(c.tenant_id,c.purpose,c.command_id)
 WHERE (c.tenant_id,c.purpose,c.command_id)=(d.tenant_id,d.issuing_purpose,d.issuing_command_id)
 AND c.state='committed' AND NOT k.retired
 AND d.issuing_purpose IN('identity.mfa.totp-verify','identity.mfa.trusted-device-use') LIMIT 1
 ) journal ON true
 ORDER BY d.tenant_id,d.user_id,d.device_id`

// Do not fabricate explicit revoke attribution. State-only ordinary revoke
// consumers must not select disposed former-active devices; already-revoked
// versions must remain exact for original command recovery.
const userAnonymizeTrustedDeviceEraseSQL = `UPDATE identity_mfa.trusted_devices
 SET state='revoked',version=CASE WHEN state='active' THEN version+1 ELSE version END,
 digest=NULL,continuation_scope_digest=NULL,session_digest=NULL,session_authority=NULL,
 payload_erased_cascade_id=$4,payload_erased_generation=$5::text::numeric
 WHERE tenant_id=$1 AND user_id=$2 AND device_id=$3 AND payload_erased_generation IS NULL`
