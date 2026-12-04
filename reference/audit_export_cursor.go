package reference

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-identity/session"
)

var errInvalidAuditExportCursor = errors.New("reference: invalid audit export cursor")

const (
	auditExportCursorPrefix    = "aec1."
	auditExportCursorKeyDomain = "go-identity/reference/audit-export-cursor/key/v1"
)

// auditExportCursorScope binds an admitted traversal, not one output segment.
// The keyed export admission separately binds its budgets and transport proofs;
// changing those must not restart or prevent resuming the same snapshot.
// Neither this digest nor an authenticated cursor grants authorization.
func auditExportCursorScope(req AuditExportRequest, original session.SessionSpec, revision authorization.Revision) ([32]byte, error) {
	vector, err := original.Authority.Bindings()
	if err != nil {
		return [32]byte{}, err
	}
	encoded, err := json.Marshal(struct {
		Tenant, OriginalTenant, Investigator, Session, Family, Audience string
		SessionVersion, FamilyVersion                                   uint64
		Investigation, Format, Reason                                   string
		QueryDigest                                                     [32]byte
		Revision                                                        authorization.Revision
		Lookup                                                          session.TokenDigest
		Authority                                                       session.AuthoritySnapshotSpec
	}{
		Tenant: string(req.TenantID), OriginalTenant: string(original.TenantID), Investigator: string(original.UserID),
		Session: original.SessionID, Family: original.FamilyID, Audience: original.Audience,
		SessionVersion: original.Version, FamilyVersion: original.FamilyVersion,
		Investigation: string(req.InvestigationID), Format: string(req.Format), Reason: req.Reason,
		QueryDigest: req.QueryDigest, Revision: revision, Lookup: original.Lookup, Authority: vector,
	})
	if err != nil {
		return [32]byte{}, err
	}
	defer clear(encoded)
	digest := sha256.New()
	_, _ = digest.Write([]byte("identity.audit.export/cursor-scope/v1\x00"))
	_, _ = digest.Write(encoded)
	return [32]byte(digest.Sum(nil)), nil
}

// Export uses the existing persisted-snapshot frame and absolute five-minute
// cutoff, with a purpose-derived key so swapping list/export prefixes cannot
// turn either operation's continuation into the other's. Export segments must
// not renew the persisted snapshot lease owned by the list codec.
func sealAuditExportCursor(key, scope [32]byte, now, anchor time.Time, position auditListPosition) (string, error) {
	if key == ([32]byte{}) || scope == ([32]byte{}) {
		return "", errInvalidAuditExportCursor
	}
	token, err := sealAuditListCursor(auditExportCursorKey(key), scope, now, anchor, position)
	if err != nil {
		return "", errInvalidAuditExportCursor
	}
	return auditExportCursorPrefix + token[len(auditListCursorPrefix):], nil
}

func openAuditExportCursor(key, scope [32]byte, now time.Time, token string) (auditListPosition, time.Time, error) {
	if key == ([32]byte{}) || scope == ([32]byte{}) || len(token) > auditExportMaxCursor || !strings.HasPrefix(token, auditExportCursorPrefix) {
		return auditListPosition{}, time.Time{}, errInvalidAuditExportCursor
	}
	adapted := auditListCursorPrefix + token[len(auditExportCursorPrefix):]
	position, anchor, err := openAuditListCursor(auditExportCursorKey(key), scope, now, adapted)
	if err != nil {
		return auditListPosition{}, time.Time{}, errInvalidAuditExportCursor
	}
	return position, anchor, nil
}

func auditExportCursorKey(key [32]byte) [32]byte {
	derived := hmac.New(sha256.New, key[:])
	_, _ = derived.Write([]byte(auditExportCursorKeyDomain))
	return [32]byte(derived.Sum(nil))
}
