package postgres

import (
	"encoding/json"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// V1 stages a complete bounded partition, never a silently truncated export.
// Readers must select max+1 rows so overflow remains distinguishable from data.
const privacySessionExportMaxRows = 255

type privacySessionExportRow struct {
	id, issuedAt, expiresAt, lastActivityAt string
}

func encodePrivacySessionExportRows(rows []privacySessionExportRow) ([]byte, error) {
	if len(rows) > privacySessionExportMaxRows {
		return nil, ErrInvalidRecord
	}
	if len(rows) == 0 {
		return nil, nil
	}

	type portableRow struct {
		ID         string `json:"id"`
		CreatedAt  string `json:"created_at"`
		ExpiresAt  string `json:"expires_at"`
		LastSeenAt string `json:"last_seen_at"`
	}
	projected := make([]portableRow, 0, len(rows))
	previousID := ""
	for _, row := range rows {
		if _, err := identity.ParseIdentifierID(row.id); err != nil || row.id <= previousID {
			return nil, ErrInvalidRecord
		}
		issuedAt, ok := parsePrivacySessionExportTime(row.issuedAt, time.RFC3339Nano)
		if !ok {
			return nil, ErrInvalidRecord
		}
		expiresAt, ok := parsePrivacySessionExportTime(row.expiresAt, storedTimeLayout)
		if !ok {
			return nil, ErrInvalidRecord
		}
		lastActivityAt, ok := parsePrivacySessionExportTime(row.lastActivityAt, time.RFC3339Nano)
		if !ok {
			return nil, ErrInvalidRecord
		}
		// encodeRecord evaluates lifetime at the recorded last activity. Equality
		// with expiry is invalid there; historical expiry does not remove a row.
		if lastActivityAt.Before(issuedAt) || !lastActivityAt.Before(expiresAt) {
			return nil, ErrInvalidRecord
		}
		projected = append(projected, portableRow{
			ID:         row.id,
			CreatedAt:  issuedAt.UTC().Format(time.RFC3339Nano),
			ExpiresAt:  expiresAt.UTC().Format(time.RFC3339Nano),
			LastSeenAt: lastActivityAt.UTC().Format(time.RFC3339Nano),
		})
		previousID = row.id
	}
	encoded, err := json.Marshal(projected)
	if err != nil {
		return nil, ErrInvalidRecord
	}
	return encoded, nil
}

func parsePrivacySessionExportTime(value, layout string) (time.Time, bool) {
	if len(value) == 0 || len(value) > len(storedTimeLayout) {
		return time.Time{}, false
	}
	at, err := time.Parse(layout, value)
	if err != nil || at.IsZero() || at.UTC().Year() < 1 || at.UTC().Format(layout) != value {
		return time.Time{}, false
	}
	return at, true
}
