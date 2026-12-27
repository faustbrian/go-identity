package mfapostgres

import (
	"encoding/json"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5/pgtype"
)

// Match the existing native MFA metadata reader's complete-selection bound.
// Retained history may exceed it: one extra row then fails instead of truncating.
const privacyTOTPExportMaximumRows = 100

type privacyTOTPExportRow struct {
	referenceID, method, factorID string
	createdAt                     pgtype.Timestamptz
}

func readPrivacyTOTPExportAuthority(rows *kernel.WorkRows) (int32, error) {
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return 0, err
		}
		return 0, identity.UnavailableError{}
	}
	var version string
	var active int32
	if err := rows.Scan(&version, &active); err != nil {
		return 0, err
	}
	if rows.Next() {
		return 0, identity.UnavailableError{}
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if err := validatePrivacyTOTPExportAuthority(version, active); err != nil {
		return 0, err
	}
	return active, nil
}

func validatePrivacyTOTPExportAuthority(version string, active int32) error {
	parsed, err := strconv.ParseUint(version, 10, 64)
	if err != nil || parsed == 0 || strconv.FormatUint(parsed, 10) != version || active < 0 || active > 64 {
		return identity.UnavailableError{}
	}
	return nil
}

func readPrivacyTOTPExportRows(rows *kernel.WorkRows) ([]privacyTOTPExportRow, error) {
	defer rows.Close()
	var selected []privacyTOTPExportRow
	for rows.Next() {
		if len(selected) == privacyTOTPExportMaximumRows {
			return nil, identity.UnavailableError{}
		}
		var row privacyTOTPExportRow
		var created *time.Time
		// Work accepts only closed primitive destinations. SQL NULL remains
		// explicit; non-finite native timestamps cannot scan into time.Time.
		if err := rows.Scan(&row.referenceID, &row.method, &row.factorID, &created); err != nil {
			return nil, err
		}
		if created != nil {
			row.createdAt = pgtype.Timestamptz{Time: *created, Valid: true}
		}
		selected = append(selected, row)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return selected, nil
}

func encodePrivacyTOTPExport(rows []privacyTOTPExportRow) ([]byte, error) {
	if len(rows) > privacyTOTPExportMaximumRows {
		return nil, identity.UnavailableError{}
	}
	if len(rows) == 0 {
		return nil, nil
	}
	type portableTOTP struct {
		ID        string `json:"id"`
		Kind      string `json:"kind"`
		CreatedAt string `json:"created_at"`
	}
	projected := make([]portableTOTP, 0, len(rows))
	previousID := ""
	for _, row := range rows {
		// An OTP or security-key factor has a reference and no TOTP row: it is
		// another method's metadata, not missing TOTP data, so the TOTP export
		// skips it. A non-TOTP reference joined to a TOTP row still fails.
		if (row.method == "otp" || row.method == "security-key") && row.factorID == "" && !row.createdAt.Valid {
			if _, err := identity.ParseCommandID(row.referenceID); err != nil || row.referenceID <= previousID {
				return nil, identity.UnavailableError{}
			}
			previousID = row.referenceID
			continue
		}
		if _, err := identity.ParseCommandID(row.referenceID); err != nil || row.method != "totp" || row.factorID != row.referenceID || row.factorID <= previousID {
			return nil, identity.UnavailableError{}
		}
		at := row.createdAt.Time.UTC()
		if !row.createdAt.Valid || row.createdAt.InfinityModifier != pgtype.Finite || at.IsZero() || at.Year() < 1 || at.Year() > 9999 {
			return nil, identity.UnavailableError{}
		}
		projected = append(projected, portableTOTP{ID: row.factorID, Kind: "totp", CreatedAt: at.Format(time.RFC3339Nano)})
		previousID = row.factorID
	}
	if len(projected) == 0 {
		// Only other methods' references: the user has no TOTP data.
		return nil, nil
	}
	content, err := json.Marshal(projected)
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return content, nil
}
