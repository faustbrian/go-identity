package mfapostgres

import (
	"encoding/json"
	"sort"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5/pgtype"
)

type privacyMFADeviceExportRow struct {
	id       string
	issuedAt pgtype.Timestamptz
	matched  bool
}

type portableMFADeviceExportRow struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"`
	CreatedAt string `json:"created_at"`
}

func readPrivacyMFADevicesExportRows(rows *kernel.WorkRows) ([]privacyMFADeviceExportRow, error) {
	defer rows.Close()
	var selected []privacyMFADeviceExportRow
	for rows.Next() {
		if len(selected) == privacyTOTPExportMaximumRows {
			return nil, identity.UnavailableError{}
		}
		var row privacyMFADeviceExportRow
		var issued *time.Time
		if err := rows.Scan(&row.id, &issued, &row.matched); err != nil {
			return nil, err
		}
		if issued != nil {
			row.issuedAt = pgtype.Timestamptz{Time: *issued, Valid: true}
		}
		selected = append(selected, row)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return selected, nil
}

func encodePrivacyMFADevicesExport(factors []privacyTOTPExportRow, devices []privacyMFADeviceExportRow) ([]byte, error) {
	if len(factors) > privacyTOTPExportMaximumRows || len(devices) > privacyTOTPExportMaximumRows || len(factors) > privacyTOTPExportMaximumRows-len(devices) {
		return nil, identity.UnavailableError{}
	}
	// Retain the TOTP-only profile's exact matching, kind, timestamp and C-order
	// checks. Decode its bounded nonsecret metadata, not factor authority/data.
	totp, err := encodePrivacyTOTPExport(factors)
	if err != nil {
		return nil, err
	}
	var projected []portableMFADeviceExportRow
	if len(totp) != 0 && json.Unmarshal(totp, &projected) != nil {
		return nil, identity.UnavailableError{}
	}
	previous := ""
	for _, row := range devices {
		if _, err := identity.ParseCommandID(row.id); err != nil || row.id <= previous || !row.matched {
			return nil, identity.UnavailableError{}
		}
		at := row.issuedAt.Time.UTC()
		if !row.issuedAt.Valid || row.issuedAt.InfinityModifier != pgtype.Finite || at.IsZero() || at.Year() < 1 || at.Year() > 9999 {
			return nil, identity.UnavailableError{}
		}
		projected = append(projected, portableMFADeviceExportRow{ID: row.id, Kind: "trusted-device", CreatedAt: at.Format(time.RFC3339Nano)})
		previous = row.id
	}
	if len(projected) == 0 {
		return nil, nil
	}
	// Native tables each ensure their own IDs, not uniqueness across tables.
	// One owner has one portable ID order; a collision is not two devices.
	sort.Slice(projected, func(i, j int) bool { return projected[i].ID < projected[j].ID })
	for i := 1; i < len(projected); i++ {
		if projected[i-1].ID == projected[i].ID {
			return nil, identity.UnavailableError{}
		}
	}
	content, err := json.Marshal(projected)
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return content, nil
}
