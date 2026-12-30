package postgres

import (
	"strings"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// EmailDeliveryHistoryOption configures the combined email history export.
type EmailDeliveryHistoryOption func(*privacyEmailDeliveryExportContributor) error

// WithOTPDeliveryOrigins binds pre-auth OTP sends to the user through the
// OTP store's user_anonymize_delivery_origins in schema, the immutable record
// native Send writes from the genuinely resolved recipient. Install the OTP
// store's UserAnonymizeDeliveryOriginsMigrationSource and then its
// UserAnonymizeDeliveryOriginsMFALoginMigrationSource, which admits the
// pre-auth MFA login OTP; readiness requires the table with that swap
// finished. Sends made before it was installed, or without a resolved
// recipient, carry no origin and are not exported.
func WithOTPDeliveryOrigins(schema string) EmailDeliveryHistoryOption {
	return func(p *privacyEmailDeliveryExportContributor) error {
		if p.otp != nil || !queryScopeText(schema) || len(schema) > 63 || strings.ContainsRune(schema, 0) {
			return identity.InvalidInputError{Field: "otp_delivery_origins_schema"}
		}
		table := pgx.Identifier{schema, "user_anonymize_delivery_origins"}.Sanitize()
		join := ` JOIN identity.delivery_intents i ON i.deployment=$1 AND i.tenant_id=o.tenant_id AND i.effect_id=o.effect_id
 AND i.command_id=o.command_id AND i.command_purpose=o.command_purpose AND i.effect_index=0 AND NOT i.no_op
 AND i.subject_id<>$3 AND (i.purpose,i.command_purpose) IN (` + emailDeliveryMetadataOTPOriginPairs + `)`
		p.otp = &emailDeliveryOTPOrigins{
			table: table,
			pageSQL: `SELECT o.command_id FROM ` + table + ` o WHERE o.tenant_id=$1 AND o.user_id=$2 AND o.command_id>$3
 ORDER BY o.command_id LIMIT $4 FOR SHARE`,
			intentsSQL: `WITH candidates AS MATERIALIZED (SELECT i.effect_id FROM ` + table + ` o` + join + `
 WHERE o.tenant_id=$2 AND o.user_id=$3 AND o.command_id>=$4 AND o.command_id<=$5) ` + emailDeliveryMetadataIntentColumnsSQL,
			countSQL: emailDeliveryMetadataCountSQL + `
 +(SELECT count(*) FROM ` + table + ` o` + join + ` WHERE o.tenant_id=$2 AND o.user_id=$3)`,
		}
		return nil
	}
}

// emailDeliveryOTPOrigins holds the statements for one validated OTP schema.
// Its intents exclude any whose subject is the user, which the direct read
// already selects, so the snapshot count never counts one twice.
type emailDeliveryOTPOrigins struct {
	table, pageSQL, intentsSQL, countSQL string
}

// The OTP store's delivery origins carry a command purpose check that its
// MFA login widening swaps: the original identity.otp.send-only check is
// replaced, through the temporary name, by the canonical widened one. The
// email export's readiness here and the OTP store's own readiness both read
// these names, so a rename cannot drift between them.
const (
	OTPDeliveryOriginPurposeCheck          = "otp_delivery_origin_purpose"
	OTPDeliveryOriginOriginalPurposeCheck  = "user_anonymize_delivery_origins_command_purpose_check"
	OTPDeliveryOriginTemporaryPurposeCheck = "otp_delivery_origin_purpose_next"
)

// emailDeliveryOTPOriginsReadySQL reports, for the quoted origins table in
// $1, whether it exists with the OTP store's MFA login swap finished: the
// validated canonical check ($2) is present and neither the original ($3)
// nor the temporary ($4) check remains.
const emailDeliveryOTPOriginsReadySQL = `SELECT pg_catalog.to_regclass($1) IS NOT NULL
 AND EXISTS(SELECT 1 FROM pg_catalog.pg_constraint c WHERE c.conrelid=pg_catalog.to_regclass($1) AND c.contype='c'
  AND c.conname=$2 AND c.convalidated)
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_constraint c WHERE c.conrelid=pg_catalog.to_regclass($1)
  AND c.conname IN($3,$4))`
