package postgres

import (
	"context"
	"math"

	"github.com/faustbrian/go-identity/delivery"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizePayloadMigrationSource installs the original-account projection
// and its bounded cleanup access path after the existing delivery schema.
// Version and IndexVersion must be positive, increasing, and follow all history
// selected by the caller's public migration Runner. Both phases must finish
// before enabling account payload cleanup. Existing migration bytes, queued
// custody and provider outcomes remain unchanged; no backfill is required.
//
// The projection reads the installed canonical binding's original user, not
// its intent subject, and explicitly excludes anonymous flows. It is an index,
// not authentication: cleanup must still restore and authenticate every selected
// binding against the retained envelope before applying any effect.
//
// The index phase runs outside a transaction under the caller's bounded context.
// Concurrent creation permits ordinary writes but performs table scans, consumes
// I/O/storage and can wait for older transactions. A failed build can leave an
// invalid index: inspect pg_index.indisvalid and use explicit migration recovery
// to drop that invalid index concurrently before retrying. Its name alone is
// not proof of completion. The installed function may remain during recovery;
// a code rollback can leave both additive objects in place. There is no
// destructive down migration or automatic index-recovery mutation.
type UserAnonymizePayloadMigrationSource struct {
	Version      migrations.Version
	IndexVersion migrations.Version
}

var _ migrations.Source = UserAnonymizePayloadMigrationSource{}

// Load returns a transactional projection installation and a separate concurrent
// index phase without executing SQL. Invalid versions and cancellation return no
// partial history. Independent calls share no mutable state.
func (s UserAnonymizePayloadMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.IndexVersion <= s.Version || s.IndexVersion > migrations.Version(math.MaxInt64) {
		return nil, delivery.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	projection, err := migrations.NewMigration(s.Version, "identity_delivery_payload_account_projection", migrations.TransactionModeDefault, userAnonymizePayloadProjectionSQL, "")
	if err != nil {
		return nil, delivery.ErrUnavailable
	}
	index, err := migrations.NewMigration(s.IndexVersion, "identity_delivery_payload_account_index", migrations.TransactionModeNone, userAnonymizePayloadIndexSQL, "")
	if err != nil {
		return nil, delivery.ErrUnavailable
	}
	return []migrations.Migration{projection, index}, nil
}

// Framing and field bounds match decodeBinding and the pinned secret-envelope
// Context.AdditionalData contract. Only the exact installed field sets and
// ownership discriminator are projected here; the Go codec remains the sole
// complete semantic and cryptographic verifier. Unknown schemas must fail the
// build/write rather than silently hide a retained account payload from cleanup.
const userAnonymizePayloadProjectionSQL = `SET LOCAL lock_timeout='5s';
CREATE FUNCTION identity.delivery_binding_user(wire bytea) RETURNS identity.directory_id
 LANGUAGE plpgsql IMMUTABLE STRICT PARALLEL SAFE SET search_path=pg_catalog AS $$
DECLARE
 wire_length integer := octet_length(wire);
 byte_offset integer := 0;
 field_count integer := 0;
 part integer;
 field_length bigint;
 field_key text;
 field_value text;
 previous_key text := '';
 binding_profile text;
 original_user text;
 anonymous_flow text;
BEGIN
 IF wire_length NOT BETWEEN 1 AND 16384 THEN
  RAISE EXCEPTION USING MESSAGE='unsupported delivery binding', ERRCODE='22023';
 END IF;
 WHILE byte_offset < wire_length LOOP
  field_count := field_count + 1;
  IF field_count > 29 THEN
   RAISE EXCEPTION USING MESSAGE='unsupported delivery binding', ERRCODE='22023';
  END IF;
  FOR part IN 1..2 LOOP
   IF wire_length - byte_offset < 4 THEN
    RAISE EXCEPTION USING MESSAGE='unsupported delivery binding', ERRCODE='22023';
   END IF;
   field_length := get_byte(wire,byte_offset)::bigint * 16777216
                 + get_byte(wire,byte_offset+1)::bigint * 65536
                 + get_byte(wire,byte_offset+2)::bigint * 256
                 + get_byte(wire,byte_offset+3)::bigint;
   byte_offset := byte_offset + 4;
   IF field_length > (CASE WHEN part=1 THEN 256 ELSE 1024 END)
      OR field_length > wire_length - byte_offset THEN
    RAISE EXCEPTION USING MESSAGE='unsupported delivery binding', ERRCODE='22023';
   END IF;
   field_value := convert_from(substring(wire FROM byte_offset+1 FOR field_length::integer),'UTF8');
   byte_offset := byte_offset + field_length::integer;
   IF part=1 THEN
    field_key := field_value;
    IF field_key COLLATE "C" <= previous_key COLLATE "C" OR field_key NOT IN (
     'actor','actor_kind','anonymous_flow','command','command_policy','command_policy_version',
     'command_schema','command_schema_version','correlation','delivery_policy','deployment',
     'digest_key_version','effect','effect_index','expiry','intent_digest','link_mode','no_op',
     'operation','profile','provider','provider_version','purpose','record','subject','template',
     'template_version','tenant','user') THEN
     RAISE EXCEPTION USING MESSAGE='unsupported delivery binding', ERRCODE='22023';
    END IF;
    previous_key := field_key;
   ELSE
    CASE field_key
     WHEN 'profile' THEN binding_profile := field_value;
     WHEN 'user' THEN original_user := field_value;
     WHEN 'anonymous_flow' THEN anonymous_flow := field_value;
     ELSE NULL;
    END CASE;
   END IF;
  END LOOP;
 END LOOP;
 IF binding_profile='identity-delivery-payload-v1' THEN
  IF field_count<>28 OR anonymous_flow IS NOT NULL OR original_user IS NULL
     OR original_user COLLATE "C" !~ '^[!-~]{1,128}$' THEN
   RAISE EXCEPTION USING MESSAGE='unsupported delivery binding', ERRCODE='22023';
  END IF;
  RETURN original_user::identity.directory_id;
 ELSIF binding_profile='identity-delivery-payload-anonymous-v1' THEN
  IF field_count<>29 OR original_user IS DISTINCT FROM '' OR anonymous_flow IS NULL
     OR anonymous_flow COLLATE "C" !~ '^[!-~]{1,128}$' THEN
   RAISE EXCEPTION USING MESSAGE='unsupported delivery binding', ERRCODE='22023';
  END IF;
  RETURN NULL;
 END IF;
 RAISE EXCEPTION USING MESSAGE='unsupported delivery binding', ERRCODE='22023';
END;
$$;`

const userAnonymizePayloadIndexSQL = `CREATE INDEX CONCURRENTLY identity_delivery_payload_account
 ON identity.delivery_intents(deployment,tenant_id,(identity.delivery_binding_user(binding_aad) COLLATE "C"),state,effect_id)
 WHERE ciphertext IS NOT NULL AND identity.delivery_binding_user(binding_aad) IS NOT NULL;`
