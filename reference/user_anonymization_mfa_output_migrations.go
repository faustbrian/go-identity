package reference

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5"
)

const (
	totpProvisioningOutputNamespace         = "identity_mfa_totp_provisioning_disposition"
	trustedDeviceOutputNamespace            = "identity_mfa_trusted_device_payload_erasure"
	totpStepUpOutputNamespace               = "identity_totp_stepup_output_disposition"
	totpAbortedEnrollmentOutputNamespace    = "identity_totp_aborted_enrollment_output"
	totpUnattachedEnrollmentOutputNamespace = "identity_totp_unattached_enrollment_output"

	// TrustedDeviceOutputIndexNamespace is the separate native runner ledger
	// for the concurrent index, after Reference applies expansion and validation.
	TrustedDeviceOutputIndexNamespace = "identity_mfa_trusted_device_erasure_index"
)

func (s StoreSet) userAnonymizationMFAOutputMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	n := s.state.features.userAnonymization
	if n == nil {
		return catalog, nil
	}
	if selected := n.mfaOTPInputCleanup; selected != nil && !selected.config.UseInstalledHistory {
		history, err := (kernel.UserAnonymizeMFAOTPInputMigrationSource{Version: 1, ValidationVersion: 2}).Load(ctx)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, migrationHistory{
			namespace: "identity_mfa_otp_input_disposition", history: history,
			owners: map[migrations.Version]ModuleID{1: "identity/postgres", 2: "identity/postgres"},
			guards: []migrationGuard{{version: 1, schema: "identity",
				columns:     []string{"commands.mfa_otp_input_erased_cascade_id", "commands.mfa_otp_input_erased_generation"},
				functions:   []string{"guard_mfa_otp_input_disposition"},
				constraints: []string{"commands.identity_mfa_otp_input_disposition_shape"},
			}},
		})
	}
	if completion := n.mfaCompletion; completion != nil && completion.otpOutputs {
		history, err := mfaOTPOutputHistory{}.Load(ctx)
		if err != nil {
			return nil, err
		}
		h := migrationHistory{namespace: mfaOTPOutputNamespace, history: history, owners: make(map[migrations.Version]ModuleID, len(history))}
		for _, step := range history {
			h.owners[step.Version()] = "identity/postgres"
		}
		for i, marker := range []string{"otp_active", "otp_enrollment_send", "otp_enrollment_confirmation"} {
			h.guards = append(h.guards, migrationGuard{version: migrations.Version(2*i + 1), schema: "identity",
				columns:     []string{"commands." + marker + "_output_erased_cascade_id", "commands." + marker + "_output_erased_generation"},
				functions:   []string{"guard_" + marker + "_output_disposition"},
				constraints: []string{"commands.identity_" + marker + "_output_disposition_shape"},
			})
		}
		catalog = append(catalog, h)
	}
	if selected := n.totpProvisioningOutputCleanup; selected != nil && !selected.UseInstalledHistory {
		history, err := (kernel.UserAnonymizeTOTPURIOutputMigrationSource{Version: 1, ValidationVersion: 2}).Load(ctx)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, migrationHistory{
			namespace: totpProvisioningOutputNamespace, history: history,
			owners: map[migrations.Version]ModuleID{1: "identity/postgres", 2: "identity/postgres"},
			guards: []migrationGuard{{version: 1, schema: "identity",
				columns:     []string{"commands.totp_uri_output_erased_cascade_id", "commands.totp_uri_output_erased_generation"},
				functions:   []string{"guard_totp_uri_output_disposition"},
				constraints: []string{"commands.identity_totp_uri_output_disposition_shape"},
			}},
		})
	}
	if selected := n.totpStepUpOutputCleanup; selected != nil && !selected.UseInstalledHistory {
		history, err := (kernel.UserAnonymizeTOTPStepUpOutputMigrationSource{Version: 1, ValidationVersion: 2}).Load(ctx)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, migrationHistory{
			namespace: totpStepUpOutputNamespace, history: history,
			owners: map[migrations.Version]ModuleID{1: "identity/postgres", 2: "identity/postgres"},
			guards: []migrationGuard{{version: 1, schema: "identity",
				columns:     []string{"commands.totp_stepup_output_erased_cascade_id", "commands.totp_stepup_output_erased_generation"},
				functions:   []string{"guard_totp_stepup_output_disposition"},
				constraints: []string{"commands.identity_totp_stepup_output_disposition_shape"},
			}},
		})
	}
	if selected := n.trustedDeviceOutputCleanup; selected != nil && !selected.UseInstalledHistory {
		history, err := (trustedDeviceOutputHistory{revocation: n.trustedDeviceOutputRevocationHistory}).Load(ctx)
		if err != nil {
			return nil, err
		}
		expand, validate, index := history[0].Version(), history[1].Version(), history[2].Version()
		catalog = append(catalog,
			migrationHistory{namespace: trustedDeviceOutputNamespace, history: history[:2],
				owners: map[migrations.Version]ModuleID{expand: "identity/mfa/postgres", validate: "identity/mfa/postgres"},
				guards: []migrationGuard{{version: expand, schema: "identity_mfa",
					columns:     []string{"trusted_devices.payload_erased_cascade_id", "trusted_devices.payload_erased_generation"},
					functions:   []string{"trusted_device_payload_erasure_guard_v1"},
					constraints: []string{"trusted_devices.mfa_trusted_device_payload_shape"},
				}},
			},
			migrationHistory{namespace: TrustedDeviceOutputIndexNamespace, history: history[2:],
				nativeOnly: true, nativeAfterReference: true,
				owners: map[migrations.Version]ModuleID{index: "identity/mfa/postgres"},
				guards: []migrationGuard{{version: index, schema: "identity_mfa", tables: []string{"mfa_trusted_device_payload_by_user"}}},
			},
		)
	}
	if selected := n.totpAbortedEnrollmentOutputCleanup; selected != nil && !selected.UseInstalledHistory {
		history, err := (kernel.UserAnonymizeTOTPAbortedEnrollmentOutputMigrationSource{Version: 1, ValidationVersion: 2}).Load(ctx)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, migrationHistory{
			namespace: totpAbortedEnrollmentOutputNamespace, history: history,
			owners: map[migrations.Version]ModuleID{1: "identity/postgres", 2: "identity/postgres"},
			guards: []migrationGuard{{version: 1, schema: "identity",
				columns:     []string{"commands.totp_aborted_enrollment_output_erased_cascade_id", "commands.totp_aborted_enrollment_output_erased_generation"},
				functions:   []string{"guard_totp_aborted_enrollment_output_disposition"},
				constraints: []string{"commands.identity_totp_aborted_enrollment_output_shape"},
			}},
		})
	}
	if selected := n.totpUnattachedOutputCleanup; selected != nil && !selected.UseInstalledHistory {
		history, err := (kernel.UserAnonymizeTOTPUnattachedEnrollmentOutputMigrationSource{Version: 1, ValidationVersion: 2}).Load(ctx)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, migrationHistory{
			namespace: totpUnattachedEnrollmentOutputNamespace, history: history,
			owners: map[migrations.Version]ModuleID{1: "identity/postgres", 2: "identity/postgres"},
			guards: []migrationGuard{{version: 1, schema: "identity",
				columns:     []string{"commands.totp_unattached_enrollment_output_erased_cascade_id", "commands.totp_unattached_enrollment_output_erased_generation"},
				functions:   []string{"guard_totp_unattached_enrollment_output_disposition"},
				constraints: []string{"commands.identity_totp_unattached_enrollment_output_shape"},
			}},
		})
	}
	return catalog, nil
}

// mfaOTPOutputNamespace owns the OTP send and verify output dispositions that
// MFA completion needs: active step-up, enrollment send and confirmation.
const mfaOTPOutputNamespace = "identity_mfa_otp_output_disposition"

type mfaOTPOutputHistory struct{}

func (mfaOTPOutputHistory) Load(ctx context.Context) ([]migrations.Migration, error) {
	var history []migrations.Migration
	for _, source := range []migrations.Source{
		kernel.UserAnonymizeOTPActiveOutputMigrationSource{Version: 1, ValidationVersion: 2},
		kernel.UserAnonymizeOTPEnrollmentSendOutputMigrationSource{Version: 3, ValidationVersion: 4},
		kernel.UserAnonymizeOTPEnrollmentConfirmationOutputMigrationSource{Version: 5, ValidationVersion: 6},
	} {
		steps, err := source.Load(ctx)
		if err != nil {
			return nil, err
		}
		history = append(history, steps...)
	}
	return history, nil
}

type trustedDeviceOutputHistory struct{ revocation, indexOnly bool }

func (s trustedDeviceOutputHistory) Load(ctx context.Context) ([]migrations.Migration, error) {
	var base migrations.Source = mfapg.TrustedDeviceIssueMigrationSource{Version: 1}
	first := migrations.Version(2)
	if s.revocation {
		base = trustedDeviceRevokeStorageSource(base)
		first = 6
	}
	history, err := (mfapg.UserAnonymizeTrustedDeviceMigrationSource{
		Base: base, Version: first, ValidationVersion: first + 1, IndexVersion: first + 2, WithRevocationHistory: s.revocation,
	}).Load(ctx)
	if err != nil {
		return nil, err
	}
	if s.indexOnly {
		return history[len(history)-1:], nil
	}
	return history[len(history)-3:], nil
}

// UserAnonymizationTrustedDeviceOutputIndexMigrationSource selects the native
// concurrent index of the managed trusted-device disposal history. Apply it
// using the native runner in TrustedDeviceOutputIndexNamespace after the
// transactional Reference history and before initialization.
func (s StoreSet) UserAnonymizationTrustedDeviceOutputIndexMigrationSource() (migrations.Source, error) {
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	f := s.state.features
	if s.state.closed || f == nil || f.userAnonymization == nil {
		return nil, identity.UnavailableError{}
	}
	n := f.userAnonymization
	if n.trustedDeviceOutputCleanup == nil || n.trustedDeviceOutputCleanup.UseInstalledHistory {
		return nil, identity.UnavailableError{}
	}
	return trustedDeviceOutputHistory{revocation: n.trustedDeviceOutputRevocationHistory, indexOnly: true}, nil
}

func (s StoreSet) requireUserAnonymizationMFAOutputStorage(ctx context.Context, n *userAnonymizationState) error {
	if n.totpUnattachedOutputCleanup != nil {
		if err := s.requireUserAnonymizationTOTPUnattachedEnrollmentOutputStorage(ctx); err != nil {
			return err
		}
	}
	if n.totpProvisioningOutputCleanup == nil && n.trustedDeviceOutputCleanup == nil && n.totpStepUpOutputCleanup == nil && n.totpAbortedEnrollmentOutputCleanup == nil {
		return nil
	}
	var ready bool
	if err := s.state.pool.Raw().QueryRow(ctx, mfaOutputStorageReadySQL,
		n.totpProvisioningOutputCleanup != nil, n.trustedDeviceOutputCleanup != nil, n.trustedDeviceOutputRevocationHistory, n.totpStepUpOutputCleanup != nil, n.totpAbortedEnrollmentOutputCleanup != nil,
	).Scan(&ready); err != nil {
		return checkFailure(ctx, err)
	}
	if !ready {
		return identity.UnavailableError{}
	}
	return nil
}

func (s StoreSet) requireUserAnonymizationTOTPUnattachedEnrollmentOutputStorage(ctx context.Context) error {
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := s.state.pool.Raw().BeginTx(call, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return checkFailure(call, err)
	}
	defer func() {
		cleanup, finish := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer finish()
		_ = tx.Rollback(cleanup)
	}()
	if err := kernel.CheckUserAnonymizeTOTPUnattachedEnrollmentOutputStorage(call, tx); err != nil {
		return checkFailure(call, err)
	}
	return nil
}

// These published migrations replace the whole preparation-trigger predicate.
// Native TOTP URI, step-up and enrollment disposition histories require these
// migrations first. Match immutable source names rather than changing SQL.
// Attributed phases are harmless on replay of an already applied command.
// Unreachable from Reference Apply since the composing password output steps
// (W2-MIGGAP class B): canonical histories install only *_composing steps,
// and every legacy expansion an accepted variant holds lies inside the prefix
// its ledger must already record, so none is ever planned. Kept as a
// fail-closed guard; W3 lists it in .coverage-exclusions with this reason.
func rewritesInstalledPreparationGuard(command migrationdb.CommandRequest, progress migrationdb.CommandProgress) bool {
	receipts := progress.Receipts()
	for _, batch := range command.Batches {
		for _, step := range batch.Migrations {
			switch step.Name() {
			case "identity_signup_output_disposition", "identity_password_change_output_disposition",
				"identity_password_reset_output_disposition", "identity_phone_reset_output_disposition":
				applied := false
				for _, receipt := range receipts {
					if receipt.Namespace == batch.Namespace && receipt.Record.Version() == step.Version() {
						applied = true
						break
					}
				}
				if !applied {
					return true
				}
			}
		}
	}
	return false
}

const mfaOutputStorageReadySQL = `WITH guards(selected,relation,name,handler,kind) AS (VALUES
 ($1::boolean,'identity.commands','identity_totp_uri_output_disposition_insert','identity.guard_totp_uri_output_disposition()',7),
 ($1::boolean,'identity.commands','identity_totp_uri_output_disposition_update','identity.guard_totp_uri_output_disposition()',19),
 ($1::boolean OR $4::boolean OR $5::boolean,'identity.commands','identity_command_preparation_immutable','identity.guard_command_preparation()',19),
 ($4::boolean,'identity.commands','identity_totp_stepup_output_disposition_insert','identity.guard_totp_stepup_output_disposition()',7),
 ($4::boolean,'identity.commands','identity_totp_stepup_output_disposition_update','identity.guard_totp_stepup_output_disposition()',19),
 ($5::boolean,'identity.commands','identity_totp_aborted_enrollment_output_insert','identity.guard_totp_aborted_enrollment_output_disposition()',7),
 ($5::boolean,'identity.commands','identity_totp_aborted_enrollment_output_update','identity.guard_totp_aborted_enrollment_output_disposition()',19),
 ($2::boolean,'identity_mfa.trusted_devices','mfa_trusted_device_erasure_guard','identity_mfa.trusted_device_payload_erasure_guard_v1()',31),
 ($2::boolean,'identity_mfa.trusted_devices','mfa_trusted_device_erasure_no_truncate','identity_mfa.trusted_device_payload_erasure_guard_v1()',34)),
 shapes(selected,relation,name) AS (VALUES
 ($1::boolean,'identity.commands','identity_totp_uri_output_disposition_shape'),
 ($4::boolean,'identity.commands','identity_totp_stepup_output_disposition_shape'),
 ($5::boolean,'identity.commands','identity_totp_aborted_enrollment_output_shape'),
 ($2::boolean,'identity_mfa.trusted_devices','mfa_trusted_device_payload_shape'))
 SELECT NOT EXISTS (SELECT 1 FROM guards g WHERE g.selected AND NOT EXISTS (
   SELECT 1 FROM pg_catalog.pg_trigger t WHERE t.tgrelid=pg_catalog.to_regclass(g.relation) AND t.tgname=g.name
    AND t.tgfoid=pg_catalog.to_regprocedure(g.handler) AND t.tgtype=g.kind AND NOT t.tgisinternal AND t.tgenabled IN ('O','A')))
 AND NOT EXISTS (SELECT 1 FROM shapes s WHERE s.selected AND NOT EXISTS (
   SELECT 1 FROM pg_catalog.pg_constraint c WHERE c.conrelid=pg_catalog.to_regclass(s.relation)
    AND c.conname=s.name AND c.contype='c' AND c.convalidated))
 AND (NOT $1::boolean OR EXISTS (
   SELECT 1 FROM pg_catalog.pg_trigger t WHERE t.tgrelid=pg_catalog.to_regclass('identity.commands')
    AND t.tgname='identity_command_preparation_immutable' AND t.tgqual IS NOT NULL
    AND strpos(pg_catalog.pg_get_triggerdef(t.oid),'totp_uri_output_erased_cascade_id')>0
    AND strpos(pg_catalog.pg_get_triggerdef(t.oid),'identity.mfa.totp-uri')>0))
 AND (NOT $4::boolean OR (
   EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t WHERE t.tgrelid=pg_catalog.to_regclass('identity.commands')
    AND t.tgname='identity_command_preparation_immutable' AND t.tgqual IS NOT NULL
    AND strpos(pg_catalog.pg_get_triggerdef(t.oid),'totp_stepup_output_erased_cascade_id')>0
    AND strpos(pg_catalog.pg_get_triggerdef(t.oid),'identity.mfa.totp-verify')>0)
   AND EXISTS (SELECT 1 FROM pg_catalog.pg_index i
    WHERE i.indexrelid=pg_catalog.to_regclass('identity_mfa.mfa_factor_verification_subject')
     AND i.indrelid=pg_catalog.to_regclass('identity_mfa.factor_verifications')
     AND i.indisvalid AND i.indisready AND i.indislive AND i.indpred IS NULL AND i.indexprs IS NULL AND i.indnkeyatts=3
     AND ARRAY(SELECT a.attname::text FROM unnest(i.indkey::smallint[]) WITH ORDINALITY n(attnum,ordinality)
      JOIN pg_catalog.pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=n.attnum
      WHERE n.ordinality<=i.indnkeyatts ORDER BY n.ordinality)=ARRAY['tenant_id','user_id','proof_id'])))
 AND (NOT $5::boolean OR (
   EXISTS (SELECT 1 FROM pg_catalog.pg_proc p
    JOIN pg_catalog.pg_class r ON r.oid=pg_catalog.to_regclass('identity.commands')
    JOIN pg_catalog.pg_language l ON l.oid=p.prolang
    WHERE p.oid=pg_catalog.to_regprocedure('identity.guard_totp_aborted_enrollment_output_disposition()')
     AND p.proowner=r.relowner AND NOT p.prosecdef AND p.prokind='f' AND NOT p.proisstrict AND NOT p.proleakproof
     AND p.provolatile='v' AND l.lanname='plpgsql' AND p.prorettype='pg_catalog.trigger'::pg_catalog.regtype
     AND p.proconfig=ARRAY['search_path=pg_catalog']::text[])
   AND NOT EXISTS (SELECT 1 FROM (VALUES
    ('identity_totp_aborted_enrollment_output_insert',7,'CREATE TRIGGER identity_totp_aborted_enrollment_output_insert BEFORE INSERT ON identity.commands FOR EACH ROW WHEN (((new.totp_aborted_enrollment_output_erased_cascade_id IS NOT NULL) OR (new.totp_aborted_enrollment_output_erased_generation IS NOT NULL))) EXECUTE FUNCTION identity.guard_totp_aborted_enrollment_output_disposition()'),
    ('identity_totp_aborted_enrollment_output_update',19,'CREATE TRIGGER identity_totp_aborted_enrollment_output_update BEFORE UPDATE ON identity.commands FOR EACH ROW WHEN (((old.totp_aborted_enrollment_output_erased_cascade_id IS NOT NULL) OR (old.totp_aborted_enrollment_output_erased_generation IS NOT NULL) OR (new.totp_aborted_enrollment_output_erased_cascade_id IS NOT NULL) OR (new.totp_aborted_enrollment_output_erased_generation IS NOT NULL))) EXECUTE FUNCTION identity.guard_totp_aborted_enrollment_output_disposition()')
   ) required(name,kind,definition) WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t
    WHERE t.tgrelid=pg_catalog.to_regclass('identity.commands') AND t.tgname=required.name
     AND t.tgfoid=pg_catalog.to_regprocedure('identity.guard_totp_aborted_enrollment_output_disposition()') AND t.tgtype=required.kind
     AND NOT t.tgisinternal AND t.tgenabled IN ('O','A') AND t.tgnargs=0 AND t.tgparentid=0
     AND NOT t.tgdeferrable AND NOT t.tginitdeferred AND t.tgconstraint=0
     AND pg_catalog.pg_get_triggerdef(t.oid)=required.definition))
   AND EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t
    JOIN pg_catalog.pg_proc p ON p.oid=t.tgfoid
    JOIN pg_catalog.pg_class r ON r.oid=t.tgrelid
    WHERE t.tgrelid=pg_catalog.to_regclass('identity.commands') AND t.tgname='identity_command_preparation_immutable'
     AND t.tgfoid=pg_catalog.to_regprocedure('identity.guard_command_preparation()') AND t.tgtype=19
     AND NOT t.tgisinternal AND t.tgenabled IN ('O','A') AND t.tgnargs=0 AND t.tgparentid=0
     AND NOT t.tgdeferrable AND NOT t.tginitdeferred AND t.tgconstraint=0
     AND p.proowner=r.relowner AND NOT p.prosecdef AND p.prorettype='pg_catalog.trigger'::pg_catalog.regtype
     AND ARRAY(SELECT a.attname::text FROM unnest(t.tgattr::smallint[]) n(attnum)
      JOIN pg_catalog.pg_attribute a ON a.attrelid=t.tgrelid AND a.attnum=n.attnum ORDER BY a.attname)
      =ARRAY['preparation_ciphertext','preparation_ciphertext_generation','preparation_profile','preparation_started_generation']
     AND t.tgqual IS NOT NULL
     AND strpos(pg_catalog.pg_get_triggerdef(t.oid),'totp_aborted_enrollment_output_erased_cascade_id')>0
     AND strpos(pg_catalog.pg_get_triggerdef(t.oid),'totp_aborted_enrollment_output_erased_generation')>0
     AND strpos(pg_catalog.pg_get_triggerdef(t.oid),'old.purpose = ''identity.mfa.enable''::text')>0
     AND strpos(pg_catalog.pg_get_triggerdef(t.oid),'old.state = ''aborted''::text')>0
     AND strpos(pg_catalog.pg_get_triggerdef(t.oid),'old.terminal_class = ''denied''::text')>0)))
 AND (NOT $2::boolean OR (
   (pg_catalog.to_regclass('identity_mfa.trusted_device_revocation_authorities') IS NOT NULL)=$3::boolean
   AND EXISTS(SELECT 1 FROM pg_catalog.pg_index
    WHERE indexrelid=pg_catalog.to_regclass('identity_mfa.mfa_trusted_device_payload_by_user')
     AND indrelid=pg_catalog.to_regclass('identity_mfa.trusted_devices') AND indisvalid AND indisready)))`
