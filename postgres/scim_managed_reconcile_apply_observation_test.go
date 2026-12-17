package postgres

import (
	"bytes"
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

func scimApplyCommittedObservationFixture(t *testing.T) (identity.Command, CommandPlan, commandObservation, [32]byte) {
	t.Helper()
	b, command, plan, _ := scimApplyPreparationFixture(t)
	key := [32]byte{71}
	claim, err := prepareClaim(command, key)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := claimFingerprint(key, claim.canonical)
	planWire, err := encodeFeaturePlan(b, fingerprint, plan)
	if err != nil {
		t.Fatal(err)
	}
	version := plan.SCIMReconcileApply.ConnectionVersion
	resultWire, err := encodeJournalResult(claim, identity.CommandResult{Binding: b, Outcome: identity.CommitOutcomeCommitted,
		AuditEventID: "actual-prepared-audit", Feature: &identity.FeatureReceipt{Operation: plan.Feature.Operation, BeforeVersion: version, AfterVersion: version}})
	if err != nil {
		t.Fatal(err)
	}
	state, class, generation := "committed", "committed", "18446744073709551615"
	resultVersion := int32(1)
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	return command, plan, commandObservation{tenant: string(b.TenantID), purpose: b.OperationID, scope: claim.safeFields,
		fingerprint: fingerprint[:], fingerprintKeyVersion: 2, state: &state, class: &class, until: &now, now: now,
		resultVersion: &resultVersion, result: resultWire, plan: planWire, scimApplyGeneration: &generation}, key
}

func scimApplyObservationCoordinator(t *testing.T, command identity.Command, observed commandObservation, key [32]byte) (*Coordinator, authorization.DecisionContext) {
	t.Helper()
	native := &scimApplyPreparationParticipant{marker: 1}
	registry, err := NewContributorRegistry([]Contributor{native})
	if err != nil {
		t.Fatal(err)
	}
	spec, _ := command.Feature()
	_, caller := queryInputs(spec.Binding)
	c := &Coordinator{registry: registry, maximumDuration: time.Second,
		keys: claimKeys{current: 3, retained: map[uint32][32]byte{2: key, 3: {88}}}}
	c.queryPolicy = &CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 9, Authorization: queryDecision(func(_ context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
		if dc.Request.Subject.ID != authorization.SubjectID(spec.Binding.ActorID) || dc.Request.Action != authorization.Action(spec.Operation.OperationID) {
			return authorization.Decision{Outcome: authorization.Deny, Revision: 9}, nil
		}
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	})}
	c.commandRead = func(ctx context.Context, id identity.CommandID) (commandObservation, error) {
		if _, ok := ctx.Deadline(); !ok || id != spec.Binding.CommandID {
			t.Fatal("unbounded or foreign native read")
		}
		return observed, nil
	}
	return c, caller
}

func TestObserveSCIMApplyPreparationReturnsActualReceiptFrozenPlanFingerprintAndGeneration(t *testing.T) {
	command, plan, observed, key := scimApplyCommittedObservationFixture(t)
	c, caller := scimApplyObservationCoordinator(t, command, observed, key)
	result, selected, fingerprint, generation, err := c.ObserveSCIMManagedReconcileApplyPreparation(t.Context(), command, caller)
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.AuditEventID != "actual-prepared-audit" ||
		selected != *plan.SCIMReconcileApply || fingerprint != [32]byte(observed.fingerprint) || generation != ^uint64(0) {
		t.Fatal("committed native original custody lost", err)
	}
	selected.CandidateDigest[0] ^= 1
	if selected == *plan.SCIMReconcileApply {
		t.Fatal("returned plan aliased original")
	}
	delete(c.keys.retained, 2)
	if r, p, f, g, err := c.ObserveSCIMManagedReconcileApplyPreparation(t.Context(), command, caller); err == nil || r != (identity.CommandResult{}) || p != (SCIMManagedReconcileApplyPlan{}) || f != ([32]byte{}) || g != 0 {
		t.Fatal("current key replaced missing original retained key")
	}
}

func TestObserveSCIMApplyPreparationDoesNotPromoteNonCommittedOrIncompleteHistory(t *testing.T) {
	for name, mutate := range map[string]func(*commandObservation){
		"retired": func(o *commandObservation) { o.retired = true },
		"pending": func(o *commandObservation) {
			s := "pending"
			o.state = &s
			o.class = nil
			o.result = nil
			o.resultVersion = nil
		},
		"aborted":                 func(o *commandObservation) { s := "aborted"; o.state = &s },
		"missing state":           func(o *commandObservation) { o.state = nil },
		"missing plan":            func(o *commandObservation) { o.plan = nil },
		"missing result":          func(o *commandObservation) { o.result = nil },
		"missing generation":      func(o *commandObservation) { o.scimApplyGeneration = nil },
		"zero generation":         func(o *commandObservation) { s := "0"; o.scimApplyGeneration = &s },
		"overflow generation":     func(o *commandObservation) { s := "18446744073709551616"; o.scimApplyGeneration = &s },
		"noncanonical generation": func(o *commandObservation) { s := "01"; o.scimApplyGeneration = &s },
		"changed fingerprint": func(o *commandObservation) {
			o.fingerprint = append([]byte(nil), o.fingerprint...)
			o.fingerprint[0] ^= 1
		},
		"missing original key": func(o *commandObservation) { o.fingerprintKeyVersion = 4 },
	} {
		t.Run(name, func(t *testing.T) {
			command, _, observed, key := scimApplyCommittedObservationFixture(t)
			mutate(&observed)
			c, caller := scimApplyObservationCoordinator(t, command, observed, key)
			r, p, f, g, err := c.ObserveSCIMManagedReconcileApplyPreparation(t.Context(), command, caller)
			if err == nil || r != (identity.CommandResult{}) || p != (SCIMManagedReconcileApplyPlan{}) || f != ([32]byte{}) || g != 0 {
				t.Fatal("uncertain history became prepared custody")
			}
		})
	}
}

func TestObserveSCIMApplyPreparationRequiresCurrentAuthorizationAndPrimaryPresence(t *testing.T) {
	for _, mode := range []string{"denied", "foreign caller", "missing", "read failure"} {
		t.Run(mode, func(t *testing.T) {
			command, _, observed, key := scimApplyCommittedObservationFixture(t)
			c, caller := scimApplyObservationCoordinator(t, command, observed, key)
			if mode == "denied" {
				c.queryPolicy.Authorization = queryDecision(func(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
					return authorization.Decision{Outcome: authorization.Deny, Revision: 9}, nil
				})
			}
			if mode == "foreign caller" {
				caller.Request.Subject.ID = "other"
			}
			if mode == "missing" || mode == "read failure" {
				c.commandRead = func(context.Context, identity.CommandID) (commandObservation, error) {
					if mode == "missing" {
						return commandObservation{}, pgx.ErrNoRows
					}
					return commandObservation{}, errors.New("unavailable")
				}
			}
			r, p, f, g, err := c.ObserveSCIMManagedReconcileApplyPreparation(t.Context(), command, caller)
			if err == nil || r != (identity.CommandResult{}) || p != (SCIMManagedReconcileApplyPlan{}) || f != ([32]byte{}) || g != 0 {
				t.Fatal("unauthorized or absent history disclosed custody")
			}
		})
	}
}

func TestObserveSCIMApplyPreparationRejectsChangedCandidateAndConnectionVersion(t *testing.T) {
	for _, fieldName := range []string{"candidate", "expected-version", "provider", "child-command", "organization"} {
		t.Run(fieldName, func(t *testing.T) {
			command, _, observed, key := scimApplyCommittedObservationFixture(t)
			c, caller := scimApplyObservationCoordinator(t, command, observed, key)
			spec, _ := command.Feature()
			for i := range spec.Fields {
				if spec.Fields[i].Name != fieldName {
					continue
				}
				switch spec.Fields[i].Value.Kind {
				case identity.FeatureText:
					spec.Fields[i].Value.Text = "AAAAAAAAAAAAAAAAAAAACQ"
				case identity.FeatureUint64:
					spec.Fields[i].Value.Uint64++
				case identity.FeatureBytes:
					spec.Fields[i].Value.Bytes = append([]byte(nil), spec.Fields[i].Value.Bytes...)
					spec.Fields[i].Value.Bytes[0] ^= 1
				case identity.FeatureInt64, identity.FeatureBool, identity.FeatureTime:
					t.Fatalf("unexpected type %v for the %s selector", spec.Fields[i].Value.Kind, fieldName)
				}
			}
			changed, err := identity.NewFeatureCommand(spec)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, _, _, err := c.ObserveSCIMManagedReconcileApplyPreparation(t.Context(), changed, caller); err == nil {
				t.Fatal("changed original authenticated against retained command")
			}
		})
	}
}

func TestObserveSCIMApplyPreparationRejectsForeignPlanReceiptAndAudit(t *testing.T) {
	for _, mode := range []string{"different frozen child", "different frozen candidate", "sequential receipt", "wrong version receipt", "missing audit", "foreign audit event", "wrong owner", "unprotected audit"} {
		t.Run(mode, func(t *testing.T) {
			command, plan, observed, key := scimApplyCommittedObservationFixture(t)
			spec, _ := command.Feature()
			claim, err := prepareClaim(command, key)
			if err != nil {
				t.Fatal(err)
			}
			fingerprint := claimFingerprint(key, claim.canonical)
			switch mode {
			case "different frozen child", "different frozen candidate":
				if mode == "different frozen child" {
					plan.SCIMReconcileApply.ChildCommandID = "AAAAAAAAAAAAAAAAAAAACQ"
				} else {
					plan.SCIMReconcileApply.CandidateDigest[0] ^= 1
				}
				observed.plan, err = encodeFeaturePlan(spec.Binding, fingerprint, plan)
			case "sequential receipt", "wrong version receipt":
				before, after := plan.SCIMReconcileApply.ConnectionVersion, plan.SCIMReconcileApply.ConnectionVersion
				if mode == "sequential receipt" {
					after++
				} else {
					before++
					after++
				}
				observed.result, err = encodeJournalResult(claim, identity.CommandResult{Binding: spec.Binding, Outcome: identity.CommitOutcomeCommitted,
					AuditEventID: "actual-prepared-audit", Feature: &identity.FeatureReceipt{Operation: spec.Operation, BeforeVersion: before, AfterVersion: after}})
			case "missing audit":
				observed.result = bytes.Replace(observed.result, []byte("actual-prepared-audit"), nil, 1)
			case "foreign audit event", "wrong owner", "unprotected audit":
				from, to := plan.Audits[0].EventType, "identity.scim.connection-reconcile-apply.applied"
				if mode == "wrong owner" {
					from, to = plan.Feature.Contributor.ContractID, "identity.scim.foreign"
				}
				if mode == "unprotected audit" {
					from, to = "protected", "ordinary"
				}
				if bytes.Count(observed.plan, cborText(from)) != 1 && mode != "wrong owner" {
					t.Fatal("expected retained field not found")
				}
				observed.plan = bytes.ReplaceAll(observed.plan, cborText(from), cborText(to))
			}
			if err != nil {
				t.Fatal(err)
			}
			c, caller := scimApplyObservationCoordinator(t, command, observed, key)
			if _, _, _, _, err := c.ObserveSCIMManagedReconcileApplyPreparation(t.Context(), command, caller); err == nil {
				t.Fatal("foreign plan/receipt/audit became original custody")
			}
		})
	}
}

type scimApplyGenerationRow struct {
	value string
	err   error
}

func (r scimApplyGenerationRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	if len(dest) != 1 {
		return errors.New("unexpected generation row shape")
	}
	value, ok := dest[0].(**string)
	if !ok {
		return errors.New("unexpected generation destination")
	}
	*value = &r.value
	return nil
}

type scimApplyGenerationReader struct {
	t        *testing.T
	observed commandObservation
	calls    int
	err      error
}

func (r *scimApplyGenerationReader) QueryRow(_ context.Context, sql string, args ...any) pgx.Row {
	r.calls++
	if sql != observedSCIMApplyGenerationSQL || len(args) != 8 {
		r.t.Fatal("generation read lost exact retained snapshot")
	}
	if args[1] != r.observed.tenant || args[2] != r.observed.purpose {
		r.t.Fatal("generation read changed historical scope")
	}
	return scimApplyGenerationRow{value: strconv.FormatUint(^uint64(0), 10), err: r.err}
}

func TestSCIMApplyGenerationReadIsSelectedCommittedOnlyAndSnapshotLossIsUncertain(t *testing.T) {
	_, _, observed, _ := scimApplyCommittedObservationFixture(t)
	observed.scimApplyGeneration = nil
	reader := &scimApplyGenerationReader{t: t, observed: observed}
	if err := readObservedSCIMApplyGeneration(t.Context(), reader, []byte{1}, &observed); err != nil || observed.scimApplyGeneration == nil || reader.calls != 1 {
		t.Fatal("actual retained generation not read", err)
	}
	reader.err = pgx.ErrNoRows
	if err := readObservedSCIMApplyGeneration(t.Context(), reader, []byte{1}, &observed); err == nil || errors.Is(err, pgx.ErrNoRows) || observed.scimApplyGeneration != nil {
		t.Fatal("snapshot disappearance became absence or retained custody")
	}
	state := "pending"
	observed.state = &state
	reader.calls = 0
	if err := readObservedSCIMApplyGeneration(t.Context(), reader, []byte{1}, &observed); err != nil || reader.calls != 0 {
		t.Fatal("pending preparation read committed generation")
	}
}
