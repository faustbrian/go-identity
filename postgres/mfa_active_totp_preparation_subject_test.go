package postgres

import (
	"context"
	"encoding/base64"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// This trusted kernel-seam probe is not a native session/factor authenticator.
// Native getter tests and the composed public service must prove that boundary.
type activeTOTPSubjectProbe struct {
	FeaturePreparationContributor
	registration        FeatureRegistration
	expected            identity.Command
	subject             identity.UserID
	calls               int
	deny, admitted      bool
	requireUnattributed bool
}

func (p *activeTOTPSubjectProbe) Descriptor() ContributorDescriptor {
	return p.registration.Contributor
}
func (p *activeTOTPSubjectProbe) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{p.registration.Operation}
}
func (p *activeTOTPSubjectProbe) FeaturePreparationSubject(c identity.Command) (identity.UserID, error) {
	p.calls++
	if c != p.expected {
		return "", invalidPreparation()
	}
	return p.subject, nil
}
func (p *activeTOTPSubjectProbe) AdmitFeaturePreparation(ctx context.Context, w Work, c identity.Command) error {
	b, f, _, err := w.FeatureScope(p)
	spec, ok := c.Feature()
	if err != nil || !ok || c != p.expected || b != spec.Binding || f != p.registration {
		return invalidWork()
	}
	p.admitted = true
	if p.requireUnattributed {
		key, err := base64.RawURLEncoding.DecodeString(string(b.CommandID))
		if err != nil {
			return err
		}
		rows, err := w.Query(ctx, `SELECT mfa_direct_origin_subject_id FROM identity.commands WHERE command_id=$1 AND tenant_id=$2 AND purpose=$3`, key, string(b.TenantID), b.OperationID)
		if err != nil {
			return err
		}
		defer rows.Close()
		var subject *string
		if !rows.Next() || rows.Scan(&subject) != nil || subject != nil || rows.Next() || rows.Err() != nil {
			return invalidWork()
		}
	}
	if p.deny {
		return identity.ForbiddenError{}
	}
	return nil
}

func activeTOTPSubjectFixture(t *testing.T) (*Coordinator, *activeTOTPSubjectProbe, identity.Command, claimRequest, CommandPlan) {
	t.Helper()
	registration := activeTOTPSubjectRegistration()
	b := identity.CommandBinding{CommandID: "AAAAAAAAAAAAAAAAAAAAAQ", TenantID: "tenant-a", UserID: "user-a",
		ActorID: "user-a", ActorKind: authorization.SubjectUser, OperationID: registration.Operation.OperationID,
		SchemaID: registration.Operation.SchemaID, SchemaVersion: 1, RecordID: "AAAAAAAAAAAAAAAAAAAAAg",
		PolicyID: "mfa-policy", PolicyVersion: 1, CorrelationID: "AAAAAAAAAAAAAAAAAAAAAQ"}
	original, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: registration.Operation})
	if err != nil {
		t.Fatal(err)
	}
	probe := &activeTOTPSubjectProbe{registration: registration, expected: original, subject: b.UserID}
	registry, err := NewContributorRegistry([]Contributor{probe})
	if err != nil {
		t.Fatal(err)
	}
	c := &Coordinator{registry: registry, trackMFAActiveTOTPSubjects: true}
	q, err := prepareClaim(original, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	plan := CommandPlan{Feature: &registration, SubjectType: "factor", CommandCounters: &CommandCounterPlan{PolicyVersion: 1, Fingerprint: [32]byte{1}}}
	return c, probe, original, q, plan
}

func TestActiveTOTPPreparationSubjectSelectsOnlyExactRegisteredNativeOwner(t *testing.T) {
	c, probe, command, q, plan := activeTOTPSubjectFixture(t)
	spec, _ := command.Feature()
	got, selected, err := c.activeTOTPPreparationSubject(command, q, spec.Binding, plan, 4, probe)
	if err != nil || !selected || got != "user-a" || probe.calls != 1 {
		t.Fatal("exact native subject was not selected", err)
	}
	foreign := &activeTOTPSubjectProbe{registration: probe.registration, expected: command, subject: "user-a"}
	if got, _, err := c.activeTOTPPreparationSubject(command, q, spec.Binding, plan, 4, foreign); err == nil || got != "" || foreign.calls != 0 {
		t.Fatal("descriptor alias supplied an association")
	}
}

func TestActiveTOTPPreparationSubjectRejectsMismatchedCandidate(t *testing.T) {
	for _, value := range []identity.UserID{"", "other-user", "user with space", " user-a"} {
		c, probe, command, q, plan := activeTOTPSubjectFixture(t)
		spec, _ := command.Feature()
		probe.subject = value
		if got, selected, err := c.activeTOTPPreparationSubject(command, q, spec.Binding, plan, 4, probe); err == nil || !selected || got != "" {
			t.Fatal("unmatched or noncanonical candidate became attribution")
		}
	}
}

func TestActiveTOTPPreparationSubjectNeverCallsGetterForUnselectedScope(t *testing.T) {
	for _, mode := range []string{"disabled", "profile", "operation", "schema", "contributor", "tenant", "command", "source", "anonymous", "actor", "otp"} {
		t.Run(mode, func(t *testing.T) {
			c, probe, command, q, plan := activeTOTPSubjectFixture(t)
			spec, _ := command.Feature()
			b, profile := spec.Binding, int16(4)
			switch mode {
			case "disabled":
				c.trackMFAActiveTOTPSubjects = false
			case "profile":
				profile = 2
			case "operation":
				plan.Feature.Operation.OperationID = "identity.mfa.totp-uri"
			case "schema":
				plan.Feature.Operation.SchemaID = "mfa-totp-enrollment-confirm"
			case "contributor":
				plan.Feature.Contributor.Version++
			case "tenant":
				q.tenant = "other"
			case "command":
				q.commandID = "AAAAAAAAAAAAAAAAAAAAAw"
			case "source":
				q.source = nil
			case "anonymous":
				b.AnonymousFlowID = "anonymous"
			case "actor":
				b.ActorID = "other"
			case "otp":
				plan.OTP = &OTPAttemptPlan{}
			}
			got, _, _ := c.activeTOTPPreparationSubject(command, q, b, plan, profile, probe)
			if got != "" || probe.calls != 0 {
				t.Fatal("unselected scope consulted a subject getter")
			}
		})
	}
}

// Only the nullable database result is supplied by this narrow row double.
// Real transaction rollback/order is exercised by the integration source.
type activeTOTPSubjectReadTx struct {
	pgx.Tx
	stored *string
}
type activeTOTPSubjectReadRow struct{ stored *string }

func (tx activeTOTPSubjectReadTx) QueryRow(context.Context, string, ...any) pgx.Row {
	return activeTOTPSubjectReadRow{stored: tx.stored}
}
func (row activeTOTPSubjectReadRow) Scan(dest ...any) error {
	if len(dest) != 1 {
		return invalidPreparation()
	}
	value, ok := dest[0].(**string)
	if !ok {
		return invalidPreparation()
	}
	*value = row.stored
	return nil
}

func TestActiveTOTPPreparationSubjectComparisonPreservesLegacyNullAndRejectsChangedSubject(t *testing.T) {
	exact, changed := "user-a", "other-user"
	for _, stored := range []*string{nil, &exact, &changed} {
		_, _, _, q, _ := activeTOTPSubjectFixture(t)
		tx := activeTOTPSubjectReadTx{stored: stored}
		err := checkActiveTOTPPreparationSubject(t.Context(), tx, q, "user-a")
		if (err == nil) != (stored == nil || *stored == "user-a") {
			t.Fatal("existing native attribution was ignored or legacy NULL was invented", err)
		}
	}
}
