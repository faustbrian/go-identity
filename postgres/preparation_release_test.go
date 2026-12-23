package postgres

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

type releaseOptIn struct {
	FeaturePreparationContributor
	selected bool
}

func (r releaseOptIn) ReleasesRefusedPreparation(identity.FeatureOperation) bool { return r.selected }

func TestReleasableRefusalIsKernelAllowlisted(t *testing.T) {
	command := func(op identity.FeatureOperation) identity.Command {
		t.Helper()
		b, _, _ := otpSendCaptchaPreparationFixture(t, op == otpSendPreAuthSuppressedOperation())
		b.OperationID, b.SchemaID, b.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
		if op.RecordRequirement == identity.FeatureRecordOmitted {
			b.RecordID = ""
		} else if b.RecordID == "" {
			b.RecordID = "AwMDAwMDAwMDAwMDAwMDAw"
		}
		if op.SubjectRequirement == identity.FeatureSubjectUser {
			b.UserID, b.AnonymousFlowID = "user", ""
		}
		return featureCodecCommand(t, identity.FeatureCommandSpec{Binding: b, Operation: op})
	}
	refused := PreparationRefusedError{}
	for _, op := range []identity.FeatureOperation{otpSendPreAuthOperation(), otpSendPreAuthSuppressedOperation()} {
		c := command(op)
		if !releasableRefusal(releaseOptIn{selected: true}, c, refused) {
			t.Fatal("allowlisted opted-in refusal not releasable", op.SchemaID)
		}
		if releasableRefusal(releaseOptIn{selected: false}, c, refused) || releasableRefusal(releaseOptIn{selected: true}, c, identity.ForbiddenError{}) || releasableRefusal(releaseOptIn{selected: true}, c, errors.New("outage")) {
			t.Fatal("refusal released without opt-in or a definite refusal", op.SchemaID)
		}
		var forbidden identity.ForbiddenError
		if !errors.As(error(refused), &forbidden) {
			t.Fatal("refusal is not a definite ForbiddenError")
		}
	}
	session := otpSendPreAuthOperation()
	session.SchemaID, session.SubjectRequirement = "identity-otp-send", identity.FeatureSubjectUser
	foreign := anonymousCreationOperation()
	for _, op := range []identity.FeatureOperation{session, foreign} {
		if releasableRefusal(releaseOptIn{selected: true}, command(op), refused) {
			t.Fatal("an owner opted a non-allowlisted operation into release", op.SchemaID)
		}
	}
}
