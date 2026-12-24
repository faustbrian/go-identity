package mfapostgres

import (
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestOAuthLogoutStartIsAFactorFenceConsumer(t *testing.T) {
	op := kernel.OAuthLogoutStartOperation()
	b := identity.CommandBinding{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "tenant-a", UserID: "user-a", ActorID: "user-a", ActorKind: authorization.SubjectUser, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, RecordID: "session-a", PolicyID: "policy", PolicyVersion: 1, CorrelationID: "correlation"}
	if err := b.ValidateFor(op); err != nil {
		t.Fatal("invalid fixture", err)
	}
	f := kernel.FeatureRegistration{Operation: op, Contributor: kernel.OAuthLogoutStartDescriptor()}
	life := kernel.LifecyclePlan{EventType: "session.revoked.v1", BeforeVersion: 1, AfterVersion: 2}
	if !oauthLogoutStartFactorConsumer(b, f, life) || !nativeTOTPSessionFactorConsumer(b, f, life) {
		t.Fatal("the OAuth logout start is not admitted to the TOTP session fence")
	}
	for name, change := range map[string]func(*identity.CommandBinding, *kernel.FeatureRegistration, *kernel.LifecyclePlan){
		"foreign owner": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Contributor.Owner = "foreign"
		},
		"foreign op": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.OperationID = "identity.oauth.unlink"
		},
		"no record": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.RecordID = ""
		},
		"other event": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.EventType = "session.rotated.v1"
		},
		"version skip": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.AfterVersion = 3
		},
		"unversioned": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.BeforeVersion, l.AfterVersion = 0, 1
		},
		"later event slot": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.EventIndex = 1
		},
	} {
		cb, cf, cl := b, f, life
		change(&cb, &cf, &cl)
		if oauthLogoutStartFactorConsumer(cb, cf, cl) {
			t.Fatal(name, "admitted to the factor fence")
		}
	}
}
