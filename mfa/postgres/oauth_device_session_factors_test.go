package mfapostgres

import (
	"testing"

	"github.com/faustbrian/go-identity/session"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func oauthDeviceFactorScope(operation, event string, before uint64) (identity.CommandBinding, kernel.FeatureRegistration, kernel.LifecyclePlan) {
	f := kernel.FeatureRegistration{
		Contributor: kernel.ContributorDescriptor{Owner: "oauth-server/postgres", ContractID: "identity.oauth-server", Version: 1},
		Operation: identity.FeatureOperation{Owner: "oauth-server/device", OperationID: operation,
			SchemaID: operation + ".native-device-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
	}
	b := identity.CommandBinding{CommandID: "AAAAAAAAAAAAAAAAAAAAAQ", TenantID: "tenant-a", OperationID: operation,
		SchemaID: f.Operation.SchemaID, SchemaVersion: 1, RecordID: "device-a", PolicyID: "oauth-policy", PolicyVersion: 1, CorrelationID: "AAAAAAAAAAAAAAAAAAAAAQ"}
	if operation == "identity.oauth-server.device-approve" || operation == "identity.oauth-server.device-deny" {
		b.UserID, b.ActorID, b.ActorKind = "user-a", "user-a", authorization.SubjectUser
	} else {
		f.Operation.SubjectRequirement = identity.FeatureSubjectAnonymousFlow
		b.AnonymousFlowID, b.ActorID, b.ActorKind = "device-a", "screen-client", authorization.SubjectServiceAccount
	}
	return b, f, kernel.LifecyclePlan{EventType: event, BeforeVersion: before, AfterVersion: before + 1}
}

// The device fence admits only the three device lifecycles that grant
// access; denial, cancellation, expiry and empty polls only reduce access.
func TestOAuthDeviceFactorConsumerAdmitsOnlyGrantingLifecycles(t *testing.T) {
	admitted := []struct {
		operation, event string
		before           uint64
	}{
		{"identity.oauth-server.device-authorize", "oauth_device.created.v1", 0},
		{"identity.oauth-server.device-approve", "grant.authorized.v1", 3},
		{"identity.oauth-server.device-token", "grant.code_exchanged.v1", 4},
	}
	for _, c := range admitted {
		b, f, life := oauthDeviceFactorScope(c.operation, c.event, c.before)
		if !oauthDeviceFactorConsumer(b, f, life) {
			t.Fatal("granting device lifecycle refused", c.operation)
		}
	}
	for name, c := range map[string]struct {
		operation, event string
		edit             func(*identity.CommandBinding, *kernel.FeatureRegistration, *kernel.LifecyclePlan)
	}{
		"deny":             {"identity.oauth-server.device-deny", "oauth_device.denied.v1", nil},
		"empty poll":       {"identity.oauth-server.device-token", "oauth_device.polled.v1", nil},
		"cancel":           {"identity.oauth-server.device-token", "oauth_device.cancelled.v1", nil},
		"expiry":           {"identity.oauth-server.device-token", "oauth_device.expired.v1", nil},
		"approve at token": {"identity.oauth-server.device-token", "grant.authorized.v1", nil},
		"token at approve": {"identity.oauth-server.device-approve", "grant.code_exchanged.v1", nil},
		"issuer operation": {"identity.oauth-server.token", "grant.code_exchanged.v1", nil},
		"issuer contributor": {"identity.oauth-server.device-approve", "grant.authorized.v1", func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Contributor.ContractID = "identity.session.store"
		}},
		"operation owner": {"identity.oauth-server.device-approve", "grant.authorized.v1", func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.Owner = "oauth-server"
		}},
		"schema": {"identity.oauth-server.device-token", "grant.code_exchanged.v1", func(b *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.SchemaID, b.SchemaID = "identity.oauth-server.device-token.public-password-v1", "identity.oauth-server.device-token.public-password-v1"
		}},
		"named token subject": {"identity.oauth-server.device-token", "grant.code_exchanged.v1", func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.SubjectRequirement = identity.FeatureSubjectRequirement(0)
		}},
		"record": {"identity.oauth-server.device-approve", "grant.authorized.v1", func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.RecordID = ""
		}},
		"event index": {"identity.oauth-server.device-approve", "grant.authorized.v1", func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.EventIndex = 1
		}},
		"nonsequential": {"identity.oauth-server.device-approve", "grant.authorized.v1", func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.AfterVersion = l.BeforeVersion + 2
		}},
		"overflow": {"identity.oauth-server.device-approve", "grant.authorized.v1", func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.BeforeVersion, l.AfterVersion = ^uint64(0), 0
		}},
	} {
		t.Run(name, func(t *testing.T) {
			b, f, life := oauthDeviceFactorScope(c.operation, c.event, 3)
			if c.edit != nil {
				c.edit(&b, &f, &life)
			}
			if oauthDeviceFactorConsumer(b, f, life) {
				t.Fatal("non-granting device Work acquired factor authority")
			}
		})
	}
}

// Approval must run as the source session's own human; issuance and polling
// must run as a client on the device's anonymous flow, naming no user.
func TestOAuthDeviceSessionBindingTiesTheCommandToItsSource(t *testing.T) {
	source := session.SessionSpec{TenantID: "tenant-a", UserID: "user-a"}
	for _, op := range []string{"identity.oauth-server.device-approve", "identity.oauth-server.device-authorize", "identity.oauth-server.device-token"} {
		b, f, _ := oauthDeviceFactorScope(op, "", 0)
		if !oauthDeviceSessionBinding(b, f, source) {
			t.Fatal("source-bound device command refused", op)
		}
		foreign := source
		foreign.TenantID = "tenant-b"
		if oauthDeviceSessionBinding(b, f, foreign) {
			t.Fatal("device command crossed tenants", op)
		}
	}
	for name, edit := range map[string]func(*identity.CommandBinding){
		"other human":    func(b *identity.CommandBinding) { b.UserID, b.ActorID = "user-b", "user-b" },
		"other actor":    func(b *identity.CommandBinding) { b.ActorID = "user-b" },
		"client actor":   func(b *identity.CommandBinding) { b.ActorKind = authorization.SubjectServiceAccount },
		"anonymous flow": func(b *identity.CommandBinding) { b.AnonymousFlowID = "device-a" },
		"unnamed user":   func(b *identity.CommandBinding) { b.UserID = "" },
	} {
		b, f, _ := oauthDeviceFactorScope("identity.oauth-server.device-approve", "", 0)
		edit(&b)
		if oauthDeviceSessionBinding(b, f, source) {
			t.Fatal("approval bound to the wrong human", name)
		}
	}
	for name, edit := range map[string]func(*identity.CommandBinding){
		"named user":   func(b *identity.CommandBinding) { b.UserID = "user-a" },
		"human actor":  func(b *identity.CommandBinding) { b.ActorKind = authorization.SubjectUser },
		"no client":    func(b *identity.CommandBinding) { b.ActorID = "" },
		"no flow":      func(b *identity.CommandBinding) { b.AnonymousFlowID = "" },
		"foreign flow": func(b *identity.CommandBinding) { b.RecordID = "device-b" },
	} {
		for _, op := range []string{"identity.oauth-server.device-authorize", "identity.oauth-server.device-token"} {
			b, f, _ := oauthDeviceFactorScope(op, "", 0)
			edit(&b)
			if oauthDeviceSessionBinding(b, f, source) {
				t.Fatal("client device command bound to the wrong flow or actor", name, op)
			}
		}
	}
}
