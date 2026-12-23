package identity

import (
	"errors"
	"fmt"
	"testing"
)

func adminUserDeleteRequestFixture(t *testing.T) AdminUserDeleteRequest {
	t.Helper()
	key, err := NewIdempotencyKey([]byte("delete-1"))
	if err != nil {
		t.Fatal(err)
	}
	return AdminUserDeleteRequest{IdempotencyKey: key, Actor: "operator", Target: "target", Reason: "abuse", ExpectedUserVersion: 3, ExpectedAuthorityVersion: 4, ExpectedPrivacyEpoch: 1, ExpectedLegalHoldVersion: 1, RetentionPolicyVersion: 2}
}

func TestAdminUserDeleteRequestValidate(t *testing.T) {
	if err := adminUserDeleteRequestFixture(t).Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*AdminUserDeleteRequest){
		"no key":         func(r *AdminUserDeleteRequest) { r.IdempotencyKey = IdempotencyKey{} },
		"no target":      func(r *AdminUserDeleteRequest) { r.Target = "" },
		"spaced reason":  func(r *AdminUserDeleteRequest) { r.Reason = "two words" },
		"zero version":   func(r *AdminUserDeleteRequest) { r.ExpectedUserVersion = 0 },
		"max authority":  func(r *AdminUserDeleteRequest) { r.ExpectedAuthorityVersion = ^uint64(0) },
		"zero hold":      func(r *AdminUserDeleteRequest) { r.ExpectedLegalHoldVersion = 0 },
		"zero retention": func(r *AdminUserDeleteRequest) { r.RetentionPolicyVersion = 0 },
	} {
		r := adminUserDeleteRequestFixture(t)
		mutate(&r)
		if err := r.Validate(); !errors.As(err, new(InvalidInputError)) {
			t.Fatal(name, err)
		}
	}
}

func TestAdminUserDeleteResultValidateBindsRequest(t *testing.T) {
	r := adminUserDeleteRequestFixture(t)
	command, err := NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	cascade, err := NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	ok := AdminUserDeleteResult{CommandID: command, CascadeID: cascade, Generation: 1, UserVersion: 4, AuthorityVersion: 5, PrivacyEpoch: 2, LegalHoldVersion: 1, RetentionPolicyVersion: 2, Status: RevocationPending, ManifestVersion: DeletionManifestVersion}
	if err := ok.Validate(r); err != nil {
		t.Fatal(err)
	}
	stale := ok
	stale.AuthorityVersion = 4
	if stale.Validate(r) == nil {
		t.Fatal("unadvanced authority accepted")
	}
}

func TestAdminUserDeleteRequestFormatRedacts(t *testing.T) {
	if got := fmt.Sprintf("%v %+v", adminUserDeleteRequestFixture(t), adminUserDeleteRequestFixture(t)); got != "identity.AdminUserDeleteRequest(redacted) identity.AdminUserDeleteRequest(redacted)" {
		t.Fatal(got)
	}
}
