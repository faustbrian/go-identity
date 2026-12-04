package postgres

import (
	"context"
	"errors"
	"math"
	"strconv"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func providerInfoRequestFixture() ProviderInfoRequest {
	return ProviderInfoRequest{TenantID: "tenant", Account: "account", Caller: authorization.DecisionContext{
		PolicyRevision: 1, Request: authorization.Request{
			Tenant: "tenant", Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: "user"},
			Action: "identity.account.provider-info", Resource: authorization.Resource{Type: "identity.account", ID: "account"},
		},
	}}
}

func TestProviderInfoRequestRequiresExactSelfAccountScope(t *testing.T) {
	r := providerInfoRequestFixture()
	if err := r.validateScope(); err != nil {
		t.Fatal("valid native read scope", err)
	}
	for name, change := range map[string]func(*ProviderInfoRequest){
		"tenant":          func(r *ProviderInfoRequest) { r.Caller.Request.Tenant = "other" },
		"account":         func(r *ProviderInfoRequest) { r.Caller.Request.Resource.ID = "other" },
		"resource":        func(r *ProviderInfoRequest) { r.Caller.Request.Resource.Type = "identity.user" },
		"operation":       func(r *ProviderInfoRequest) { r.Caller.Request.Action = "identity.account.get" },
		"actor kind":      func(r *ProviderInfoRequest) { r.Caller.Request.Subject.Kind = authorization.SubjectServiceAccount },
		"missing actor":   func(r *ProviderInfoRequest) { r.Caller.Request.Subject.ID = "" },
		"missing account": func(r *ProviderInfoRequest) { r.Account = "" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := r
			change(&changed)
			if err := changed.validateScope(); err == nil {
				t.Fatal("read accepted a different or incomplete scope")
			}
		})
	}
}

func TestProviderInfoFailsClosedWithoutNativeComposition(t *testing.T) {
	for _, owner := range []*LinkService{nil, {}} {
		out, err := owner.ProviderInfo(context.Background(), providerInfoRequestFixture())
		var invalid identity.InvalidInputError
		if !errors.As(err, &invalid) || out != (ProviderInfoResult{}) {
			t.Fatal("unconfigured owner returned provider metadata", err)
		}
	}
}

func TestProviderInfoTokenVersionKeepsExactUint64AndRejectsInvalidStorage(t *testing.T) {
	for _, version := range []uint64{1, 2, 1 << 53, math.MaxUint64} {
		got, err := parseProviderInfoTokenVersion(strconv.FormatUint(version, 10))
		if err != nil || got != version {
			t.Fatal("stored token version lost precision", version, err)
		}
	}
	for _, raw := range []string{"", "0", "-1", "+1", "01", "1.0", "18446744073709551616"} {
		if got, err := parseProviderInfoTokenVersion(raw); err == nil || got != 0 {
			t.Fatal("invalid stored version was disclosed", raw, err)
		}
	}
}
