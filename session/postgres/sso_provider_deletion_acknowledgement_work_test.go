package postgres

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestSSOProviderDeletionAcknowledgementWorkRejectsAbsentInvocation(t *testing.T) {
	cascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	scope := SSOProviderDeletionAcknowledgementScope{
		OrganizationID: "owner-org", ProviderID: "retired-provider", CascadeID: cascade, Generation: 1,
	}
	var r Repository
	receipt, err := r.ObserveSSOProviderDeletionAcknowledgementInWork(t.Context(), kernel.Work{}, nil, identity.Command{}, scope, nil)
	var invalid identity.InvalidInputError
	if !errors.As(err, &invalid) || receipt.Acknowledgement.Valid() || receipt.CommandID != "" {
		t.Fatal("a caller without the exact protected Work must receive no receipt", err)
	}
}
