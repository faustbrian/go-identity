package apikey_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
)

func TestAdministrativeRevocationRequiresExactTargetAndVersion(t *testing.T) {
	key, err := identity.NewIdempotencyKey([]byte("administrative-revoke-original"))
	if err != nil {
		t.Fatal(err)
	}
	r := apikey.AdministrativeRevocation{Authentication: metadataAuthentication(), UserID: "target-user", KeyID: "key-a", ExpectedVersion: 3, IdempotencyKey: key, Network: "192.0.2.44"}
	if r.Validate() != nil {
		t.Fatal("exact administrator revocation target rejected")
	}
	for _, change := range []func(*apikey.AdministrativeRevocation){
		func(r *apikey.AdministrativeRevocation) { r.UserID = "" },
		func(r *apikey.AdministrativeRevocation) { r.UserID = "invalid target" },
		func(r *apikey.AdministrativeRevocation) { r.ExpectedVersion = 0 },
		func(r *apikey.AdministrativeRevocation) { r.ExpectedVersion = ^uint64(0) },
		func(r *apikey.AdministrativeRevocation) { r.IdempotencyKey = identity.IdempotencyKey{} },
		func(r *apikey.AdministrativeRevocation) { r.Authentication = apikey.Authentication{} },
	} {
		bad := r
		change(&bad)
		if !errors.Is(bad.Validate(), apikey.ErrInvalid) {
			t.Fatal("ambiguous administrator revocation admitted")
		}
	}
	if _, err := json.Marshal(r); !errors.Is(err, apikey.ErrDisclosure) {
		t.Fatal("administrator revocation exported bearer")
	}
	if strings.Contains(fmt.Sprintf("%+v", r), r.Authentication.Bearer.Token()) {
		t.Fatal("administrator revocation diagnostics exposed bearer")
	}
}
