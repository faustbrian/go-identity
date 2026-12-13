package apikey_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
)

func TestDeleteExpiredRequestBoundsAndRedaction(t *testing.T) {
	key, _ := identity.NewIdempotencyKey([]byte("expiry-batch-original"))
	r := apikey.DeleteExpiredRequest{Authentication: apikey.Authentication{TenantID: "tenant-a", Bearer: auth.NewBearerCredential("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE")}, IdempotencyKey: key, Limit: 500}
	if err := r.Validate(); err != nil {
		t.Fatal("valid native administrator intent rejected", err)
	}
	for _, change := range []func(*apikey.DeleteExpiredRequest){
		func(r *apikey.DeleteExpiredRequest) { r.Authentication = apikey.Authentication{} },
		func(r *apikey.DeleteExpiredRequest) { r.IdempotencyKey = identity.IdempotencyKey{} },
		func(r *apikey.DeleteExpiredRequest) { r.Limit = 0 },
		func(r *apikey.DeleteExpiredRequest) { r.Limit = 501 },
		func(r *apikey.DeleteExpiredRequest) { r.Cursor = strings.Repeat("a", 513) },
		func(r *apikey.DeleteExpiredRequest) { r.CorrelationID = strings.Repeat("a", 129) },
	} {
		bad := r
		change(&bad)
		if bad.Validate() == nil {
			t.Fatal("invalid administrator batch admitted")
		}
	}
	if _, err := json.Marshal(r); err == nil || strings.Contains(fmt.Sprintf("%+v", r), r.Authentication.Bearer.Token()) {
		t.Fatal("batch input disclosed bearer or original key")
	}
}
