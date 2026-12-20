package apikey_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
)

func TestAdministratorMetadataRequestsRequireExactBoundedTarget(t *testing.T) {
	bearer := auth.NewBearerCredential(strings.Repeat("A", 43))
	a := apikey.Authentication{TenantID: "tenant-a", Bearer: bearer}
	get := apikey.AdministrativeGetRequest{Authentication: a, UserID: "target-user", KeyID: "key-a"}
	list := apikey.AdministrativeListRequest{Authentication: a, UserID: "target-user", Limit: 1}
	if get.Validate() != nil || list.Validate() != nil {
		t.Fatal("bounded explicit administrator target denied")
	}
	for _, target := range []string{"", "invalid user", strings.Repeat("u", 129)} {
		get.UserID, list.UserID = identity.UserID(target), identity.UserID(target)
		if !errors.Is(get.Validate(), apikey.ErrInvalid) || !errors.Is(list.Validate(), apikey.ErrInvalid) {
			t.Fatal("ambiguous administrator target admitted")
		}
	}
	if _, err := json.Marshal(get); !errors.Is(err, apikey.ErrDisclosure) {
		t.Fatal("administrative request exported bearer")
	}
	if strings.Contains(fmt.Sprintf("%+v", list), bearer.Token()) {
		t.Fatal("administrative request formatting exposed bearer")
	}
}
