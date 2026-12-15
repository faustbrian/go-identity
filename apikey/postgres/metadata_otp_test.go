package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/faustbrian/go-identity/apikey"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

func TestOTPMetadataRejectsAbsentNativeOwner(t *testing.T) {
	for _, owner := range []*Service{nil, {}} {
		if reader, err := NewOTPMetadataService(owner, sessionpg.OTPSessionServiceConfig{}); reader != nil || !errors.Is(err, apikey.ErrInvalid) {
			t.Fatal("absent native owner constructed an OTP reader", err)
		}
	}
	for _, reader := range []*OTPMetadataService{nil, {}} {
		if out, err := reader.Get(context.Background(), apikey.GetRequest{}); !errors.Is(err, apikey.ErrInvalid) || out.Record.ID != "" {
			t.Fatal("unbound OTP reader disclosed a record", err)
		}
		if out, err := reader.List(context.Background(), apikey.ListRequest{}); !errors.Is(err, apikey.ErrInvalid) || out.Records != nil || out.NextCursor != "" {
			t.Fatal("unbound OTP reader disclosed a page", err)
		}
	}
}

func TestOTPMetadataServiceRedactsBorrowedOwner(t *testing.T) {
	for _, verb := range []string{"%v", "%+v", "%#v"} {
		if text := fmt.Sprintf(verb, OTPMetadataService{}); !strings.Contains(text, "redacted") {
			t.Fatal("OTP metadata reader disclosed its owner composition")
		}
	}
	if _, err := json.Marshal(OTPMetadataService{}); !errors.Is(err, apikey.ErrDisclosure) {
		t.Fatal("OTP metadata reader serialized owner composition", err)
	}
}
