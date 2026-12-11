package passwordpostgres

import (
	"context"
	"encoding/base64"
	"fmt"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

var _ interface {
	ListUserAnonymizePhoneResetCompletionOrigins(context.Context, pgx.Tx, kernel.UserAnonymizeCascadeScope, UserAnonymizeMaterialSelection, UserAnonymizePhoneResetCompletionOriginPage) (UserAnonymizePhoneResetCompletionOrigins, error)
} = (*Repository)(nil)

func TestUserAnonymizePhoneResetCompletionOriginPageValidation(t *testing.T) {
	raw := make([]byte, 16)
	raw[0] = 251
	canonical := identity.CommandID(base64.RawURLEncoding.EncodeToString(raw))
	for _, page := range []UserAnonymizePhoneResetCompletionOriginPage{
		{Limit: 1}, {Limit: 32, After: canonical},
	} {
		cursor, err := phoneResetCompletionOriginCursor(page)
		if err != nil || page.After != "" && !reflect.DeepEqual(cursor, raw) || page.After == "" && len(cursor) != 0 {
			t.Fatal("valid bounded page lost its native binary cursor", err)
		}
	}
	for _, page := range []UserAnonymizePhoneResetCompletionOriginPage{
		{}, {Limit: -1}, {Limit: 33}, {Limit: 1, After: "bad"},
		{Limit: 1, After: canonical + "=="}, {Limit: 1, After: "AAAAAAAAAAAAAAAAAAAAAA"},
	} {
		if cursor, err := phoneResetCompletionOriginCursor(page); err == nil || cursor != nil {
			t.Fatal("invalid page obtained an inspection cursor")
		}
	}
	var repository *Repository
	if got, err := repository.ListUserAnonymizePhoneResetCompletionOrigins(t.Context(), nil, kernel.UserAnonymizeCascadeScope{}, UserAnonymizeMaterialSelection{}, UserAnonymizePhoneResetCompletionOriginPage{Limit: 1}); err == nil || !reflect.DeepEqual(got, UserAnonymizePhoneResetCompletionOrigins{}) {
		t.Fatal("unconfigured work returned origin progress")
	}
}

func TestUserAnonymizePhoneResetCompletionOriginsRedacted(t *testing.T) {
	got := UserAnonymizePhoneResetCompletionOrigins{Commands: []identity.CommandID{"sensitive"}, NextCursor: "sensitive", HasMore: true}
	if fmt.Sprintf("%+v", got) != "passwordpostgres.UserAnonymizePhoneResetCompletionOrigins(redacted)" {
		t.Fatal("origin diagnostics exposed original command custody")
	}
}
