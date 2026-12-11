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
	ListUserAnonymizePasswordChangeOrigins(context.Context, pgx.Tx, kernel.UserAnonymizeCascadeScope, UserAnonymizeMaterialSelection, UserAnonymizePasswordChangeOriginPage) (UserAnonymizePasswordChangeOrigins, error)
} = (*Repository)(nil)

func TestUserAnonymizePasswordChangeOriginPageValidation(t *testing.T) {
	raw := make([]byte, 16)
	raw[0] = 251
	canonical := identity.CommandID(base64.RawURLEncoding.EncodeToString(raw))
	for _, page := range []UserAnonymizePasswordChangeOriginPage{
		{Limit: 1}, {Limit: 32, After: canonical},
	} {
		cursor, err := passwordChangeOriginCursor(page)
		if err != nil || page.After != "" && !reflect.DeepEqual(cursor, raw) || page.After == "" && len(cursor) != 0 {
			t.Fatal("valid bounded page lost its native binary cursor", err)
		}
	}
	for _, page := range []UserAnonymizePasswordChangeOriginPage{
		{}, {Limit: -1}, {Limit: 33}, {Limit: 1, After: "bad"},
		{Limit: 1, After: canonical + "=="}, {Limit: 1, After: "AAAAAAAAAAAAAAAAAAAAAA"},
	} {
		if cursor, err := passwordChangeOriginCursor(page); err == nil || cursor != nil {
			t.Fatal("invalid page obtained an inspection cursor")
		}
	}
	var repository *Repository
	if got, err := repository.ListUserAnonymizePasswordChangeOrigins(t.Context(), nil, kernel.UserAnonymizeCascadeScope{}, UserAnonymizeMaterialSelection{}, UserAnonymizePasswordChangeOriginPage{Limit: 1}); err == nil || !reflect.DeepEqual(got, UserAnonymizePasswordChangeOrigins{}) {
		t.Fatal("unconfigured work returned origin progress")
	}
}

func TestUserAnonymizePasswordChangeOriginsRedacted(t *testing.T) {
	got := UserAnonymizePasswordChangeOrigins{Commands: []identity.CommandID{"sensitive"}, NextCursor: "sensitive", HasMore: true}
	if fmt.Sprintf("%+v", got) != "passwordpostgres.UserAnonymizePasswordChangeOrigins(redacted)" {
		t.Fatal("origin diagnostics exposed original command custody")
	}
}
