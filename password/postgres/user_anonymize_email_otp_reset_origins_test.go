package passwordpostgres

import (
	"context"
	"reflect"
	"testing"

	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestEmailOTPResetOriginSelectionRequiresNativeOwner(t *testing.T) {
	var repository *Repository
	if got, err := repository.ListUserAnonymizeEmailOTPResetRequestOrigins(context.Background(), nil, kernel.UserAnonymizeCascadeScope{}, UserAnonymizeMaterialSelection{}, UserAnonymizePasswordResetRequestOriginPage{Limit: 1}); err == nil || !reflect.DeepEqual(got, UserAnonymizePasswordResetRequestOrigins{}) {
		t.Fatal("selected request origins escaped native admission")
	}
	if got, err := repository.ListUserAnonymizeEmailOTPResetCompletionOrigins(context.Background(), nil, kernel.UserAnonymizeCascadeScope{}, UserAnonymizeMaterialSelection{}, UserAnonymizePasswordResetCompletionOriginPage{Limit: 1}); err == nil || !reflect.DeepEqual(got, UserAnonymizePasswordResetCompletionOrigins{}) {
		t.Fatal("selected completion origins escaped native admission")
	}
}
