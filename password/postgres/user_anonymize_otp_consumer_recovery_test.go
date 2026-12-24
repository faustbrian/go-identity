package passwordpostgres

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// Uncomposed recoverers name no operation and refuse recovery.
func TestPasswordOTPConsumerRecoverersRefuseWithoutComposition(t *testing.T) {
	for name, r := range map[string]interface {
		UserAnonymizeOTPConsumerOperations() []identity.FeatureOperation
	}{
		"nil first password":   (*KeyedFirstPasswordService)(nil),
		"empty first password": &KeyedFirstPasswordService{},
	} {
		if ops := r.UserAnonymizeOTPConsumerOperations(); len(ops) != 0 {
			t.Fatal("an uncomposed recoverer named operations", name, ops)
		}
	}
	var invalid identity.InvalidInputError
	if _, err := (*KeyedFirstPasswordService)(nil).RecoverUserAnonymizeOTPConsumer(context.Background(), nil, kernel.UserAnonymizeCascadeScope{}, "", kernel.UserAnonymizeConsumerSelection{}, nil); !errors.As(err, &invalid) {
		t.Fatal("an uncomposed first password recoverer ran recovery", err)
	}
}
