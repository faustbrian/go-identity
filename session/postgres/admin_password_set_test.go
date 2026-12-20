package postgres

import (
	"context"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestAdminPasswordSetEffectRequiresBoundedNativeOwner(t *testing.T) {
	for _, c := range []Config{{Schema: "session_store"}, {Schema: "session_store", MaximumDuration: 2 * time.Minute}} {
		if effect, err := NewAdminPasswordSetEffect(c, 100); err == nil || effect != nil {
			t.Fatal("unbounded session effect admitted")
		}
	}
	for _, maximum := range []uint32{0, 100001} {
		if effect, err := NewAdminPasswordSetEffect(Config{Schema: "session_store", MaximumDuration: time.Second}, maximum); err == nil || effect != nil {
			t.Fatal("unbounded whole-set cap admitted")
		}
	}
	effect, err := NewAdminPasswordSetEffect(Config{Schema: "session_store", MaximumDuration: time.Second}, 100)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := effect.Apply(context.Background(), kernel.Work{}, nil, identity.Command{}); err == nil {
		t.Fatal("session effect accepted absent native authority")
	}
}
