package session_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func TestVersionedSessionListUsesSameAuthorizedBoundedPage(t *testing.T) {
	primary, input, _, observed, _, _ := validationFixture(t)
	actor, _ := observed.Session.Bindings()
	row := listRecord(t, observed.Session, "sibling", func(s *session.SessionSpec) { setListVersion(t, s, 17) })
	reads, admissions := 0, 0
	pages := sessionPageReader(func(ctx context.Context, q session.SessionPageQuery) (session.SessionPage, error) {
		reads++
		if admissions != 1 || ctx.Err() != nil || q.TenantID != actor.TenantID || q.UserID != actor.UserID || q.Audience != actor.Audience || q.Limit != 1 || q.AfterSessionID != "" {
			t.Fatal("versioned projection escaped the original admitted bounded owner scope")
		}
		return session.SessionPage{Entries: []session.SessionListEntry{{Session: row, Label: "other browser"}}, HasMore: true}, nil
	})
	service, err := session.NewListService(primary, pages, session.ListConfig{Authorization: allowListPolicy(), PolicyRevision: 1, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	out, err := service.ListVersionedWithAdmission(t.Context(), session.ListRequest{TenantID: input.TenantID, Credential: input.Credential, CorrelationID: "versioned-list", Limit: 1}, func(_ context.Context, user identity.UserID) error {
		admissions++
		if user != actor.UserID {
			t.Fatal("quota subject was not the authenticated owner")
		}
		return nil
	})
	if err != nil || reads != 1 || admissions != 1 || len(out.Sessions) != 1 || out.Sessions[0].SessionID != "sibling" || out.Sessions[0].Version != 17 || out.Sessions[0].Current || out.NextCursor == "" || out.AdmissionExpiresAt.IsZero() {
		t.Fatal("versioned sibling inventory did not retain its exact checked row version", err, reads)
	}
	for _, value := range []any{out, out.VersionedListResult, out.Sessions[0]} {
		if _, err := json.Marshal(value); !errors.Is(err, session.ErrSecretSerialization) {
			t.Fatal("implicit versioned export", err)
		}
		if strings.Contains(fmt.Sprintf("%+v", value), "sibling") {
			t.Fatal("versioned formatting exposed identifying data")
		}
	}
}

func TestVersionedSessionListRejectsForeignOrExpiredPageWithoutDisclosure(t *testing.T) {
	for _, mode := range []string{"foreign-tenant", "foreign-user", "foreign-audience", "expired-admission", "current-substituted", "panic"} {
		t.Run(mode, func(t *testing.T) {
			primary, input, clock, observed, _, _ := validationFixture(t)
			pages := sessionPageReader(func(context.Context, session.SessionPageQuery) (session.SessionPage, error) {
				row := listRecord(t, observed.Session, "sibling", func(s *session.SessionSpec) {
					setListVersion(t, s, 17)
					switch mode {
					case "foreign-tenant":
						s.TenantID = "other"
					case "foreign-user":
						s.UserID = "other"
					case "foreign-audience":
						s.Audience = "other"
					}
				})
				switch mode {
				case "expired-admission":
					clock.now = observed.ValidUntil
				case "current-substituted":
					spec, _ := observed.Session.Bindings()
					row = listRecord(t, observed.Session, spec.SessionID, func(s *session.SessionSpec) { setListVersion(t, s, s.Version+1) })
				case "panic":
					panic("private page detail")
				}
				return session.SessionPage{Entries: []session.SessionListEntry{{Session: row}}}, nil
			})
			service, err := session.NewListService(primary, pages, session.ListConfig{Authorization: allowListPolicy(), PolicyRevision: 1, MaximumDuration: time.Second})
			if err != nil {
				t.Fatal(err)
			}
			out, err := service.ListVersioned(t.Context(), session.ListRequest{TenantID: input.TenantID, Credential: input.Credential, CorrelationID: "versioned-list", Limit: 1})
			if err == nil || out.Sessions != nil || out.NextCursor != "" {
				t.Fatal("invalid page exposed versioned metadata", err)
			}
		})
	}
}

func setListVersion(t *testing.T, spec *session.SessionSpec, version uint64) {
	t.Helper()
	authority, err := spec.Authority.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	authority.Session.Version = version
	spec.Authority, err = session.NewAuthoritySnapshot(authority)
	if err != nil {
		t.Fatal(err)
	}
	spec.Version = version
}
