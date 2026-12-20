package identitytest_test

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

// directoryTranscript is a scripted port in the toolkit's own tests. It is not
// a database adapter and does not establish a native store's conformance.
type directoryTranscript struct {
	get  func(context.Context, identity.GetUserQuery) (identity.User, error)
	list func(context.Context, identity.ListUsersQuery) (identity.UserPage, error)
}

func (d *directoryTranscript) Get(ctx context.Context, q identity.GetUserQuery) (identity.User, error) {
	return d.get(ctx, q)
}

func (d *directoryTranscript) List(ctx context.Context, q identity.ListUsersQuery) (identity.UserPage, error) {
	return d.list(ctx, q)
}

func directoryReadTranscript(t testing.TB, seed identitytest.StoreConformanceSeed) *directoryTranscript {
	t.Helper()
	if seed.Users[0].ID <= seed.Users[1].ID || seed.Users[0].TenantID != seed.TenantID || seed.Users[1].TenantID != seed.TenantID {
		t.Fatal("seed must contain two independent users in reverse directory order")
	}
	for _, u := range seed.Users {
		if u.Validate(seed.TenantID) != nil || u.Status != identity.StatusActive || u.Version != 1 {
			t.Fatal("invalid synthetic directory fixture")
		}
	}
	snapshot, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	cursor, err := identity.NewCursor(snapshot, 1)
	if err != nil {
		t.Fatal(err)
	}
	var expires time.Time
	return &directoryTranscript{
		get: func(_ context.Context, q identity.GetUserQuery) (identity.User, error) {
			for _, user := range seed.Users {
				if q.TenantID == user.TenantID && q.UserID == user.ID && len(q.Fields) == 0 {
					return user, nil
				}
			}
			t.Fatal("unexpected directory query")
			return identity.User{}, identity.ErrUserAbsent
		},
		list: func(_ context.Context, q identity.ListUsersQuery) (identity.UserPage, error) {
			if q.TenantID != seed.TenantID || q.Limit != 1 || len(q.Fields) != 0 || !slices.Equal(q.Filters.Statuses, []identity.Status{identity.StatusActive}) || q.Filters.IdentifierKind != "" || q.Filters.CanonicalIdentifier != "" || !q.ExpiresAt.After(time.Now()) {
				t.Fatal("unexpected directory page query")
			}
			switch q.Cursor {
			case identity.Cursor{}:
				if !expires.IsZero() {
					t.Fatal("first page was restarted")
				}
				expires = q.ExpiresAt
				return identity.UserPage{Users: []identity.User{seed.Users[1]}, Next: cursor}, nil
			case cursor:
				if !q.ExpiresAt.Equal(expires) {
					t.Fatal("continuation changed the original expiry")
				}
				return identity.UserPage{Users: []identity.User{seed.Users[0]}}, nil
			default:
				t.Fatal("continuation changed the original cursor")
				return identity.UserPage{}, nil
			}
		},
	}
}

func TestIdentitytestStoreConformanceParallelFactoryOwnership(t *testing.T) {
	const parallel = 4
	seeds := make(chan identitytest.StoreConformanceSeed, parallel)
	cleaned := make(chan identity.TenantID, parallel)
	t.Run("fixtures", func(t *testing.T) {
		for i := 0; i < parallel; i++ {
			t.Run("directory", func(t *testing.T) {
				t.Parallel()
				factory := func(owner testing.TB, ctx context.Context, seed identitytest.StoreConformanceSeed) (identity.UserDirectoryRepository, error) {
					if owner != t {
						t.Fatal("resource owner is not the individual test")
					}
					if _, bounded := ctx.Deadline(); !bounded {
						t.Fatal("factory context has no deadline")
					}
					for _, user := range seed.Users {
						if _, err := identity.ParseSubjectID(string(user.ID)); err != nil {
							t.Fatal("default capability changed its canonical SubjectID seed")
						}
					}
					owner.Cleanup(func() { cleaned <- seed.TenantID })
					seeds <- seed
					return directoryReadTranscript(owner, seed), nil
				}
				if err := identitytest.IdentitytestStoreConformance(t, t.Context(), identitytest.StoreConformanceDirectoryReads, factory); err != nil {
					t.Fatal(err)
				}
			})
		}
	})
	close(seeds)
	close(cleaned)
	tenants := make(map[identity.TenantID]bool)
	users := make(map[identity.UserID]bool)
	for seed := range seeds {
		if tenants[seed.TenantID] || users[seed.Users[0].ID] || users[seed.Users[1].ID] {
			t.Fatal("parallel fixture identities collided")
		}
		tenants[seed.TenantID] = true
		users[seed.Users[0].ID], users[seed.Users[1].ID] = true, true
	}
	for tenant := range cleaned {
		if !tenants[tenant] {
			t.Fatal("cleanup targeted an unowned or already-cleaned fixture")
		}
		delete(tenants, tenant)
	}
	if len(tenants) != 0 || len(users) != 2*parallel {
		t.Fatal("parallel fixture did not establish and clean exactly two distinct users per test")
	}
}

func TestIdentitytestStoreConformanceDetectsWrongDirectoryData(t *testing.T) {
	for _, tc := range []struct {
		name            string
		want            string
		breakTranscript func(*directoryTranscript)
	}{
		{"wrong second get version", "get", func(d *directoryTranscript) {
			original := d.get
			reads := 0
			d.get = func(ctx context.Context, q identity.GetUserQuery) (identity.User, error) {
				user, err := original(ctx, q)
				reads++
				if reads == 2 {
					user.Version++
				}
				return user, err
			}
		}},
		{"wrong first page data", "first page", func(d *directoryTranscript) {
			original := d.list
			d.list = func(ctx context.Context, q identity.ListUsersQuery) (identity.UserPage, error) {
				page, err := original(ctx, q)
				page.Users[0].Version++
				return page, err
			}
		}},
		{"missing continuation", "first page", func(d *directoryTranscript) {
			original := d.list
			d.list = func(ctx context.Context, q identity.ListUsersQuery) (identity.UserPage, error) {
				page, err := original(ctx, q)
				page.Next = identity.Cursor{}
				return page, err
			}
		}},
		{"incorrect terminal page", "second page", func(d *directoryTranscript) {
			original := d.list
			d.list = func(ctx context.Context, q identity.ListUsersQuery) (identity.UserPage, error) {
				page, err := original(ctx, q)
				if q.Cursor != (identity.Cursor{}) {
					page.Users = nil
				}
				return page, err
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			factory := func(owner testing.TB, _ context.Context, seed identitytest.StoreConformanceSeed) (identity.UserDirectoryRepository, error) {
				fixture := directoryReadTranscript(owner, seed)
				tc.breakTranscript(fixture)
				return fixture, nil
			}
			err := identitytest.IdentitytestStoreConformance(t, t.Context(), identitytest.StoreConformanceDirectoryReads, factory)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("conformance failure not identified: %v", err)
			}
		})
	}
}

func TestIdentitytestStoreConformanceRejectsInvalidInput(t *testing.T) {
	factory := func(testing.TB, context.Context, identitytest.StoreConformanceSeed) (identity.UserDirectoryRepository, error) {
		t.Fatal("invalid input opened a fixture")
		return nil, nil
	}
	var nilOwner *testing.T
	for _, tc := range []struct {
		name       string
		owner      testing.TB
		ctx        context.Context
		capability identitytest.StoreConformanceCapability
		factory    identitytest.StoreConformanceFactory
	}{
		{"absent owner", nilOwner, t.Context(), identitytest.StoreConformanceDirectoryReads, factory},
		{"absent context", t, nil, identitytest.StoreConformanceDirectoryReads, factory},
		{"undeclared capability", t, t.Context(), 0, factory},
		{"unknown capability", t, t.Context(), 99, factory},
		{"absent factory", t, t.Context(), identitytest.StoreConformanceDirectoryReads, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var invalid identity.InvalidInputError
			if err := identitytest.IdentitytestStoreConformance(tc.owner, tc.ctx, tc.capability, tc.factory); !errors.As(err, &invalid) {
				t.Fatal("invalid conformance input was not rejected")
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := identitytest.IdentitytestStoreConformance(t, ctx, identitytest.StoreConformanceDirectoryReads, factory); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled input did not preserve cancellation")
	}
	t.Run("owner already cleaning up", func(t *testing.T) {
		t.Cleanup(func() {
			opened := false
			factory := func(testing.TB, context.Context, identitytest.StoreConformanceSeed) (identity.UserDirectoryRepository, error) {
				opened = true
				return nil, nil
			}
			err := identitytest.IdentitytestStoreConformance(t, context.Background(), identitytest.StoreConformanceDirectoryReads, factory)
			if opened || !errors.Is(err, context.Canceled) {
				t.Fatal("canceled test owner admitted fixture setup")
			}
		})
	})
}

func TestIdentitytestStoreConformancePartialSetupAndCancellationCleanup(t *testing.T) {
	for _, tc := range []string{"factory failure", "typed nil store", "cancellation"} {
		cleaned := false
		var fixtureDir string
		t.Run(tc, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			factory := func(owner testing.TB, _ context.Context, _ identitytest.StoreConformanceSeed) (identity.UserDirectoryRepository, error) {
				fixtureDir = owner.TempDir()
				owner.Cleanup(func() { cleaned = true })
				switch tc {
				case "factory failure":
					return nil, errors.New("synthetic factory diagnostic must not escape")
				case "typed nil store":
					var fixture *directoryTranscript
					return fixture, nil
				default:
					cancel()
					return &directoryTranscript{}, nil
				}
			}
			err := identitytest.IdentitytestStoreConformance(t, ctx, identitytest.StoreConformanceDirectoryReads, factory)
			if err == nil || strings.Contains(err.Error(), "synthetic factory diagnostic") {
				t.Fatal("invalid fixture result was accepted or disclosed")
			}
			if tc == "cancellation" && !errors.Is(err, context.Canceled) {
				t.Fatal("cancellation was not preserved")
			}
			if cleaned {
				t.Fatal("suite took over factory-owned test cleanup")
			}
		})
		if !cleaned {
			t.Fatal("cleanup did not run at the fixture test boundary")
		}
		if _, err := os.Stat(fixtureDir); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("factory-owned temporary resource survived the test boundary")
		}
	}
}
