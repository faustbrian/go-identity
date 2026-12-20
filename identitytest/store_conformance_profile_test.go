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

// profileConformanceTranscript is a scripted, test-only consumer port. It is
// not a native repository or an implementation of the profile lifecycle.
type profileConformanceTranscript struct {
	directoryTranscript
	profile               func(context.Context, identity.ProfileQuery) (identity.ProfileRecord, error)
	gets, lists, profiles int
}

func (d *profileConformanceTranscript) GetProfile(ctx context.Context, q identity.ProfileQuery) (identity.ProfileRecord, error) {
	return d.profile(ctx, q)
}

func newProfileConformanceTranscript(t testing.TB, seed identitytest.StoreConformanceProfileSeed) *profileConformanceTranscript {
	t.Helper()
	if seed.User.Validate(seed.User.TenantID) != nil || seed.User.Status != identity.StatusActive || seed.User.Version != 2 || seed.Name != "Synthetic directory profile" || seed.Image != "https://profiles.example.invalid/synthetic.png" {
		t.Fatal("profile fixture is not the expected ordinary versioned user")
	}
	if _, err := identity.ParseSubjectID(string(seed.User.ID)); err != nil {
		t.Fatal("profile fixture did not allocate a synthetic canonical user ID")
	}
	if _, err := identity.ParseSubjectID(string(seed.User.TenantID)); err != nil || string(seed.User.ID) == string(seed.User.TenantID) {
		t.Fatal("profile fixture did not allocate an independent synthetic tenant")
	}
	fixture := &profileConformanceTranscript{}
	fixture.get = func(_ context.Context, q identity.GetUserQuery) (identity.User, error) {
		fixture.gets++
		if q.TenantID != seed.User.TenantID || q.UserID != seed.User.ID || len(q.Fields) != 0 {
			t.Fatal("unexpected structural profile user query")
		}
		return seed.User, nil
	}
	fixture.list = func(_ context.Context, q identity.ListUsersQuery) (identity.UserPage, error) {
		fixture.lists++
		if q.TenantID != seed.User.TenantID || q.Limit != 1 || q.Cursor != (identity.Cursor{}) || len(q.Fields) != 0 || q.Filters.IdentifierKind != "" || q.Filters.CanonicalIdentifier != "" || !slices.Equal(q.Filters.Statuses, []identity.Status{identity.StatusActive}) || !q.ExpiresAt.After(time.Now()) {
			t.Fatal("unexpected structural profile directory query")
		}
		return identity.UserPage{Users: []identity.User{seed.User}}, nil
	}
	fixture.profile = func(_ context.Context, q identity.ProfileQuery) (identity.ProfileRecord, error) {
		fixture.profiles++
		if q.TenantID != seed.User.TenantID || q.UserID != seed.User.ID {
			t.Fatal("profile did not query the same synthetic user")
		}
		profile := identity.UserProfile{ID: seed.User.ID, TenantID: seed.User.TenantID, Name: seed.Name, Version: seed.User.Version}
		switch {
		case slices.Equal(q.Fields, []identity.FieldName{{Value: "name"}, {Value: "image"}}):
			profile.Image = seed.Image
		case slices.Equal(q.Fields, []identity.FieldName{{Value: "name"}}):
		default:
			t.Fatal("profile did not request the expected exact fields")
		}
		return identity.ProfileRecord{User: seed.User, Profile: profile}, nil
	}
	return fixture
}

func TestIdentitytestStoreProfileConformanceJoinAndOwnership(t *testing.T) {
	const parallel = 4
	type fixtureWitness struct {
		user      identity.User
		directory string
	}
	fixtures := make(chan fixtureWitness, parallel)
	t.Run("owned fixtures", func(t *testing.T) {
		for range parallel {
			t.Run("profile", func(t *testing.T) {
				t.Parallel()
				var transcript *profileConformanceTranscript
				factory := func(owner testing.TB, ctx context.Context, seed identitytest.StoreConformanceProfileSeed) (identity.UserDirectoryRepository, identity.ProfileRepository, error) {
					if owner != t {
						t.Fatal("factory did not receive its own test owner")
					}
					if _, ok := ctx.Deadline(); !ok {
						t.Fatal("factory context has no bound")
					}
					fixtures <- fixtureWitness{user: seed.User, directory: owner.TempDir()}
					transcript = newProfileConformanceTranscript(owner, seed)
					return transcript, transcript, nil
				}
				if err := identitytest.IdentitytestStoreProfileConformance(t, t.Context(), identitytest.StoreConformanceProfileJoin, factory); err != nil {
					t.Fatal(err)
				}
				if transcript.gets != 1 || transcript.lists != 1 || transcript.profiles != 2 {
					t.Fatal("profile conformance did not observe both directory and both profile projections")
				}
			})
		}
	})
	close(fixtures)
	users, tenants, directories := map[identity.UserID]bool{}, map[identity.TenantID]bool{}, map[string]bool{}
	for fixture := range fixtures {
		if users[fixture.user.ID] || tenants[fixture.user.TenantID] || directories[fixture.directory] {
			t.Fatal("parallel profile fixtures reused a namespace")
		}
		users[fixture.user.ID], tenants[fixture.user.TenantID], directories[fixture.directory] = true, true, true
		if _, err := os.Stat(fixture.directory); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("factory-owned temporary resource survived the test boundary")
		}
	}
	if len(users) != parallel {
		t.Fatal("not all profile fixtures were created and independently cleaned")
	}
}

func TestIdentitytestStoreProfileConformanceRejectsInconsistentAggregate(t *testing.T) {
	for _, tc := range []struct {
		name   string
		want   string
		change func(*profileConformanceTranscript)
	}{
		{"wrong directory get", "directory get", func(d *profileConformanceTranscript) {
			get := d.get
			d.get = func(ctx context.Context, q identity.GetUserQuery) (identity.User, error) {
				user, err := get(ctx, q)
				user.Version--
				return user, err
			}
		}},
		{"wrong directory page", "directory list", func(d *profileConformanceTranscript) {
			list := d.list
			d.list = func(ctx context.Context, q identity.ListUsersQuery) (identity.UserPage, error) {
				page, err := list(ctx, q)
				page.Users[0].Version--
				return page, err
			}
		}},
		{"stale joined structural user", "profile aggregate", func(d *profileConformanceTranscript) {
			changeProfileTranscript(d, func(_ identity.ProfileQuery, r *identity.ProfileRecord) { r.User.Version-- })
		}},
		{"stale profile version", "profile aggregate", func(d *profileConformanceTranscript) {
			changeProfileTranscript(d, func(_ identity.ProfileQuery, r *identity.ProfileRecord) { r.Profile.Version-- })
		}},
		{"mismatched profile subject", "profile aggregate", func(d *profileConformanceTranscript) {
			changeProfileTranscript(d, func(_ identity.ProfileQuery, r *identity.ProfileRecord) {
				r.Profile.ID = identity.UserID(r.User.TenantID)
			})
		}},
		{"mismatched profile tenant", "profile aggregate", func(d *profileConformanceTranscript) {
			changeProfileTranscript(d, func(_ identity.ProfileQuery, r *identity.ProfileRecord) {
				r.Profile.TenantID = identity.TenantID(r.User.ID)
			})
		}},
		{"wrong profile name", "profile projection", func(d *profileConformanceTranscript) {
			changeProfileTranscript(d, func(_ identity.ProfileQuery, r *identity.ProfileRecord) { r.Profile.Name = "Different synthetic name" })
		}},
		{"missing selected image", "profile projection", func(d *profileConformanceTranscript) {
			changeProfileTranscript(d, func(_ identity.ProfileQuery, r *identity.ProfileRecord) { r.Profile.Image = "" })
		}},
		{"retained image outside selection", "profile projection", func(d *profileConformanceTranscript) {
			changeProfileTranscript(d, func(q identity.ProfileQuery, r *identity.ProfileRecord) {
				if len(q.Fields) == 1 {
					r.Profile.Image = "https://profiles.example.invalid/synthetic.png"
				}
			})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			factory := func(owner testing.TB, _ context.Context, seed identitytest.StoreConformanceProfileSeed) (identity.UserDirectoryRepository, identity.ProfileRepository, error) {
				fixture := newProfileConformanceTranscript(owner, seed)
				tc.change(fixture)
				return fixture, fixture, nil
			}
			err := identitytest.IdentitytestStoreProfileConformance(t, t.Context(), identitytest.StoreConformanceProfileJoin, factory)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatal("joined aggregate mismatch was not detected at the expected stage")
			}
		})
	}
}

func changeProfileTranscript(d *profileConformanceTranscript, change func(identity.ProfileQuery, *identity.ProfileRecord)) {
	read := d.profile
	d.profile = func(ctx context.Context, q identity.ProfileQuery) (identity.ProfileRecord, error) {
		record, err := read(ctx, q)
		change(q, &record)
		return record, err
	}
}

func TestIdentitytestStoreProfileConformanceRequiresOwnedCapability(t *testing.T) {
	factory := func(testing.TB, context.Context, identitytest.StoreConformanceProfileSeed) (identity.UserDirectoryRepository, identity.ProfileRepository, error) {
		t.Error("invalid profile inputs opened a fixture")
		return nil, nil, nil
	}
	var nilOwner *testing.T
	for _, tc := range []struct {
		owner      testing.TB
		ctx        context.Context
		capability identitytest.StoreConformanceCapability
		factory    identitytest.StoreConformanceProfileFactory
	}{
		{nilOwner, t.Context(), identitytest.StoreConformanceProfileJoin, factory},
		{t, nil, identitytest.StoreConformanceProfileJoin, factory},
		{t, t.Context(), 0, factory},
		{t, t.Context(), identitytest.StoreConformanceDirectoryReads, factory},
		{t, t.Context(), identitytest.StoreConformanceProfileJoin, nil},
	} {
		var invalid identity.InvalidInputError
		if err := identitytest.IdentitytestStoreProfileConformance(tc.owner, tc.ctx, tc.capability, tc.factory); !errors.As(err, &invalid) {
			t.Fatal("invalid profile configuration was admitted")
		}
	}
	directoryOnly := func(testing.TB, context.Context, identitytest.StoreConformanceSeed) (identity.UserDirectoryRepository, error) {
		t.Fatal("existing directory-only runner admitted the join capability")
		return nil, nil
	}
	if err := identitytest.IdentitytestStoreConformance(t, t.Context(), identitytest.StoreConformanceProfileJoin, directoryOnly); err == nil {
		t.Fatal("directory-only runner should require the separate profile factory")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := identitytest.IdentitytestStoreProfileConformance(t, ctx, identitytest.StoreConformanceProfileJoin, factory); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled profile scope did not preserve cancellation")
	}
	t.Run("owner cleanup already started", func(t *testing.T) {
		t.Cleanup(func() {
			if err := identitytest.IdentitytestStoreProfileConformance(t, context.Background(), identitytest.StoreConformanceProfileJoin, factory); !errors.Is(err, context.Canceled) {
				t.Fatal("canceled owner allowed new profile setup")
			}
		})
	})
}

func TestIdentitytestStoreProfileConformancePartialSetupCleanup(t *testing.T) {
	for _, stage := range []string{"factory failure", "nil directory", "nil profile", "cancellation", "cancellation during profile read"} {
		var path string
		t.Run(stage, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			factory := func(owner testing.TB, _ context.Context, seed identitytest.StoreConformanceProfileSeed) (identity.UserDirectoryRepository, identity.ProfileRepository, error) {
				path = owner.TempDir()
				switch stage {
				case "factory failure":
					return nil, nil, errors.New("synthetic fixture diagnostic must not escape")
				case "nil directory":
					var directory *profileConformanceTranscript
					return directory, &profileConformanceTranscript{}, nil
				case "nil profile":
					var profile *profileConformanceTranscript
					return &profileConformanceTranscript{}, profile, nil
				case "cancellation":
					cancel()
					return &profileConformanceTranscript{}, &profileConformanceTranscript{}, nil
				default:
					fixture := newProfileConformanceTranscript(owner, seed)
					read := fixture.profile
					fixture.profile = func(ctx context.Context, q identity.ProfileQuery) (identity.ProfileRecord, error) {
						if fixture.profiles != 0 {
							t.Fatal("profile continued reading after cancellation")
						}
						record, err := read(ctx, q)
						cancel()
						return record, err
					}
					return fixture, fixture, nil
				}
			}
			err := identitytest.IdentitytestStoreProfileConformance(t, ctx, identitytest.StoreConformanceProfileJoin, factory)
			expectCancellation := strings.HasPrefix(stage, "cancellation")
			if err == nil || strings.Contains(err.Error(), "synthetic fixture diagnostic") || expectCancellation && !errors.Is(err, context.Canceled) {
				t.Fatal("failed profile setup was admitted, disclosed or misclassified")
			}
		})
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) || path == "" {
			t.Fatal("partial profile fixture did not clean its own resource")
		}
	}
}
