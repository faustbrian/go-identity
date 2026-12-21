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
	"github.com/faustbrian/go-identity/username"
)

func canonicalLookupPolicy(t testing.TB) *username.Policy {
	t.Helper()
	policy, err := username.NewPolicy(username.ReferencePolicySpec())
	if err != nil {
		t.Fatal(err)
	}
	return policy
}

// canonicalLookupDirectory is an exact-key test port, not a native database
// adapter. It deliberately does not normalize the directory query itself.
type canonicalLookupDirectory struct {
	seed identitytest.StoreConformanceUsernameSeed
	read func(context.Context, identity.ListUsersQuery) (identity.UserPage, error)
}

func (d *canonicalLookupDirectory) Get(_ context.Context, q identity.GetUserQuery) (identity.User, error) {
	if q.TenantID == d.seed.User.TenantID && q.UserID == d.seed.User.ID {
		return d.seed.User, nil
	}
	return identity.User{}, identity.ErrUserAbsent
}

func (d *canonicalLookupDirectory) List(ctx context.Context, q identity.ListUsersQuery) (identity.UserPage, error) {
	if d.read != nil {
		return d.read(ctx, q)
	}
	if q.TenantID != d.seed.User.TenantID || q.Filters.IdentifierKind != identity.IdentifierUsername || q.Filters.CanonicalIdentifier != d.seed.Username.Canonical {
		return identity.UserPage{}, nil
	}
	return identity.UserPage{Users: []identity.User{d.seed.User}}, nil
}

func TestIdentitytestStoreUsernameConformanceCanonicalLookup(t *testing.T) {
	policy := canonicalLookupPolicy(t)
	const parallel = 3
	type ownedFixture struct {
		user identity.User
		path string
	}
	fixtures := make(chan ownedFixture, parallel)
	t.Run("independent fixtures", func(t *testing.T) {
		for range parallel {
			t.Run("ordinary case spellings", func(t *testing.T) {
				t.Parallel()
				lookups := 0
				factory := func(owner testing.TB, ctx context.Context, seed identitytest.StoreConformanceUsernameSeed) (identity.UserDirectoryRepository, error) {
					if owner != t {
						t.Fatal("fixture did not receive its own test owner")
					}
					deadline, bounded := ctx.Deadline()
					if !bounded || time.Until(deadline) > time.Minute {
						t.Fatal("fixture context does not retain the helper bound")
					}
					if seed.User.Validate(seed.User.TenantID) != nil || seed.User.Status != identity.StatusActive || seed.User.Version != 1 || string(seed.User.ID) == string(seed.User.TenantID) {
						t.Fatal("fixture did not receive an independent ordinary synthetic user")
					}
					if _, err := policy.Restore(ctx, seed.Username); err != nil || seed.Username.Canonical != "synthetic.user" || seed.Username.Display == seed.Username.Canonical {
						t.Fatal("fixture username does not preserve canonical and display forms")
					}
					fixtures <- ownedFixture{seed.User, owner.TempDir()}
					directory := &canonicalLookupDirectory{seed: seed}
					directory.read = func(_ context.Context, q identity.ListUsersQuery) (identity.UserPage, error) {
						lookups++
						if q.TenantID != seed.User.TenantID || q.Limit != 1 || q.Cursor != (identity.Cursor{}) || len(q.Fields) != 0 || !q.ExpiresAt.After(time.Now()) || !slices.Equal(q.Filters.Statuses, []identity.Status{identity.StatusActive}) || q.Filters.IdentifierKind != identity.IdentifierUsername {
							t.Fatal("lookup did not use the bounded exact username filter")
						}
						switch lookups {
						case 1, 2:
							if q.Filters.CanonicalIdentifier != seed.Username.Canonical {
								t.Fatal("raw case spelling reached the exact directory API")
							}
							return identity.UserPage{Users: []identity.User{seed.User}}, nil
						case 3:
							if q.Filters.CanonicalIdentifier != "synthetic.other" {
								t.Fatal("absence check did not use its distinct canonical key")
							}
							return identity.UserPage{}, nil
						default:
							t.Fatal("unexpected extra directory lookup")
							return identity.UserPage{}, nil
						}
					}
					return directory, nil
				}
				if err := identitytest.IdentitytestStoreUsernameConformance(t, t.Context(), identitytest.StoreConformanceCanonicalUsernameLookup, policy, factory); err != nil {
					t.Fatal(err)
				}
				if lookups != 3 {
					t.Fatal("both case spellings and the absent canonical key must be observed")
				}
			})
		}
	})
	close(fixtures)
	users, tenants := make(map[identity.UserID]bool), make(map[identity.TenantID]bool)
	for fixture := range fixtures {
		if users[fixture.user.ID] || tenants[fixture.user.TenantID] {
			t.Fatal("parallel lookup profiles reused fixture identities")
		}
		users[fixture.user.ID], tenants[fixture.user.TenantID] = true, true
		if _, err := os.Stat(fixture.path); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("owning test did not remove its fixture")
		}
	}
	if len(users) != parallel {
		t.Fatal("not all isolated fixtures were exercised")
	}
}

func TestIdentitytestStoreUsernameConformanceDetectsWrongLookup(t *testing.T) {
	policy := canonicalLookupPolicy(t)
	for _, defect := range []string{"missing user", "wrong version", "wrong tenant", "wrong user", "extra user", "nonterminal", "lookup failure", "ignored filter", "second lookup mismatch"} {
		t.Run(defect, func(t *testing.T) {
			factory := func(_ testing.TB, _ context.Context, seed identitytest.StoreConformanceUsernameSeed) (identity.UserDirectoryRepository, error) {
				directory := &canonicalLookupDirectory{seed: seed}
				lookups := 0
				directory.read = func(_ context.Context, q identity.ListUsersQuery) (identity.UserPage, error) {
					lookups++
					user := seed.User
					if q.Filters.CanonicalIdentifier != seed.Username.Canonical {
						if defect == "ignored filter" {
							return identity.UserPage{Users: []identity.User{user}}, nil
						}
						return identity.UserPage{}, nil
					}
					switch defect {
					case "missing user":
						return identity.UserPage{}, nil
					case "wrong version":
						user.Version++
					case "wrong tenant":
						user.TenantID = identity.TenantID(user.ID)
					case "wrong user":
						user.ID = identity.UserID(user.TenantID)
					case "extra user":
						return identity.UserPage{Users: []identity.User{user, user}}, nil
					case "nonterminal":
						cursor, err := identity.NewCursor(identity.SubjectID(seed.User.ID), 1)
						return identity.UserPage{Users: []identity.User{user}, Next: cursor}, err
					case "lookup failure":
						return identity.UserPage{}, errors.New("synthetic private adapter diagnostic")
					case "second lookup mismatch":
						if lookups == 2 {
							return identity.UserPage{}, nil
						}
					}
					return identity.UserPage{Users: []identity.User{user}}, nil
				}
				return directory, nil
			}
			err := identitytest.IdentitytestStoreUsernameConformance(t, t.Context(), identitytest.StoreConformanceCanonicalUsernameLookup, policy, factory)
			if err == nil || !strings.Contains(err.Error(), "lookup mismatch") || strings.Contains(err.Error(), "private") {
				t.Fatal("wrong exact lookup was not rejected with a fixed diagnostic")
			}
		})
	}
}

func TestIdentitytestStoreUsernameConformanceRejectsInvalidInput(t *testing.T) {
	policy := canonicalLookupPolicy(t)
	factory := func(testing.TB, context.Context, identitytest.StoreConformanceUsernameSeed) (identity.UserDirectoryRepository, error) {
		t.Fatal("invalid configuration opened a fixture")
		return nil, nil
	}
	var nilOwner *testing.T
	for _, tc := range []struct {
		name       string
		owner      testing.TB
		ctx        context.Context
		capability identitytest.StoreConformanceCapability
		policy     *username.Policy
		factory    identitytest.StoreConformanceUsernameFactory
	}{
		{"absent owner", nilOwner, t.Context(), identitytest.StoreConformanceCanonicalUsernameLookup, policy, factory},
		{"absent context", t, nil, identitytest.StoreConformanceCanonicalUsernameLookup, policy, factory},
		{"wrong capability", t, t.Context(), identitytest.StoreConformanceDirectoryReads, policy, factory},
		{"absent policy", t, t.Context(), identitytest.StoreConformanceCanonicalUsernameLookup, nil, factory},
		{"zero policy", t, t.Context(), identitytest.StoreConformanceCanonicalUsernameLookup, &username.Policy{}, factory},
		{"absent factory", t, t.Context(), identitytest.StoreConformanceCanonicalUsernameLookup, policy, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var invalid identity.InvalidInputError
			if err := identitytest.IdentitytestStoreUsernameConformance(tc.owner, tc.ctx, tc.capability, tc.policy, tc.factory); !errors.As(err, &invalid) {
				t.Fatal("invalid lookup configuration was not rejected")
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := identitytest.IdentitytestStoreUsernameConformance(t, ctx, identitytest.StoreConformanceCanonicalUsernameLookup, policy, factory); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled caller opened a fixture")
	}
}

func TestIdentitytestStoreUsernameConformanceCancellationAndSetupFailure(t *testing.T) {
	policy := canonicalLookupPolicy(t)
	for _, boundary := range []string{"setup error", "nil repository", "typed nil repository", "setup cancellation", "lookup cancellation"} {
		t.Run(boundary, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			factory := func(_ testing.TB, _ context.Context, seed identitytest.StoreConformanceUsernameSeed) (identity.UserDirectoryRepository, error) {
				switch boundary {
				case "setup error":
					return nil, errors.New("synthetic private adapter diagnostic")
				case "nil repository":
					return nil, nil
				case "typed nil repository":
					return (*canonicalLookupDirectory)(nil), nil
				case "setup cancellation":
					cancel()
					return nil, errors.New("synthetic private adapter diagnostic")
				}
				directory := &canonicalLookupDirectory{seed: seed}
				directory.read = func(context.Context, identity.ListUsersQuery) (identity.UserPage, error) {
					cancel()
					return identity.UserPage{Users: []identity.User{seed.User}}, nil
				}
				return directory, nil
			}
			err := identitytest.IdentitytestStoreUsernameConformance(t, ctx, identitytest.StoreConformanceCanonicalUsernameLookup, policy, factory)
			if strings.Contains(boundary, "cancellation") {
				if !errors.Is(err, context.Canceled) {
					t.Fatal("cancellation did not dominate setup or lookup outcome")
				}
			} else if err == nil || !strings.Contains(err.Error(), "fixture setup failed") || strings.Contains(err.Error(), "private") {
				t.Fatal("fixture failure did not retain a fixed diagnostic")
			}
		})
	}
}

func TestIdentitytestStoreUsernameConformanceUsesSelectedLookupPolicy(t *testing.T) {
	spec := username.ReferencePolicySpec()
	validated := false
	spec.Validators = []username.Validator{func(context.Context, username.Name) error {
		validated = true
		return username.ErrValidation
	}}
	// Enrollment no longer admits the retained synthetic name's length. Lookup
	// must still use the explicitly selected bounded comparison profile.
	policy, err := username.NewPolicyWithEnrollmentBounds(spec, username.EnrollmentBounds{MinimumCodepoints: 32, MaximumCodepoints: 64})
	if err != nil {
		t.Fatal(err)
	}
	factory := func(_ testing.TB, _ context.Context, seed identitytest.StoreConformanceUsernameSeed) (identity.UserDirectoryRepository, error) {
		if seed.Username.ProfileID != username.BoundedProfileID || seed.Username.ProfileVersion != username.ProfileVersion {
			t.Fatal("helper substituted a different comparison profile")
		}
		return &canonicalLookupDirectory{seed: seed}, nil
	}
	if err := identitytest.IdentitytestStoreUsernameConformance(t, t.Context(), identitytest.StoreConformanceCanonicalUsernameLookup, policy, factory); err != nil {
		t.Fatal(err)
	}
	if validated {
		t.Fatal("lookup conformance reapplied enrollment validation")
	}
}

func TestIdentitytestStoreUsernameConformanceOwnerCancellation(t *testing.T) {
	policy := canonicalLookupPolicy(t)
	t.Run("owner already cleaning up", func(t *testing.T) {
		t.Cleanup(func() {
			opened := false
			factory := func(testing.TB, context.Context, identitytest.StoreConformanceUsernameSeed) (identity.UserDirectoryRepository, error) {
				opened = true
				return nil, nil
			}
			err := identitytest.IdentitytestStoreUsernameConformance(t, context.Background(), identitytest.StoreConformanceCanonicalUsernameLookup, policy, factory)
			if opened || !errors.Is(err, context.Canceled) {
				t.Fatal("canceled test owner admitted fixture setup")
			}
		})
	})
}
