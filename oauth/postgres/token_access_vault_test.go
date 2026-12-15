package postgres

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/oauth"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

type accessVaultBoundary interface {
	useStoredProviderAccess(context.Context, rpPreparedTokenSet, []string, time.Time, func(context.Context, []byte) error) error
}

func accessVaultOwner(t *testing.T, s *LinkService) accessVaultBoundary {
	t.Helper()
	owner, ok := any(s).(accessVaultBoundary)
	if !ok {
		t.Fatal("stored provider access-only projection is not implemented")
	}
	return owner
}

// These synthetic encrypted fixtures prove only local vault projection, not
// provider-origin authentication or native account authorization.
func accessVaultFixture(t *testing.T, generation uint8, refresh []byte) (*LinkService, rpPreparedTokenSet, time.Time) {
	t.Helper()
	c := LinkServiceConfig{Schema: "oauth_rp", CurrentEnvelopeKey: "access-fixture", EnvelopeKeys: map[string][]byte{"access-fixture": bytes.Repeat([]byte{41}, 32)}}
	keys, err := keyring.New(c.EnvelopeKeys)
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	profile := nativeOAuth2Profile()
	profile.Scopes = []string{"write", "read_user"}
	details := oauth.OAuth2UserInfoDetails{UserInfoEndpoint: profile.Issuer + "/api/v4/user", SubjectClaim: "id", SubjectEncoding: oauth.OAuth2PositiveIntegerSubject, ProofLifetime: 20 * time.Second}
	s := &LinkService{envelopes: crypto, config: func() LinkServiceConfig { return c }, profiles: map[string]oauth.ProviderProfile{profile.ID: profile}, oauth2Profiles: map[string]oauth.OAuth2UserInfoDetails{profile.ID: details}}
	now := time.Date(2026, 12, 15, 10, 0, 0, 123456789, time.UTC)
	p := rpPreparedTokenSet{
		Schema: generation, Binding: rpTokenVaultBinding{TenantID: "tenant-a", UserID: "user-a", AccountID: "account-a", ProviderID: profile.ID, Issuer: profile.Issuer, ClientID: profile.ClientID, ConfigurationVersion: profile.Version, AccountVersion: 7, SocialLinkVersion: 11},
		RequestedScopes: slices.Clone(profile.Scopes), GrantedScopes: []string{"read_user"}, ScopeReported: true,
		ReceivedAt: now.Add(-time.Minute), AccessExpiresAt: now.Add(time.Minute), Version: uint64(generation), SocialConnectionVersion: uint64(generation),
	}
	sealAccessVaultFixture(t, s, &p, []byte("fixture-access-only"), refresh, nil)
	return s, p, now
}

func sealAccessVaultFixture(t *testing.T, s *LinkService, p *rpPreparedTokenSet, access, refresh, id []byte) {
	t.Helper()
	header := rpTokenVaultHeader
	if p.Schema == 2 {
		header = rpRefreshTokenVaultHeader
	}
	frame := make([]byte, 0, len(header)+12+len(access)+len(refresh)+len(id))
	defer func() { clear(frame) }()
	frame = append(frame, header...)
	for _, slot := range [][]byte{access, refresh, id} {
		frame = binary.BigEndian.AppendUint32(frame, uint32(len(slot)))
		frame = append(frame, slot...)
	}
	aad, err := storedProviderRefreshAAD(*p)
	if err != nil {
		t.Fatal(err)
	}
	p.Ciphertext, err = s.sealRP(t.Context(), aad, frame)
	if err != nil {
		t.Fatal(err)
	}
}

func TestStoredProviderAccessVaultBorrowsOnlyCurrentAccess(t *testing.T) {
	for _, generation := range []uint8{1, 2} {
		t.Run(string(rune('0'+generation)), func(t *testing.T) {
			s, p, now := accessVaultFixture(t, generation, []byte("fixture-refresh-not-access"))
			before := slices.Clone(p.Ciphertext)
			var borrowed []byte
			calls := 0
			err := accessVaultOwner(t, s).useStoredProviderAccess(t.Context(), p, []string{"read_user"}, now, func(_ context.Context, access []byte) error {
				calls++
				if !bytes.Equal(access, []byte("fixture-access-only")) || cap(access) != len(access) {
					t.Fatal("projection did not isolate the bounded access slot")
				}
				borrowed = access
				return nil
			})
			if err != nil || calls != 1 || !rpZero(borrowed) || !bytes.Equal(before, p.Ciphertext) {
				t.Fatal("access projection failed, retained plaintext or changed ciphertext", err)
			}
		})
	}
}

func TestStoredProviderAccessVaultRequiresExactCurrentAuthority(t *testing.T) {
	for name, change := range map[string]func(*rpPreparedTokenSet, *[]string, *time.Time){
		"tenant":              func(p *rpPreparedTokenSet, _ *[]string, _ *time.Time) { p.Binding.TenantID = "other-tenant" },
		"user":                func(p *rpPreparedTokenSet, _ *[]string, _ *time.Time) { p.Binding.UserID = "other-user" },
		"account":             func(p *rpPreparedTokenSet, _ *[]string, _ *time.Time) { p.Binding.AccountID = "other-account" },
		"provider":            func(p *rpPreparedTokenSet, _ *[]string, _ *time.Time) { p.Binding.ProviderID = "other-provider" },
		"issuer":              func(p *rpPreparedTokenSet, _ *[]string, _ *time.Time) { p.Binding.Issuer += "/other" },
		"client":              func(p *rpPreparedTokenSet, _ *[]string, _ *time.Time) { p.Binding.ClientID += "-other" },
		"configuration":       func(p *rpPreparedTokenSet, _ *[]string, _ *time.Time) { p.Binding.ConfigurationVersion++ },
		"account version":     func(p *rpPreparedTokenSet, _ *[]string, _ *time.Time) { p.Binding.AccountVersion++ },
		"social link version": func(p *rpPreparedTokenSet, _ *[]string, _ *time.Time) { p.Binding.SocialLinkVersion++ },
		"token version":       func(p *rpPreparedTokenSet, _ *[]string, _ *time.Time) { p.Version++ },
		"connection version":  func(p *rpPreparedTokenSet, _ *[]string, _ *time.Time) { p.SocialConnectionVersion++ },
		"schema":              func(p *rpPreparedTokenSet, _ *[]string, _ *time.Time) { p.Schema = 3 - p.Schema },
		"access scopes":       func(p *rpPreparedTokenSet, _ *[]string, _ *time.Time) { p.GrantedScopes = []string{"write"} },
		"duplicate stored scopes": func(p *rpPreparedTokenSet, _ *[]string, _ *time.Time) {
			p.GrantedScopes = []string{"read_user", "read_user"}
		},
		"refresh grant is not access authority": func(_ *rpPreparedTokenSet, want *[]string, _ *time.Time) { *want = []string{"read_user", "write"} },
		"duplicate held scopes":                 func(_ *rpPreparedTokenSet, want *[]string, _ *time.Time) { *want = []string{"read_user", "read_user"} },
		"empty held scopes":                     func(_ *rpPreparedTokenSet, want *[]string, _ *time.Time) { *want = nil },
		"unknown expiry":                        func(p *rpPreparedTokenSet, _ *[]string, _ *time.Time) { p.AccessExpiresAt = time.Time{} },
		"changed expiry": func(p *rpPreparedTokenSet, _ *[]string, _ *time.Time) {
			p.AccessExpiresAt = p.AccessExpiresAt.Add(time.Second)
		},
		"expired": func(p *rpPreparedTokenSet, _ *[]string, now *time.Time) {
			*now = p.AccessExpiresAt.Add(time.Nanosecond)
		},
		"expiry instant": func(p *rpPreparedTokenSet, _ *[]string, now *time.Time) { *now = p.AccessExpiresAt },
		"before receipt": func(p *rpPreparedTokenSet, _ *[]string, now *time.Time) { *now = p.ReceivedAt.Add(-time.Nanosecond) },
		"zero instant":   func(_ *rpPreparedTokenSet, _ *[]string, now *time.Time) { *now = time.Time{} },
	} {
		for _, generation := range []uint8{1, 2} {
			t.Run(name+"/"+string(rune('0'+generation)), func(t *testing.T) {
				s, p, now := accessVaultFixture(t, generation, []byte("fixture-refresh-not-access"))
				want := []string{"read_user"}
				change(&p, &want, &now)
				called := false
				err := accessVaultOwner(t, s).useStoredProviderAccess(t.Context(), p, want, now, func(context.Context, []byte) error { called = true; return nil })
				if err == nil || called {
					t.Fatal("inexact or expired current authority reached access custody")
				}
			})
		}
	}
}

func TestStoredProviderAccessVaultCanonicalScopeSet(t *testing.T) {
	s, p, now := accessVaultFixture(t, 2, []byte("fixture-refresh-not-access"))
	p.GrantedScopes = []string{"write", "read_user"}
	sealAccessVaultFixture(t, s, &p, []byte("fixture-access-only"), []byte("fixture-refresh-not-access"), nil)
	owner := accessVaultOwner(t, s)
	if err := owner.useStoredProviderAccess(t.Context(), p, []string{"read_user", "write"}, now, func(context.Context, []byte) error { return nil }); err != nil {
		t.Fatal("authenticated storage order prevented exact canonical scope-set match", err)
	}
	if err := owner.useStoredProviderAccess(t.Context(), p, []string{"write", "read_user"}, now, func(context.Context, []byte) error { return nil }); err == nil {
		t.Fatal("noncanonical held scopes admitted")
	}
	if !slices.Equal(p.GrantedScopes, []string{"write", "read_user"}) {
		t.Fatal("projection reordered authenticated metadata")
	}
}

func TestStoredProviderAccessVaultInitialAccessWithoutRefresh(t *testing.T) {
	s, p, now := accessVaultFixture(t, 1, nil)
	called := false
	err := accessVaultOwner(t, s).useStoredProviderAccess(t.Context(), p, []string{"read_user"}, now, func(context.Context, []byte) error { called = true; return nil })
	if err != nil || !called {
		t.Fatal("ordinary V1 access-only custody was rejected", err)
	}
	refresh, err := s.openStoredProviderRefresh(t.Context(), p)
	defer refresh.Destroy()
	if err == nil {
		t.Fatal("access-only V1 custody became refresh authority")
	}
}

func TestStoredProviderAccessVaultPreservesRefreshRestoration(t *testing.T) {
	for _, generation := range []uint8{1, 2} {
		t.Run(string(rune('0'+generation)), func(t *testing.T) {
			s, p, _ := accessVaultFixture(t, generation, []byte("fixture-refresh-not-access"))
			refresh, err := s.openStoredProviderRefresh(t.Context(), p)
			defer refresh.Destroy()
			if err != nil {
				t.Fatal("existing refresh restoration rejected valid stored custody", err)
			}
			p.Binding.SocialLinkVersion++
			rejected, err := s.openStoredProviderRefresh(t.Context(), p)
			defer rejected.Destroy()
			if err == nil {
				t.Fatal("existing refresh restoration accepted inexact envelope binding")
			}
		})
	}
}

func TestStoredProviderAccessVaultRejectsUnsupportedAndInvalidFrames(t *testing.T) {
	for _, variant := range []string{"OIDC", "ID token", "empty access", "empty V2 refresh", "oversized access", "invalid token bytes", "nil context", "cancelled context", "nil callback"} {
		t.Run(variant, func(t *testing.T) {
			s, p, now := accessVaultFixture(t, 2, []byte("fixture-refresh-not-access"))
			ctx := t.Context()
			called := false
			callback := func(context.Context, []byte) error { called = true; return nil }
			switch variant {
			case "OIDC":
				s.oauth2Profiles = nil
			case "ID token":
				sealAccessVaultFixture(t, s, &p, []byte("fixture-access-only"), []byte("fixture-refresh"), []byte("fixture-id-not-access"))
			case "empty access":
				sealAccessVaultFixture(t, s, &p, nil, []byte("fixture-refresh"), nil)
			case "empty V2 refresh":
				sealAccessVaultFixture(t, s, &p, []byte("fixture-access-only"), nil, nil)
			case "oversized access":
				sealAccessVaultFixture(t, s, &p, bytes.Repeat([]byte{'a'}, s.profiles[p.Binding.ProviderID].MaxTokenBytes+1), []byte("fixture-refresh"), nil)
			case "invalid token bytes":
				sealAccessVaultFixture(t, s, &p, []byte("fixture\x00access"), []byte("fixture-refresh"), nil)
			case "nil context":
				ctx = nil
			case "cancelled context":
				cancelled, cancel := context.WithCancel(ctx)
				cancel()
				ctx = cancelled
			case "nil callback":
				callback = nil
			}
			err := accessVaultOwner(t, s).useStoredProviderAccess(ctx, p, []string{"read_user"}, now, callback)
			if err == nil || called {
				t.Fatal("unsupported custody or invalid frame reached access callback")
			}
		})
	}
}

func TestStoredProviderAccessVaultErasesBorrowOnEveryCallbackExit(t *testing.T) {
	for _, mode := range []string{"error", "panic", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			s, p, now := accessVaultFixture(t, 1, []byte("fixture-refresh-not-access"))
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			callbackErr := errors.New("fixture callback failure")
			var borrowed []byte
			err := accessVaultOwner(t, s).useStoredProviderAccess(ctx, p, []string{"read_user"}, now, func(_ context.Context, access []byte) error {
				borrowed = access
				switch mode {
				case "panic":
					panic("fixture callback panic")
				case "cancel":
					cancel()
					return nil
				default:
					return callbackErr
				}
			})
			if err == nil || len(borrowed) == 0 || !rpZero(borrowed) {
				t.Fatal("callback exit retained borrowed access or lost failure")
			}
			if mode == "error" && !errors.Is(err, callbackErr) || mode == "cancel" && !errors.Is(err, context.Canceled) {
				t.Fatal("callback failure identity changed")
			}
		})
	}
}
