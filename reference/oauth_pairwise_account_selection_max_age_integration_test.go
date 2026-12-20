//go:build integration

package reference_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/reference"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

type referencePairwiseSelectedAgeFixture struct {
	mode         string
	wait         referenceOIDCSelectedAgeWaitFixture
	selectedUser string
}

func TestReferencePostgresPairwiseAccountSelectionPositiveAgeHTTPS(t *testing.T) {
	for _, mode := range []string{"current", "expired", "post-start"} {
		t.Run(mode, func(t *testing.T) {
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, oauthPairwiseSelectedAge: &referencePairwiseSelectedAgeFixture{mode: mode}})
		})
	}
}

func (p *referencePairwiseSelectedAgeFixture) primary(t *testing.T, ctx context.Context, pool *database.Pool) *database.Pool {
	t.Helper()
	p.wait.pool = pool
	if p.mode == "post-start" {
		return p.wait.primary(t, ctx, pool)
	}
	return pool
}

func (p *referencePairwiseSelectedAgeFixture) prepareChoice(t *testing.T, ctx context.Context, c reference.StoreConfiguration, trial *referenceConfidentialOIDCTrial, choice *referenceOIDCAccountSelectionTrial, originalUser, selectedUser string) {
	t.Helper()
	p.selectedUser = selectedUser
	switch p.mode {
	case "current":
		trial.MaxAge = new(uint32(300))
	case "expired":
		trial.MaxAge = new(uint32(2))
		timer := time.NewTimer(time.Until(choice.authenticatedAt.Add(2*time.Second + time.Millisecond)))
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			t.Fatal(ctx.Err())
		}
	case "post-start":
		trial.MaxAge = new(uint32(3))
		schema := pgx.Identifier{c.OAuthConfidentialOIDC.Schema}.Sanitize()
		choice.expireInProtectedWork = func(run func()) {
			p.wait.expireInWork(t, ctx, schema, originalUser, choice.authenticatedAt.Add(3*time.Second), run)
			if t.Failed() {
				return
			}
			var grants, mappings int
			if err := p.wait.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM `+schema+`.grant_subject_bindings WHERE grant_id=$1),(SELECT count(*) FROM `+schema+`.subject_bindings)`, p.wait.grant).Scan(&grants, &mappings); err != nil || grants != 0 || mappings != 2 {
				t.Fatal("post-start pairwise age denial changed original grant binding or existing A/B mappings", err)
			}
		}
	default:
		t.Fatal("unknown selected pairwise age fixture")
	}
}

func (p *referencePairwiseSelectedAgeFixture) prove(t *testing.T, ctx context.Context, c reference.StoreConfiguration, features reference.FeatureSet, workers reference.WorkerSet, client *http.Client, base, origin string, cookies []*http.Cookie, csrf string, messages <-chan string, fresh func(...string) ([]*http.Cookie, string), ready func() bool) {
	t.Helper()
	if p.mode == "current" {
		fresh = nil
	}
	proveReferencePairwiseAccountSelectionProfileHTTPS(t, ctx, c, features, workers, client, base, origin, cookies, csrf, messages, fresh, p)
	if p.mode == "post-start" {
		schema := pgx.Identifier{c.OAuthConfidentialOIDC.Schema}.Sanitize()
		p.wait.requireRetryCustody(t, ctx, schema, p.selectedUser)
	}
	if !ready() {
		t.Fatal("selected pairwise age lost native suffix readiness")
	}
}
