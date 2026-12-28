package reference

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"maps"
	"slices"
	"strconv"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	database "github.com/faustbrian/go-postgres"
	scim "github.com/faustbrian/go-scim"
	scimpg "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// OrganizationDeletionSCIMCascadeConfiguration has the organization deletion
// reconciler delete every SCIM connection of a deleted organization, managed
// or bootstrap, through the SCIM connection deletion cascade, as
// OrganizationDeletionClosureConfiguration.ActorID. It needs
// StoreConfiguration.SCIMConnectionDeletionFinalization, whose native owner
// carries the cascade's acknowledgement keys, hold and material policies.
//
// Authorization must allow the actor
// scimpg.OrganizationDeletionConnectionDeleteAction on the organization and
// ssopg.OrganizationDeletionSCIMAcknowledgeAction on the SCIM connection.
// The finalization's Privacy and MaterialDisposition policies must allow the
// actor every hold decision and material disposition too; otherwise the
// deletion stays pending. SSOAcknowledgements is SSO's producer key ring: its
// keys must be exactly SCIMConnectionDeletionFinalization.SSOKeys, so the
// cascade verifies the proof SSO seals. Coordinator, PolicyID and
// PolicyVersion are the kernel coordinator and policy SSO's acknowledgement
// commands run under; its query and admission policies must cite
// PolicyVersion. BatchLimit (1..100) is the page of connections the
// reconciler reads at a time; one reconcile reads every page, so connections
// that wait never keep the rest from being driven.
type OrganizationDeletionSCIMCascadeConfiguration struct {
	Authorization       authorization.Service
	SSOAcknowledgements ssopg.DirectorySyncSCIMDeletionAcknowledgementConfig
	Coordinator         kernel.CoordinatorConfig
	PolicyID            string
	PolicyVersion       uint64
	BatchLimit          int
}

// organizationDeletionSCIMCascade drives the connection deletion cascades.
type organizationDeletionSCIMCascade struct {
	cascade *scimpg.OrganizationDeletionConnectionCascade
	sso     *ssopg.OrganizationDeletionSCIMAcknowledgement
	close   *ssopg.OrganizationDeletionDirectoryClose
	pool    *database.Pool
	limit   int
}

// composeOrganizationDeletionSCIMCascade selects the cascade once both its
// owners are composed. Without SCIMCascade the reconciler leaves connection
// deletion to other means, as before.
func composeOrganizationDeletionSCIMCascade(c StoreConfiguration, d ReferenceDependencies, org *organizationState, finalization *scimConnectionDeletionFinalizationState) error {
	if org == nil || org.deletion == nil {
		return nil
	}
	deletion := org.deletion
	n := deletion.keys.SCIMCascade
	if n == nil {
		return nil
	}
	invalid := identity.InvalidInputError{Field: "reference_organization_deletion_scim_cascade"}
	f := c.SCIMConnectionDeletionFinalization
	if !slices.Contains(deletion.reconciled, scimpg.OrganizationDeletionSCIMConsumerID) {
		return invalid
	}
	// The cascade's SSO step needs SSO's directory source storage: the
	// providers, generations and retirement proofs the acknowledgement reads.
	if c.DirectorySync == nil {
		return invalid
	}
	if finalization == nil || f == nil || n.Coordinator.QueryPolicy == nil || n.Coordinator.AdmissionPolicy == nil || n.PolicyID == "" || n.PolicyVersion == 0 || nilServerDependency(n.Authorization) || n.BatchLimit < 1 || n.BatchLimit > 100 ||
		!maps.Equal(n.SSOAcknowledgements.Keys, f.SSOKeys) {
		return invalid
	}
	native, err := finalization.native.WithConnectionDeletionVerifierDisposition(f.MaterialDisposition)
	if err == nil {
		native, err = native.WithConnectionDeletionMappingDisposition(f.MaterialDisposition)
	}
	if err == nil {
		native, err = native.WithConnectionDeletionExternalIDDisposition(f.MaterialDisposition)
	}
	if err == nil {
		native, err = native.WithConnectionDeletionBulkPreparationDisposition(f.MaterialDisposition)
	}
	if err != nil {
		return invalid
	}
	cascade, err := native.WithOrganizationDeletionActor(deletion.keys.ActorID, n.Authorization)
	if err != nil {
		return invalid
	}
	acknowledger, err := ssopg.NewOrganizationDeletionSCIMAcknowledgement(d.PostgreSQL, cascade, ssopg.OrganizationDeletionSCIMAcknowledgementConfig{
		Authorization: n.Authorization, Clock: clock.System{}, MaximumDuration: 5 * time.Second,
		PolicyID: n.PolicyID, PolicyVersion: n.PolicyVersion, Coordinator: n.Coordinator, Acknowledgements: n.SSOAcknowledgements,
	})
	if err != nil {
		return invalid
	}
	closer, err := ssopg.NewOrganizationDeletionDirectoryClose(d.PostgreSQL, ssopg.OrganizationDeletionDirectoryCloseConfig{
		ActorID: deletion.keys.ActorID, Authorization: n.Authorization, Clock: clock.System{}, MaximumDuration: 5 * time.Second,
		PolicyID: n.PolicyID, PolicyVersion: n.PolicyVersion, Coordinator: n.Coordinator,
	})
	if err != nil {
		return invalid
	}
	deletion.scimCascade = &organizationDeletionSCIMCascade{cascade: cascade, sso: acknowledger, close: closer, pool: d.PostgreSQL, limit: n.BatchLimit}
	return nil
}

// organizationDeletionSCIMConnectionsSQL reads one keyset page of the
// deleted organization's connections the cascade has not settled, managed
// and bootstrap alike, after the (provider, connection) cursor.
const organizationDeletionSCIMConnectionsSQL = `SELECT c.provider_id,c.connection_id,c.version::text,c.state,
 COALESCE(d.cascade_id,''),COALESCE(d.generation::text,'0'),COALESCE(d.aggregate_version::text,'0'),COALESCE(d.trigger_event_id,'')
 FROM scim.connections c LEFT JOIN scim.connection_delete_cascades d USING(tenant_id,organization_id,provider_id,connection_id)
 WHERE c.tenant_id=$1 AND c.organization_id=$2 AND c.state<>'deleted' AND (c.provider_id,c.connection_id) > ($4::text,$5::text)
 ORDER BY c.provider_id,c.connection_id LIMIT $3`

// maximumSCIMConnectionPages bounds the pages one reconcile reads.
const maximumSCIMConnectionPages = 1000

// drive runs one pass of the deleted organization's connection cascades. A
// connection the cascade cannot advance now (held, open SSO work, a blocked
// Bulk child, or a concurrent step) stays for the next reconcile, which
// resumes it under the same idempotency keys. It never shares a transaction
// with another consumer: SSO's acknowledgement runs in its own Work, which
// takes the organization row after the provider rows, while SSO's own
// organization deletion consumer takes provider rows without it, so the two
// must never run in one transaction.
func (s *organizationDeletionSCIMCascade) drive(ctx context.Context, d *organizationDeletionState, r OrganizationDeletionReconcileRequest) error {
	var provider, connection string
	for page := 0; page < maximumSCIMConnectionPages; page++ {
		last, more, err := s.drivePage(ctx, d, r, provider, connection)
		if err != nil || !more {
			return err
		}
		provider, connection = string(last.ProviderID), string(last.ProviderConnectionID)
	}
	return nil
}

// drivePage drives one keyset page and returns its last connection and
// whether a full page was read.
func (s *organizationDeletionSCIMCascade) drivePage(ctx context.Context, d *organizationDeletionState, r OrganizationDeletionReconcileRequest,
	afterProvider, afterConnection string,
) (scim.ConnectionScope, bool, error) {
	var zero scim.ConnectionScope
	rows, err := d.pool.Raw().Query(ctx, organizationDeletionSCIMConnectionsSQL, string(d.tenant), string(r.OrganizationID), s.limit, afterProvider, afterConnection)
	if err != nil {
		return zero, false, identity.UnavailableError{}
	}
	type pending struct {
		connection scim.ConnectionScope
		version    uint64
		state      string
		scope      scimpg.ConnectionDeletionBulkScope
	}
	var connections []pending
	for rows.Next() {
		var provider, connection, version, state, cascade, generation, aggregate, trigger string
		if err := rows.Scan(&provider, &connection, &version, &state, &cascade, &generation, &aggregate, &trigger); err != nil {
			rows.Close()
			return zero, false, identity.UnavailableError{}
		}
		p := pending{connection: scim.ConnectionScope{TenantID: d.tenant, OrganizationID: r.OrganizationID, ProviderID: scim.ProviderID(provider),
			ProviderConnectionID: scim.ConnectionID(connection)}, state: state}
		var errs [4]error
		p.version, errs[0] = strconv.ParseUint(version, 10, 64)
		p.scope.Generation, errs[1] = strconv.ParseUint(generation, 10, 64)
		p.scope.AggregateVersion, errs[2] = strconv.ParseUint(aggregate, 10, 64)
		if errors.Join(errs[:]...) != nil {
			rows.Close()
			return zero, false, identity.UnavailableError{}
		}
		p.scope.Connection, p.scope.CascadeID, p.scope.TriggerEventID = p.connection, organization.CascadeID(cascade), trigger
		connections = append(connections, p)
	}
	rows.Close()
	if rows.Err() != nil {
		return zero, false, identity.UnavailableError{}
	}
	deletion := scimpg.OrganizationDeletion{CascadeID: r.CascadeID, Generation: r.Generation}
	for _, p := range connections {
		if p.scope.CascadeID == "" {
			if p.state != "active" && p.state != "revoked" {
				continue
			}
			admitted, err := s.cascade.AdmitConnection(ctx, deletion, p.connection, p.version)
			if err != nil {
				if organizationDeletionSCIMCascadeWaits(err) {
					continue
				}
				return zero, false, err
			}
			p.scope.CascadeID, p.scope.Generation = admitted.Deletion.Cascade.CascadeID, admitted.Deletion.Cascade.Generation
			var aggregate string
			if err := d.pool.Raw().QueryRow(ctx, `SELECT aggregate_version::text,trigger_event_id FROM scim.connection_delete_cascades WHERE cascade_id=$1 AND generation=$2::numeric`,
				string(p.scope.CascadeID), strconv.FormatUint(p.scope.Generation, 10)).Scan(&aggregate, &p.scope.TriggerEventID); err != nil {
				return zero, false, identity.UnavailableError{}
			}
			if p.scope.AggregateVersion, err = strconv.ParseUint(aggregate, 10, 64); err != nil {
				return zero, false, identity.UnavailableError{}
			}
		}
		if err := s.settle(ctx, deletion, p.scope); err != nil && !organizationDeletionSCIMCascadeWaits(err) {
			return zero, false, err
		}
	}
	if len(connections) == 0 {
		return zero, false, nil
	}
	return connections[len(connections)-1].connection, len(connections) == s.limit, nil
}

// organizationDeletionSCIMCascadeWaits reports whether a step refused for
// now: the connection waits for the next reconcile, keeping the deletion
// pending.
func organizationDeletionSCIMCascadeWaits(err error) bool {
	return errors.Is(err, scimpg.ErrOrganizationDeletionHeld) || errors.As(err, new(identity.ConflictError)) || errors.Is(err, sso.ErrConflict) ||
		errors.As(err, new(identity.UnknownCommitError)) || errors.Is(err, errOrganizationDeletionSCIMBlocked)
}

var errOrganizationDeletionSCIMBlocked = errors.New("reference: SCIM connection deletion is blocked on a Bulk child")

// errOrganizationDeletionSCIMGenerationOpen reports a generation still open
// after the two transitions a close can take: a defect, not a wait.
var errOrganizationDeletionSCIMGenerationOpen = errors.New("reference: directory sync generation still open after its close")

// organizationDeletionSCIMOpenGenerationsSQL lists the connection's open
// directory sync generations; at most one is open at a time.
const organizationDeletionSCIMOpenGenerationsSQL = `SELECT generation_id FROM sso_providers.directory_sync_generations
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND state IN ('running','reconciling','canceling')`

// closeGenerations closes each open generation of the connection, in at
// most two transitions each.
func (s *organizationDeletionSCIMCascade) closeGenerations(ctx context.Context, deletion scimpg.OrganizationDeletion, scope scimpg.ConnectionDeletionBulkScope) error {
	c := scope.Connection
	rows, err := s.pool.Raw().Query(ctx, organizationDeletionSCIMOpenGenerationsSQL, string(c.TenantID), string(c.OrganizationID), string(c.ProviderID), string(c.ProviderConnectionID))
	if err != nil {
		return identity.UnavailableError{}
	}
	var ids []identity.CommandID
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return identity.UnavailableError{}
		}
		ids = append(ids, identity.CommandID(id))
	}
	rows.Close()
	if rows.Err() != nil {
		return identity.UnavailableError{}
	}
	for _, id := range ids {
		request := ssopg.OrganizationDeletionDirectoryCloseRequest{TenantID: c.TenantID, OrganizationID: c.OrganizationID,
			CascadeID: deletion.CascadeID, Generation: deletion.Generation, GenerationID: id}
		closed := false
		for transition := 0; transition < 2 && !closed; transition++ {
			got, err := s.close.Close(ctx, request)
			if err != nil {
				return err
			}
			closed = got.Closed
		}
		if !closed {
			return errOrganizationDeletionSCIMGenerationOpen
		}
	}
	return nil
}

// maximumSCIMCascadePages bounds one connection's paged steps per pass.
const maximumSCIMCascadePages = 64

// settle runs every remaining step of one pending connection deletion, in
// cascade order. Each step has one key per organization deletion,
// connection deletion, step and page, so a resumed pass replays what is
// already done.
func (s *organizationDeletionSCIMCascade) settle(ctx context.Context, deletion scimpg.OrganizationDeletion, scope scimpg.ConnectionDeletionBulkScope) error {
	key := func(step string, page uint64) (identity.IdempotencyKey, error) {
		c := scope.Connection
		digest := sha256.Sum256([]byte("reference/organization-deletion-scim-cascade/v1\x00" + string(deletion.CascadeID) + "\x00" + strconv.FormatUint(deletion.Generation, 10) +
			"\x00" + string(c.ProviderID) + "\x00" + string(c.ProviderConnectionID) + "\x00" + string(scope.CascadeID) + "\x00" + strconv.FormatUint(scope.Generation, 10) +
			"\x00" + step + "\x00" + strconv.FormatUint(page, 10)))
		return identity.NewIdempotencyKey([]byte(hex.EncodeToString(digest[:])))
	}
	k, err := key("hold", 0)
	if err != nil {
		return err
	}
	hold, err := s.cascade.RecordHoldClear(ctx, deletion, scimpg.ConnectionDeletionHoldRequest{Scope: scope, State: scimpg.ConnectionDeletionHoldClear,
		AuthorityRef: "organization-deletion", ReasonCode: "organization-deleted"}, k)
	if err != nil {
		return err
	}
	// SSO's acknowledgement waits on open directory sync work, which no
	// administrator remains to cancel: close the connection's open
	// generations first. A generation left canceling by an interrupted close
	// is still open work, so the acknowledgement waits until a pass finishes
	// it.
	if err := s.closeGenerations(ctx, deletion, scope); err != nil {
		return err
	}
	proof, err := s.sso.Acknowledge(ctx, deletion, scope)
	if err != nil {
		return err
	}
	if k, err = key("sso", 0); err != nil {
		return err
	}
	if _, err = s.cascade.ApplySSOAcknowledgement(ctx, deletion, scope, proof.Acknowledgement, k); err != nil {
		return err
	}
	progress := scimpg.ConnectionDeletionBulkProgressScope{Inventory: scope}
	for page := uint64(0); ; page++ {
		if page == maximumSCIMCascadePages {
			return errOrganizationDeletionSCIMBlocked
		}
		if k, err = key("bulk", page); err != nil {
			return err
		}
		got, err := s.cascade.RunBulkProgress(ctx, deletion, progress, k)
		if err != nil {
			return err
		}
		if got.Exhausted {
			break
		}
		if got.BlockedOn != "" {
			// Settling a Bulk child is its own recovery; the connection waits.
			return errOrganizationDeletionSCIMBlocked
		}
		progress.ExpectedRevision = got.Revision
	}
	steps := []func() error{
		func() error {
			k, err := key("organization", 0)
			if err == nil {
				_, err = s.cascade.AcknowledgeOrganization(ctx, deletion, scope, k)
			}
			return err
		},
		func() error {
			k, err := key("audit", 0)
			if err == nil {
				_, err = s.cascade.AcknowledgeAudit(ctx, deletion, scimpg.ConnectionDeletionAuditScope(scope), k)
			}
			return err
		},
		func() error {
			k, err := key("verifier", 0)
			if err == nil {
				_, err = s.cascade.DisposeVerifier(ctx, deletion, scimpg.ConnectionDeletionVerifierDispositionRequest{Scope: scope, HoldRevision: hold.Revision}, k)
			}
			return err
		},
		func() error {
			k, err := key("mappings", 0)
			if err == nil {
				_, err = s.cascade.DisposeMappings(ctx, deletion, scimpg.ConnectionDeletionMappingDispositionRequest{Scope: scope, HoldRevision: hold.Revision}, k)
			}
			return err
		},
		func() error {
			request := scimpg.ConnectionDeletionBulkPreparationDispositionRequest{Scope: scope, HoldRevision: hold.Revision}
			for page := uint64(0); page < maximumSCIMCascadePages; page++ {
				k, err := key("preparations", page)
				if err != nil {
					return err
				}
				got, err := s.cascade.DisposeBulkPreparations(ctx, deletion, request, k)
				if err != nil || got.Exhausted {
					return err
				}
				request.ExpectedRevision = got.Revision
			}
			return errOrganizationDeletionSCIMBlocked
		},
		func() error {
			request := scimpg.ConnectionDeletionExternalIDDispositionRequest{Scope: scope, HoldRevision: hold.Revision}
			for page := uint64(0); page < maximumSCIMCascadePages; page++ {
				k, err := key("external-ids", page)
				if err != nil {
					return err
				}
				got, err := s.cascade.DisposeExternalIDs(ctx, deletion, request, k)
				if err != nil || got.Exhausted {
					return err
				}
				request.ExpectedRevision = got.Revision
			}
			return errOrganizationDeletionSCIMBlocked
		},
	}
	for _, step := range steps {
		if err := step(); err != nil {
			return err
		}
	}
	inventory := scimpg.ConnectionDeletionStandalonePreparationInventoryScope{Inventory: scope, HoldRevision: hold.Revision}
	if k, err = key("scim", 0); err != nil {
		return err
	}
	if _, err = s.cascade.AcknowledgeSCIM(ctx, deletion, inventory, k); err != nil {
		return err
	}
	if k, err = key("settle", 0); err != nil {
		return err
	}
	_, err = s.cascade.Settle(ctx, deletion, inventory, k)
	return err
}
