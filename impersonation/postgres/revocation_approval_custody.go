package impersonationpostgres

import (
	"bytes"
	"context"
	"encoding/json"

	"github.com/faustbrian/go-identity/impersonation"
	secretenvelope "github.com/faustbrian/go-secret-envelope/v2"
)

// Revocation projects a retained reason, not activation authority. Legacy v1
// custody did not contain a command or authority epoch: its caller must bind
// the exact retained decision row, and must never use this projection to start.
func openRevocationApprovalReason(ctx context.Context, service *secretenvelope.Service, grant grantRecord, decision approvalRecord) (impersonation.Reason, error) {
	if ctx == nil || ctx.Err() != nil || service == nil || len(decision.payload) == 0 || len(decision.payload) > maximumCustodyEnvelope {
		return impersonation.Reason{}, errCustody
	}
	// Validate command syntax/separation and the complete tuple before either
	// decrypt, even though the legacy AEAD binding predates command custody.
	if _, err := activationApprovalBinding(grant, decision); err != nil {
		return impersonation.Reason{}, errCustody
	}
	if reason, _, err := openActivationApproval(ctx, service, grant, decision); err == nil {
		return reason, nil
	}
	binding, err := custodyBinding("approval-reason", grant.tenant, grant.id, grant.requester, grant.target, decision.approver, grant.digest)
	if err != nil || ctx.Err() != nil {
		return impersonation.Reason{}, errCustody
	}
	envelope, err := secretenvelope.ParseEnvelope(decision.payload)
	if err != nil || len(envelope.Ciphertext()) > maximumApprovalPlaintext+16 {
		return impersonation.Reason{}, errCustody
	}
	plain, err := service.Decrypt(ctx, secretenvelope.DecryptRequest{Envelope: envelope, Context: binding})
	if err != nil {
		return impersonation.Reason{}, errCustody
	}
	defer clear(plain)
	if len(plain) == 0 || len(plain) > maximumApprovalPlaintext {
		return impersonation.Reason{}, errCustody
	}
	var payload custodyApprovalPayload
	if err := json.Unmarshal(plain, &payload); err != nil || payload.Version != 1 {
		return impersonation.Reason{}, errCustody
	}
	canonical, err := canonicalCustodyJSON(payload)
	if err != nil {
		return impersonation.Reason{}, errCustody
	}
	defer clear(canonical)
	// The exact canonical bytes reject unknown/duplicate fields, alternate JSON
	// encodings and trailing data rather than accepting a weaker legacy parser.
	if !bytes.Equal(plain, canonical) {
		return impersonation.Reason{}, errCustody
	}
	reason, err := impersonation.NewReason(payload.Reason)
	if err != nil {
		return impersonation.Reason{}, errCustody
	}
	return reason, nil
}
