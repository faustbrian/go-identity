package identitytest_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

// TestReferenceInvitationRecipientLoopback is the child entry point of the
// task-owned Reference invitation fixture. The parent supplies its original
// verified recipient bearer and privately captured delivery token only through
// stdin. No identity, invitation, authority or receipt is manufactured here.
func TestReferenceInvitationRecipientLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_INVITATION_RECIPIENT_STDIN") != "1" {
		t.Skip("no isolated Reference invitation recipient fixture supplied")
	}
	var fixture struct {
		Origin, Certificate, Bearer, OrganizationID, InvitationID, Token string
		CommandID                                                        identity.CommandID
		OrganizationVersion, InvitationVersion                           uint64
	}
	wire, err := io.ReadAll(io.LimitReader(os.Stdin, 16385))
	defer clear(wire)
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if err != nil || len(wire) > 16384 || decoder.Decode(&fixture) != nil || decoder.Decode(new(any)) != io.EOF || fixture.Bearer == "" || fixture.Token == "" || fixture.OrganizationID == "" || fixture.InvitationID == "" || fixture.OrganizationVersion == 0 || fixture.InvitationVersion == 0 {
		t.Fatal("invalid isolated invitation recipient fixture input")
	}
	if _, err := identity.ParseCommandID(string(fixture.CommandID)); err != nil {
		t.Fatal("invalid original invitation acceptance command")
	}
	origin, err := canonicalReferenceDriverOrigin(fixture.Origin)
	trust := x509.NewCertPool()
	if err != nil || !trust.AppendCertsFromPEM([]byte(fixture.Certificate)) {
		t.Fatal("invalid Reference invitation loopback trust")
	}
	transport := &http.Transport{
		TLSClientConfig:       &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13},
		MaxConnsPerHost:       2,
		MaxIdleConns:          2,
		TLSHandshakeTimeout:   2 * time.Second,
		ResponseHeaderTimeout: 6 * time.Second,
	}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	listed, err := identitytest.IdentitytestOrganizationInvitationListMine(t, ctx, identitytest.OrganizationInvitationListMineRequest{
		Client: client, Origin: origin.String(), Bearer: fixture.Bearer, Limit: new(uint32(1)),
	})
	if err != nil || listed == nil {
		t.Fatal("native Reference invitation inbox did not return a response")
	}
	pageBody := readReferenceInvitationRecipientBody(t, listed, fixture.Bearer, fixture.Token)
	defer clear(pageBody)
	var page struct {
		Invitations []struct {
			ID             string    `json:"id"`
			OrganizationID string    `json:"organizationID"`
			Role           string    `json:"role"`
			Status         string    `json:"status"`
			Version        uint64    `json:"version"`
			ExpiresAt      time.Time `json:"expiresAt"`
		} `json:"invitations"`
		NextCursor string `json:"nextCursor,omitempty"`
	}
	decodeReferenceInvitationRecipientJSON(t, pageBody, &page)
	if len(page.Invitations) != 1 || page.NextCursor != "" {
		t.Fatal("isolated native invitation inbox did not contain exactly its original invitation")
	}
	invitation := page.Invitations[0]
	if invitation.ID != fixture.InvitationID || invitation.OrganizationID != fixture.OrganizationID || invitation.Role != "member" || invitation.Status != "pending" || invitation.Version != fixture.InvitationVersion || invitation.ExpiresAt.IsZero() {
		t.Fatal("native invitation inbox changed the original pending invitation")
	}

	accepted, err := identitytest.IdentitytestOrganizationInvitationAccept(t, ctx, identitytest.OrganizationInvitationAcceptRequest{
		Client: client, Origin: origin.String(), Bearer: fixture.Bearer, CommandID: fixture.CommandID,
		OrganizationID: fixture.OrganizationID, InvitationID: fixture.InvitationID,
		OrganizationVersion: fixture.OrganizationVersion, InvitationVersion: fixture.InvitationVersion, Token: fixture.Token,
	})
	if err != nil || accepted == nil {
		t.Fatal("native Reference invitation acceptance did not return a response")
	}
	receiptBody := readReferenceInvitationRecipientBody(t, accepted, fixture.Bearer, fixture.Token)
	defer clear(receiptBody)
	var receipt struct {
		Committed      bool               `json:"committed"`
		CommitOutcome  string             `json:"commitOutcome"`
		CommandID      identity.CommandID `json:"commandID"`
		OrganizationID string             `json:"organizationID"`
		InvitationID   string             `json:"invitationID"`
		MemberID       string             `json:"memberID"`
		BeforeVersion  uint64             `json:"beforeVersion"`
		AfterVersion   uint64             `json:"afterVersion"`
		Error          string             `json:"error,omitempty"`
		Recovery       *struct {
			CommandID     identity.CommandID `json:"commandID"`
			TenantID      string             `json:"tenantID"`
			UserID        string             `json:"userID"`
			ActorID       string             `json:"actorID"`
			ActorKind     string             `json:"actorKind"`
			OperationID   string             `json:"operationID"`
			RecordID      string             `json:"recordID"`
			PolicyID      string             `json:"policyID"`
			PolicyVersion uint64             `json:"policyVersion"`
			SchemaID      string             `json:"schemaID"`
			SchemaVersion uint32             `json:"schemaVersion"`
			CorrelationID string             `json:"correlationID"`
		} `json:"recovery"`
	}
	decodeReferenceInvitationRecipientJSON(t, receiptBody, &receipt)
	if !receipt.Committed || receipt.CommitOutcome != "committed" || receipt.Error != "" || receipt.CommandID != fixture.CommandID || receipt.OrganizationID != fixture.OrganizationID || receipt.InvitationID != fixture.InvitationID || receipt.MemberID == "" || receipt.BeforeVersion != fixture.InvitationVersion || receipt.AfterVersion != receipt.BeforeVersion+1 || receipt.AfterVersion <= receipt.BeforeVersion || receipt.Recovery == nil {
		t.Fatal("native invitation acceptance did not commit the original command and invitation")
	}
	recovery := receipt.Recovery
	if recovery.CommandID != fixture.CommandID || recovery.CorrelationID != string(fixture.CommandID) || recovery.RecordID != fixture.InvitationID || recovery.ActorKind != "user" || recovery.UserID != receipt.MemberID || recovery.ActorID != receipt.MemberID || recovery.TenantID == "" || recovery.PolicyID == "" || recovery.PolicyVersion == 0 || recovery.OperationID != "identity.organization.invitation.accept" || recovery.SchemaID != "organization-invitation-accept" || recovery.SchemaVersion != 1 {
		t.Fatal("native invitation acceptance changed original receipt correlation")
	}
	// This is the original guarded native receipt, not a reconstruction. The
	// parent keeps its remaining current-membership and direct-recovery proof.
	if _, err := fmt.Fprintf(os.Stdout, "identitytest invitation accepted %s\n", base64.RawStdEncoding.EncodeToString(receiptBody)); err != nil {
		t.Fatal("cannot return the guarded invitation acceptance receipt")
	}
}

func readReferenceInvitationRecipientBody(t testing.TB, response *http.Response, secrets ...string) []byte {
	t.Helper()
	if response == nil || response.Body == nil {
		t.Fatal("native invitation response body is absent")
	}
	defer response.Body.Close()
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" || response.StatusCode != http.StatusOK || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
		t.Fatal("native invitation response is not a verified bounded success")
	}
	for _, header := range []string{"Set-Cookie", "Authorization", "X-CSRF-Token"} {
		if len(response.Header.Values(header)) != 0 {
			t.Fatal("native invitation response returned unexpected credential custody")
		}
	}
	// Match the existing private-stdin Reference consumer's 16 KiB envelope.
	body, err := io.ReadAll(io.LimitReader(response.Body, 16385))
	if err != nil || len(body) > 16384 {
		clear(body)
		t.Fatal("native invitation response exceeded its complete bounded envelope")
	}
	// Inspect decoded strings as well as schema below, so escaped credential
	// text cannot pass the secret-echo guard before stdout receipt export.
	decoder := json.NewDecoder(bytes.NewReader(body))
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			clear(body)
			t.Fatal("native invitation response contains invalid JSON")
		}
		text, isText := token.(string)
		if !isText {
			continue
		}
		for _, secret := range secrets {
			if secret != "" && strings.Contains(text, secret) {
				clear(body)
				t.Fatal("native invitation response echoed private credential custody")
			}
		}
	}
	return body
}

func decodeReferenceInvitationRecipientJSON(t testing.TB, body []byte, target any) {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if decoder.Decode(target) != nil || decoder.Decode(new(any)) != io.EOF {
		t.Fatal("native invitation response did not retain its closed JSON contract")
	}
}
