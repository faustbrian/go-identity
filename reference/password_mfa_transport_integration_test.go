//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// Intercept only the disposable loopback driver's final session transaction.
// The database receives COMMIT, but its acknowledgement never reaches pgx.
// No SQL values, proof bytes, cookies or credentials are recorded or logged.
type completionCommitFault struct {
	mfaChallenge             bool
	factorProof              bool
	regeneration             bool
	factorManagement         bool
	replacementConfirmation  bool
	emailRemoval             bool
	phoneRemoval             bool
	phonePasswordReset       bool
	beforeCommit             bool
	emailPreparation         bool
	emailVerification        bool
	registrationVerification bool
	emailFactorUse           bool
	socialLinkAttachment     bool
	socialUnlink             bool
	privacyExport            bool
	auditExport              bool
	apiKeyExpiry             bool
	adminPasswordSet         bool
	commandClaim             bool
	armed                    atomic.Bool
	hit                      atomic.Bool
}

func (f *completionCommitFault) dial(ctx context.Context, network, address string) (net.Conn, error) {
	c, err := (&net.Dialer{}).DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	return &completionCommitConn{Conn: c, fault: f}, nil
}

type completionCommitConn struct {
	net.Conn
	fault    *completionCommitFault
	mutation atomic.Bool
	linkPlan atomic.Bool
	pending  []byte // The sole pgx backend-message reader owns this bounded buffer.
}

func TestCompletionFaultReaderPreservesPartialFrame(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	deadline := time.Now().Add(time.Second)
	_ = client.SetDeadline(deadline)
	_ = server.SetDeadline(deadline)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = server.Write([]byte{'Z', 0, 0})
		_ = server.Close()
	}()
	defer func() { <-done }()
	c := &completionCommitConn{Conn: client, fault: &completionCommitFault{}}
	var output [8]byte
	n, _ := c.Read(output[:])
	if n != 3 || !bytes.Equal(output[:n], []byte{'Z', 0, 0}) {
		t.Fatal("fault reader discarded partial frame bytes")
	}
}

func (c *completionCommitConn) Write(p []byte) (int, error) {
	if len(p) >= 5 && p[0] == 'Q' && bytes.EqualFold(p[5:], []byte("rollback\x00")) {
		c.mutation.Store(false)
	}
	selected := bytes.Contains(p, []byte(".sessions(tenant_id,session_id,user_id,family_id,version,family_version,state,digest_version,digest,expires_at,record)"))
	if c.fault.factorProof {
		selected = bytes.Contains(p, []byte("INSERT INTO identity_mfa.factor_verifications("))
	}
	if c.fault.regeneration {
		selected = bytes.Contains(p, []byte("INSERT INTO identity_mfa.recovery_sets("))
	}
	if c.fault.factorManagement {
		selected = bytes.Contains(p, []byte("INSERT INTO identity_mfa.factor_update_effects(")) || bytes.Contains(p, []byte("INSERT INTO identity_mfa.otp_factor_update_effects("))
	}
	if c.fault.replacementConfirmation {
		selected = bytes.Contains(p, []byte("UPDATE identity_mfa.totp_factors SET state=2,confirmed_at="))
	}
	if c.fault.emailRemoval {
		selected = bytes.Contains(p, []byte("INSERT INTO identity.status_consumers("))
	}
	if c.fault.phoneRemoval {
		selected = bytes.Contains(p, []byte("INSERT INTO identity.status_consumers("))
	}
	if c.fault.phonePasswordReset {
		selected = bytes.Contains(p, []byte(".password_resets(tenant_id,command_id,purpose,user_id,credential_id,"))
	}
	if c.fault.emailPreparation {
		selected = bytes.Contains(p, []byte("UPDATE identity.commands SET preparation_ciphertext="))
	}
	if c.fault.privacyExport {
		selected = bytes.Contains(p, []byte("INSERT INTO identity.privacy_export_jobs("))
	}
	if c.fault.auditExport {
		selected = bytes.Contains(p, []byte("SELECT audit.stage_audit_export_artifact("))
	}
	if c.fault.apiKeyExpiry {
		selected = bytes.Contains(p, []byte("INSERT INTO identity_api_keys.command_effects("))
	}
	if c.fault.emailVerification {
		selected = bytes.Contains(p, []byte("UPDATE identity.identifiers SET kind="))
	}
	if c.fault.adminPasswordSet {
		selected = bytes.Contains(p, []byte("INSERT INTO identity_password.replacements("))
	}
	if c.fault.commandClaim {
		selected = bytes.Contains(p, []byte("INSERT INTO identity.identity_command_id_claims"))
	}
	if c.fault.registrationVerification {
		selected = bytes.Contains(p, []byte("UPDATE identity.identifiers SET verified=true,version=version+1"))
	}
	if c.fault.mfaChallenge {
		selected = bytes.Contains(p, []byte("INSERT INTO identity_mfa.continuations("))
	}
	if c.fault.emailFactorUse {
		selected = bytes.Contains(p, []byte("UPDATE identity_mfa.factor_verifications SET used_command_id="))
	}
	if c.fault.socialLinkAttachment {
		// DescribeExec may send Parse and Bind separately. Retain only the
		// selected SQL shape until this transaction ends; no values are saved.
		if bytes.Contains(p, []byte("UPDATE identity.commands SET command_plan=$4")) {
			c.linkPlan.Store(true)
		}
		selected = c.linkPlan.Load() && bytes.Contains(p, []byte("identity.account.link-token"))
	}
	if c.fault.socialUnlink {
		selected = bytes.Contains(p, []byte(`DELETE FROM "identity_social".token_sets`))
	}
	if c.fault.armed.Load() && selected {
		c.mutation.Store(true)
	}
	// The selected phone case also proves the opposite ambiguous transport
	// outcome: close before COMMIT reaches PostgreSQL, after protected writes.
	if c.fault.beforeCommit && c.fault.armed.Load() && c.mutation.Load() && len(p) >= 5 && p[0] == 'Q' && bytes.EqualFold(p[5:], []byte("commit\x00")) && c.fault.hit.CompareAndSwap(false, true) {
		_ = c.Conn.Close()
		return 0, io.ErrUnexpectedEOF
	}
	return c.Conn.Write(p)
}

func (c *completionCommitConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if len(c.pending)+n > (16<<20)+5 {
		return 0, io.ErrUnexpectedEOF
	}
	c.pending = append(c.pending, p[:n]...)
	for len(c.pending) >= 5 {
		size := binary.BigEndian.Uint32(c.pending[1:5])
		if size < 4 || size > 16<<20 {
			return 0, io.ErrUnexpectedEOF
		}
		if len(c.pending) < int(size)+1 {
			break
		}
		message := c.pending[:int(size)+1]
		if message[0] == 'C' && bytes.Equal(message[5:], []byte("COMMIT\x00")) && c.mutation.Load() && c.fault.armed.Load() && c.fault.hit.CompareAndSwap(false, true) {
			_ = c.Conn.Close()
			return 0, io.ErrUnexpectedEOF
		}
		if message[0] == 'Z' && len(message) == 6 && message[5] == 'I' {
			c.mutation.Store(false)
			c.linkPlan.Store(false)
		}
		c.pending = c.pending[len(message):]
	}
	return n, err
}
