package sessionvalkey

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"strconv"
)

// LifecycleProjectionDigest identifies the configured positive-cache projection
// for durable invalidation binding, not authentication or revocation authority.
// It is HMAC-SHA-256 under NamespaceKey over a versioned, length-delimited domain,
// profile, topology, exact frozen dial address, namespace and deployment epoch.
// Identical configuration retains its identity across Cache instances/restarts;
// changing any of those fields or NamespaceKey changes the identity. Address
// spelling is significant: DNS aliases and alternative spellings are not equated.
// Password, username, TLS credentials, codec keys and operational limits are not
// projection selectors and do not affect the digest.
//
// The method performs no IO, DNS, clock read or cache operation. Success proves
// neither server health nor invalidation completion. It is safe concurrently
// with Close: a successful read precedes a concurrent close at the existing
// lifecycle lock. Nil/zero caches return ErrInvalidInput; closed caches return
// ErrUnavailable. Failures return a zero digest and a redacted sentinel error.
func (c *Cache) LifecycleProjectionDigest() ([32]byte, error) {
	if c == nil || c.codec == nil || c.clock == nil || c.lifetime == nil || c.stop == nil {
		return [32]byte{}, ErrInvalidInput
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return [32]byte{}, ErrUnavailable
	}

	// New freezes these selectors and the namespace key. Use its actual dial
	// address rather than inferring server equivalence from configuration text.
	mac := hmac.New(sha256.New, []byte(c.config.NamespaceKey.state.value))
	for _, part := range []string{
		"identity-session-valkey-lifecycle-projection-v1",
		c.config.Profile,
		c.config.Topology,
		c.address,
		c.config.Namespace,
		strconv.FormatUint(c.config.DeploymentEpoch, 10),
	} {
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(part)))
		_, _ = mac.Write(size[:])
		_, _ = io.WriteString(mac, part)
	}
	var digest [32]byte
	copy(digest[:], mac.Sum(nil))
	return digest, nil
}
