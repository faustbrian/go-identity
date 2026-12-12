package identitytest

import (
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// The Reference fixture's configured DNS RP is independent of its disposable
// loopback TLS listener. Only HTTP authority and Origin select that RP: TLS,
// cookie custody and response URLs must continue to identify the real listener.
type passkeyReferenceRoute struct {
	endpoint  url.URL
	origin    string
	authority string
}

// The returned transport is the caller's validated transport, not a clone or a
// new dial policy. The operation owner retains cloning, deadlines and cleanup.
func newPasskeyReferenceRoute(client *http.Client, endpoint, rpOrigin string) (passkeyReferenceRoute, *http.Transport, error) {
	invalid := identity.InvalidInputError{Field: "passkey_reference_route"}
	if !testing.Testing() {
		return passkeyReferenceRoute{}, nil, invalid
	}
	physical, transport, err := validateVerifiedLoopbackClient(client, endpoint)
	if err != nil {
		return passkeyReferenceRoute{}, nil, invalid
	}
	rp, err := canonicalPasskeyReferenceOrigin(rpOrigin)
	if err != nil {
		return passkeyReferenceRoute{}, nil, invalid
	}
	return passkeyReferenceRoute{endpoint: *physical, origin: rpOrigin, authority: rp.Host}, transport, nil
}

// apply changes only a newly constructed request's HTTP Host and Origin. It
// never retargets URL or TLS, consults a jar, rewrites an adopted SessionFixture
// origin, or changes the original response's Request URL.
func (route passkeyReferenceRoute) apply(request *http.Request) error {
	invalid := identity.InvalidInputError{Field: "passkey_reference_route"}
	if !testing.Testing() || request == nil || request.URL == nil || route.endpoint.Host == "" || route.origin == "" || route.authority == "" {
		return invalid
	}
	if request.URL.Scheme != route.endpoint.Scheme || request.URL.Host != route.endpoint.Host || request.URL.User != nil || request.URL.Opaque != "" || request.URL.Fragment != "" || request.URL.RawFragment != "" {
		return invalid
	}
	request.Host = route.authority
	if request.Header == nil {
		request.Header = make(http.Header)
	}
	request.Header.Set("Origin", route.origin)
	return nil
}

// Use the loopback profile's 256-byte origin ceiling, with exact lower-case
// ASCII DNS labels instead of an IP listener. Do not infer aliases, normalize
// DNS spelling or silently discard default ports or other URL components.
func canonicalPasskeyReferenceOrigin(origin string) (*url.URL, error) {
	invalid := identity.InvalidInputError{Field: "passkey_reference_route"}
	if origin == "" || len(origin) > 256 {
		return nil, invalid
	}
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Scheme != "https" || parsed.User != nil || parsed.Path != "" || parsed.RawPath != "" || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" || parsed.RawFragment != "" || parsed.Opaque != "" || parsed.String() != origin {
		return nil, invalid
	}
	host := parsed.Hostname()
	if host == "" || len(host) > 253 || net.ParseIP(host) != nil {
		return nil, invalid
	}
	labels := strings.Split(host, ".")
	// An all-numeric final component is not a DNS RP spelling; it can also
	// select a noncanonical IPv4 address in URL consumers.
	if strings.Trim(labels[len(labels)-1], "0123456789") == "" {
		return nil, invalid
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return nil, invalid
		}
		for i := range len(label) {
			c := label[i]
			if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' {
				continue
			}
			return nil, invalid
		}
	}
	authority := host
	if rawPort := parsed.Port(); rawPort != "" {
		port, err := strconv.Atoi(rawPort)
		if err != nil || port < 1 || port > 65535 || port == 443 || rawPort != strconv.Itoa(port) {
			return nil, invalid
		}
		authority += ":" + rawPort
	}
	if parsed.Host != authority {
		return nil, invalid
	}
	return parsed, nil
}
