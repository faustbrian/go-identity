package session

import (
	"net/http"
	"time"
)

// TrustedDeviceCookieAttributes returns a credential-free, fixed host cookie.
// The transport owns setting the issued opaque credential and writing the HTTP
// response; attributes do not grant trusted-device or session authority. The
// caller must supply the original authoritative expiry, not a renewed TTL or
// client input. Remaining whole seconds are retained independently of ordinary
// session remember policy. Less than one second returns ErrExpired; invalid
// times or more than 90 days remaining return ErrInvalidTime and no attributes.
func TrustedDeviceCookieAttributes(now, originalExpiresAt time.Time) (http.Cookie, error) {
	if !validTime(now) || !validTime(originalExpiresAt) {
		return http.Cookie{}, ErrInvalidTime
	}
	remaining := originalExpiresAt.Sub(now)
	if remaining < time.Second {
		return http.Cookie{}, ErrExpired
	}
	// Reference trusted_device.ttl permits 1..90 days; issuance and use-time
	// eligibility remain the native owner's responsibility, not cookie policy.
	if remaining > 90*24*time.Hour {
		return http.Cookie{}, ErrInvalidTime
	}
	seconds := int(remaining / time.Second)
	return http.Cookie{
		Name: "__Host-identity_trusted_device", Path: "/", Secure: true,
		HttpOnly: true, SameSite: http.SameSiteLaxMode,
		MaxAge: seconds, Expires: now.Add(time.Duration(seconds) * time.Second).UTC(),
	}, nil
}

// TrustedDeviceCookieDeletionAttributes returns an empty cookie with the exact
// trusted-device host scope, negative Max-Age and past expiry. Deletion does not
// revoke server-side authority and never clears an ordinary session cookie.
func TrustedDeviceCookieDeletionAttributes() http.Cookie {
	return http.Cookie{
		Name: "__Host-identity_trusted_device", Path: "/", Secure: true,
		HttpOnly: true, SameSite: http.SameSiteLaxMode,
		MaxAge: -1, Expires: time.Unix(1, 0).UTC(),
	}
}
