package sessionhttp

// SetPreAuthAccountSetCookieStep replaces the step that runs before the
// account-set cookie is revealed and returns a function restoring it. Tests
// that use it must not run in parallel.
func SetPreAuthAccountSetCookieStep(step func()) (restore func()) {
	previous := preAuthAccountSetCookieStep
	preAuthAccountSetCookieStep = step
	return func() { preAuthAccountSetCookieStep = previous }
}
