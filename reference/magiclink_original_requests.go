package reference

// Original prospective callbacks still authenticate the installed registration
// journal and factor-purpose suffix. Retaining those exact physical histories
// does not enable current signup or generate another migration identity.
func (c *MagicLinkConfiguration) retainsSignupHistory() bool {
	if c == nil {
		return false
	}
	if c.Request.Signup != nil {
		return true
	}
	for _, original := range c.OriginalRequests {
		if original.Signup != nil {
			return true
		}
	}
	return false
}
