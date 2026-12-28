package mfapostgres

// continuationOriginLiveSQL is the shared predicate on a continuation's
// origin command j (identity.commands) and continuation c. A non-OAuth origin
// must have committed. An identity/oauth signin origin is admitted only when it
// ended through the refusal terminal (aborted, class denied) with its sealed
// preparation output retained at the command's current generation, exactly as
// PersistOAuthContinuation requires; a committed OAuth signin already issued
// its session, so no continuation may hang off it.
const continuationOriginLiveSQL = `(c.origin_purpose<>'identity.oauth.callback' AND j.state='committed'
 OR c.origin_purpose='identity.oauth.callback' AND j.state='aborted' AND j.terminal_class='denied'
 AND j.preparation_ciphertext IS NOT NULL AND j.preparation_ciphertext_generation=j.generation)`
