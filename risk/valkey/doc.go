// Package valkey is the native ephemeral risk adapter under development.
// Owned command planning authenticates core command custody and
// prepares one same-slot key set. Strict reply decoding preserves original
// post-state and observation times, failing unknown on incomplete replies.
// VelocityRecovery owns bounded verified TLS transport, recovery and a private
// core custody graph. Its journal-fenced store requires the concrete primary's
// opaque activated connection; importing or constructing grants no admission.
// Joint primary/native composition and release verification remain unfinished.
package valkey

import "time"

// ReplayHorizon is how long the velocity mutation and recovery replay scripts
// keep a committed attempt's probe and replay keys (mutation.lua and
// recovery_replay.lua horizon), independent of any counter window. Velocity
// state written for an attempt has expired from Valkey once this long has
// passed after its latest counter window.
const ReplayHorizon = time.Hour
