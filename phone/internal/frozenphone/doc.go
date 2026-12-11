// Package frozenphone retains the Nyaruka v2.0.14 parser, formatter and validators
// with their original libphonenumber v9.0.40 metadata. It is the private
// interpreter for the persisted identity.phone.e164-ascii-v1.metadata-v9.0.40
// profile, not a current-metadata API or an ownership/deliverability check.
//
// Metadata is decoded once from retained embedded bytes and is read-only after
// package initialization. The shared upstream protobuf types provide only value
// representation; parsing and validation do not consult upstream metadata.
// Calls may run concurrently, but returned mutable PhoneNumber values must not
// be shared with a concurrent writer. See UPSTREAM.md for provenance and limits.
package frozenphone

// MetadataVersion is the immutable metadata binding of this interpreter.
const MetadataVersion = "v9.0.40"
