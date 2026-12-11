# Retained phone interpreter

This private package preserves the existing
`identity.phone.e164-ascii-v1.metadata-v9.0.40` identifier profile when another
consumer selects newer Nyaruka metadata through Go module version selection.
It is a retained specialist implementation, not a replacement phone parser.

## Immutable inputs

The source and three compressed data files come from
[`github.com/nyaruka/phonenumbers/v2@v2.0.14`](https://github.com/nyaruka/phonenumbers/tree/d586aeb6aac459d04c2f2b61ab9e4d7c8a9c7d43),
commit `d586aeb6aac459d04c2f2b61ab9e4d7c8a9c7d43`.
Its authenticated Go module checksum is
`h1:hgxmpkDTy/rvl/3yx5oPXiRHWZmkw8Tbd6WkBpavJBA=`.
`UPSTREAM.sha256` records the SHA-256 of every adopted input and the original
schemas. These are **upstream input** hashes, not hashes of locally transformed
Go files. The gzip assets retain the exact upstream bytes, despite their
historical `.xml.gz` filenames containing serialized protobuf/binary data.

The decoded territory protobuf has SHA-256
`6f2f08eb435bd3ce6e34aee65f7f608b1d32409f0022a0f21ff7e11a3bdb91e4`;
the decoded short-number protobuf has SHA-256
`a0f6f50b66467f0c83d90ddd08d30435b112b76a50e5cb56035859cf5220f8bc`;
the decoded country-code region map has SHA-256
`ba422fe7766527d4842ea5391860205ccc712bbe6d136dacad0ea4ccfa339d38`.

The original `metadata/version.go` declares the data release as Google's
[`libphonenumber v9.0.40`](https://github.com/google/libphonenumber/tree/v9.0.40).
The original `SYNC.md` separately records Java algorithm reconciliation at
v9.0.38, including the RFC3966 bounds and supplementary-plane digit divergences;
this adoption preserves those algorithms and divergences. A data version is
not a claim that the Go algorithms were reconciled to that same release.

Only public protobuf message/enum definitions are shared with
[`v2.1.0`](https://github.com/nyaruka/phonenumbers/tree/b3219ebc597ed510f94b74fa3f399f499c13b148),
commit `b3219ebc597ed510f94b74fa3f399f499c13b148`. Both `.proto` files **and**
their generated `.pb.go` files are byte-identical between these two releases;
their digests are recorded in `UPSTREAM.sha256`. The aliases do not invoke
the newer interpreter or read its metadata. No generated protobuf definitions
are copied, so this package adds no descriptor registrations.

## Transformations

| Upstream input | Local adoption |
| --- | --- |
| `phonenumberutil.go` | Relocate package/imports; retain the six caller operations and their function dependency closure; remove text matching and other unreachable operations/imports/static lookup declarations. |
| `shortnumberinfo.go` | Retain initialization and the short-number validation dependency closure; make the init-only collection decoder private and remove its unused reload/cache seam. |
| `metadata/source.go` | Relocate imports; retain original metadata decoding and lookup derivation; remove `Use`, privatize loaders, and remove the unused reload/cache seam. State is initialized once. |
| `metadata/metadata_util.go` | Retain the exact `HasPossibleLength` body as the local `hasPossibleLength` function; aliases cannot define methods. No current helper method supplies historical length semantics. |
| `enums.go`, `errors.go` | Retain the format/type/length-result enums and parse errors; omit text-matching enums. |
| `internal/{character,regexcache,regexbasedmatcher,stringbuilder,serialize}` | Relocate imports; preserve used helper implementations; omit prefix-map lookup and as-you-type-only builder operations. |
| Protobuf definitions | Alias the shared public value types/constants; do not copy generated registrations. |
| Three gzip data files | Copy unchanged and embed privately; omit alternate-format, carrier, geocoding and timezone data. |

Production source was regenerated from the authenticated upstream inputs, not
copied from a feasibility prototype. There is no runtime input, updater, global
metadata replacement or second registration mechanism. Mutable metadata pointers
and maps stay inside this private package family and are only read after init;
the regex cache retains its original synchronization.

`LICENSE-MIT` preserves Nyaruka's license. `LICENSE-APACHE-2.0` and the copyright
notices in `types.go` and `metadata/types.go` preserve the Libphonenumber Authors'
Apache licensing for the ported algorithms, schemas and data. This document
records the local modifications as required by Apache License section 4(b).

## Adoption and maintenance

`phone/number.go` must call this package's `GetCountryCodeForRegion`,
`ParseAndKeepRawInput`, `IsValidNumber`, `IsValidShortNumber`, `Format` and
`IsValidNumberForRegion`, and bind the profile to `MetadataVersion`. The retained
`PhoneNumber`, source enums and format enums keep those call sites unchanged.
Strict ASCII input, context cancellation, display rules, redaction and persisted
record checks remain the enclosing phone policy's responsibility. The broader
upstream API is not this package's supported consumer contract.

For inspection or reproduction, obtain the authenticated module with ordinary
Go checksum verification, then check `UPSTREAM.sha256` from its extracted
`github.com/nyaruka/phonenumbers/v2@v2.0.14` directory:

```sh
shasum -a 256 -c /path/to/phone/internal/frozenphone/UPSTREAM.sha256
```

Reapply only the transformations above, then format the Go files with `gofmt`.
Do not update this binding's algorithms/data in place. A new interpretation
requires an explicit new identifier profile and compatibility decision. Before
changing the shared upstream value-type dependency, verify the recorded schemas
and generated representations remain compatible; a module upgrade alone must
not change this interpreter's results.

Integration verification must retain old-profile binding vectors and
canonicalization parity, interleaved old/current interpretation, concurrent
read-only use, one registration per protobuf file and the real Reference phone
password-reset consumer. A feasibility log is not production verification.
