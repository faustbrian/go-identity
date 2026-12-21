# Borrow the closed managed SCIM connection service

After composing and initializing the existing managed SCIM graph, explicitly
call `FeatureSet.ManagedSCIMConnectionService(actualAdminAuthentication)` for
one actual administrator request. This borrows the native owner already
selected by `HTTPManagedSCIMCreate`; an unselected or closed graph rejects the
factory. It does not enable another HTTP route or install another schema.

The returned `scim.ConnectionService` has exactly the root's eight typed
connection operations. For example, call `ConnectionGet` with the original
`ConnectionID`, or `ConnectionCreate` with the exact organization/provider,
mappings and original retry key. Tenant and actor come from current native
authentication, never from a caller-selected actor field. Each operation still
checks current native authority and joins Reference startup, cancellation and
`StoreSet.Close`; retaining a handle cannot preserve authority after closure.

Create and rotate reveal a bearer only on the invocation that proves its own
original commit. An exact retry returns original metadata without another
bearer or token ID. Results reject implicit JSON export; use only the existing
explicit authorized transport projection. Rotation and token revocation retain
the exact commands prepared by their existing native owners. This factory
adds no command preparation method, retry journal or credential generator.
Use the existing HTTP operations when operating through HTTP rather than
building a second transport around this handle.

## Separately selected cookie reconciliation

The bearer-only factory does not select reconciliation. To borrow that
operation, the graph must already select `HTTPManagedSCIMConnectionReconcile`.
Call `ManagedSCIMConnectionServiceWithCookieReconciliation` with the current
administrator authentication and a `ManagedSCIMConnectionCookieBinding` holding
the actual cookie authentication, parsed stored synchronizer and original
idempotency key. Reference chooses that graph's exact reconciliation owner and
its native service; the caller cannot inject a different owner. A foreign cookie
tenant is rejected, and an absent or stale synchronizer still fails on recovery.

The selected native dry-run or one-withdrawal profile stays unchanged. The
factory does not change inspection into Apply or widen the selected profile.
Original HTTP origin, CSRF transport and rate admission remain the existing
transport's responsibility. The Go binding supplies no transport approval.

Both factories borrow credentials only for the current request. Construct a
fresh handle from the retry's actual current authentication; do not retain
either handle or cookie binding after that request. They own no separate pool,
background worker or shutdown lifecycle. Existing default HTTP/profile
selection remains unchanged.
