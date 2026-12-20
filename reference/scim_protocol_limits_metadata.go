package reference

import scim "github.com/faustbrian/go-scim"

// SCIMProtocolLimitsMetadata is a detached snapshot of the selected ordinary
// SCIM resource and Bulk profiles. A nil profile means it is not selected.
// Limits are configuration metadata, not evidence of route availability,
// authentication, provisioning authority or service health.
type SCIMProtocolLimitsMetadata struct {
	ManagedResources   *SCIMManagedProtocolLimitsMetadata
	PreprovisionedBulk *SCIMPreprovisionedBulkLimitsMetadata
}

// SCIMManagedProtocolLimitsMetadata contains the common resource limits of the
// selected managed profile. A nil GroupMembers or Bulk means that selection
// is absent. A non-nil GroupMembers of zero intentionally permits only empty
// Groups, not the default member ceiling. Bulk is the selected retained policy;
// construction of the HTTP feature separately validates its compatibility with
// resource and network limits.
type SCIMManagedProtocolLimitsMetadata struct {
	Limits       SCIMResourceLimitsMetadata
	GroupMembers *int
	Bulk         *SCIMBulkLimitsMetadata
}

// SCIMResourceLimitsMetadata contains only the retained numeric protocol
// bounds. Page limits count resources; attributes, tokens, nodes, operations
// and snapshot resources are counts; depths are levels; byte fields are bytes.
// SnapshotBytes bounds fallback Resource JSON, not memory allocated by the
// process. Zero ErrorDetailBytes suppresses safe detail strings.
type SCIMResourceLimitsMetadata struct {
	PageDefault, PageMax                                            int
	FilterBytes, FilterTokens, FilterDepth, FilterNodes, PathBytes  int
	ResourceDepth, ResourceAttributes, StringBytes, PatchOperations int
	BodyBytes, ResponseBytes, SnapshotResources, ErrorDetailBytes   int
	SnapshotBytes                                                   int
}

// SCIMBulkLimitsMetadata contains the selected request-planning and response
// limits. MaxOperations counts request children; byte fields retain the native
// request/response policy's units and semantics. ErrorDetailBytes bounds Bulk
// child error details independently of the ordinary resource error ceiling.
type SCIMBulkLimitsMetadata struct {
	MaxOperations     int
	MaxPayloadBytes   int
	MaxOperationBytes int
	MaxResponseBytes  int
	ErrorDetailBytes  int
}

// SCIMPreprovisionedBulkLimitsMetadata describes the separately authorized
// Bulk-only profile. The native executor exposes only its effective Bulk
// policy and the page maximum used by discovery. Nil fields mean unavailable,
// not defaulted or inherited from a managed profile. The page default and
// Group member cap are not exposed by the retained executor's metadata API.
type SCIMPreprovisionedBulkLimitsMetadata struct {
	DiscoveryPageMax *int
	Bulk             *SCIMBulkLimitsMetadata
}

// SCIMProtocolLimitsMetadata reads configuration metadata retained by the
// composed store graph without I/O or request admission. A false result means
// there is no composed store handle; a true result with nil profiles means
// neither ordinary SCIM profile is selected. Closing the graph does not erase
// the metadata. Every returned pointer is caller-owned. The separate managed
// connection administration routes are not ordinary resource/Bulk profiles.
func (s StoreSet) SCIMProtocolLimitsMetadata() (SCIMProtocolLimitsMetadata, bool) {
	if s.state == nil {
		return SCIMProtocolLimitsMetadata{}, false
	}
	s.state.mu.Lock()
	features := s.state.features
	s.state.mu.Unlock()
	if features == nil {
		return SCIMProtocolLimitsMetadata{}, true
	}
	return SCIMProtocolLimitsMetadata{
		ManagedResources:   managedSCIMProtocolLimitsMetadata(features.httpManagedSCIMUsers),
		PreprovisionedBulk: readPreprovisionedSCIMBulkLimitsMetadata(features.scimBulk),
	}, true
}

func managedSCIMProtocolLimitsMetadata(s *managedSCIMUsersState) *SCIMManagedProtocolLimitsMetadata {
	if s == nil {
		return nil
	}
	l := s.limits
	metadata := &SCIMManagedProtocolLimitsMetadata{Limits: SCIMResourceLimitsMetadata{
		PageDefault: l.PageDefault, PageMax: l.PageMax,
		FilterBytes: l.FilterBytes, FilterTokens: l.FilterTokens, FilterDepth: l.FilterDepth, FilterNodes: l.FilterNodes, PathBytes: l.PathBytes,
		ResourceDepth: l.ResourceDepth, ResourceAttributes: l.ResourceAttributes, StringBytes: l.StringBytes, PatchOperations: l.PatchOperations,
		BodyBytes: l.BodyBytes, ResponseBytes: l.ResponseBytes, SnapshotResources: l.SnapshotResources, SnapshotBytes: l.SnapshotBytes,
		ErrorDetailBytes: l.ErrorDetailBytes,
	}}
	groupsSelected := s.getGroup || s.listGroups || s.createGroup || s.replaceGroup ||
		s.patchGroup || s.deleteGroup || s.searchGroups || s.searchRoot || s.bulk != nil
	if groupsSelected {
		metadata.GroupMembers = new(s.maxGroupMembers)
	}
	if s.bulk != nil {
		policy := s.bulk.policy.Group
		metadata.Bulk = projectSCIMBulkLimits(policy.Request, policy.Response)
	}
	return metadata
}

func readPreprovisionedSCIMBulkLimitsMetadata(s *scimBulkState) *SCIMPreprovisionedBulkLimitsMetadata {
	if s == nil {
		return nil
	}
	if s.executor == nil {
		return &SCIMPreprovisionedBulkLimitsMetadata{}
	}
	request, response := s.executor.BulkPolicies()
	metadata := preprovisionedSCIMBulkLimitsMetadata(request, response, s.executor.BulkDiscoveryPageMax())
	return &metadata
}

func preprovisionedSCIMBulkLimitsMetadata(request scim.BulkPolicy, response scim.BulkResponsePolicy, pageMax int) SCIMPreprovisionedBulkLimitsMetadata {
	var metadata SCIMPreprovisionedBulkLimitsMetadata
	// The native metadata getters return zero for an unavailable executor.
	if pageMax > 0 {
		metadata.DiscoveryPageMax = new(pageMax)
	}
	if request.MaxOperations > 0 && response.MaxBytes > 0 {
		metadata.Bulk = projectSCIMBulkLimits(request, response)
	}
	return metadata
}

func projectSCIMBulkLimits(request scim.BulkPolicy, response scim.BulkResponsePolicy) *SCIMBulkLimitsMetadata {
	return &SCIMBulkLimitsMetadata{
		MaxOperations:     request.MaxOperations,
		MaxPayloadBytes:   request.MaxPayloadBytes,
		MaxOperationBytes: request.MaxOperationBytes,
		MaxResponseBytes:  response.MaxBytes,
		ErrorDetailBytes:  response.ErrorDetailBytes,
	}
}
