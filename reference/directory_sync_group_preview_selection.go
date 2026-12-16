package reference

// DirectoryGroupPreviewSchema selects the native SCIM epoch independently
// of User preview. Zero leaves Group paging unselected.
type DirectoryGroupPreviewSchema uint8

const (
	// DirectoryGroupPreviewExpand admits migration only; it does not serve.
	DirectoryGroupPreviewExpand DirectoryGroupPreviewSchema = iota + 1
	// DirectoryGroupPreviewValidate requires the installed original epoch
	// and permits read-only paging through the existing Group executor.
	DirectoryGroupPreviewValidate
)

func (p DirectoryGroupPreviewSchema) valid() bool {
	return p == DirectoryGroupPreviewExpand || p == DirectoryGroupPreviewValidate
}

func (f *featureState) directoryGroupPreviewPhase() DirectoryGroupPreviewSchema {
	if f == nil || f.directorySync == nil {
		return 0
	}
	return f.directorySync.scope.GroupPreview
}

// Called only after entry through the graph-owned Group worker lifetime gate.
func directoryGroupPreviewReady(state *storeState) bool {
	if state == nil {
		return false
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	return !state.closed && state.features != nil && state.features.composed &&
		state.features.directoryGroupPreviewPhase() == DirectoryGroupPreviewValidate
}

func (f *featureState) directoryInventoryPreviewEpochPhase() DirectoryUserPreviewSchema {
	if phase := f.directoryUserPreviewSchema; phase != 0 {
		return phase
	}
	switch f.directoryGroupPreviewPhase() {
	case DirectoryGroupPreviewExpand:
		return DirectoryUserPreviewExpand
	case DirectoryGroupPreviewValidate:
		return DirectoryUserPreviewValidate
	}
	// This is a shared migration selection, not permission to serve preview.
	if mixed := f.directorySync.mixedSource(); mixed != nil && mixed.sourcePassHistory {
		return DirectoryUserPreviewValidate
	}
	return 0
}
