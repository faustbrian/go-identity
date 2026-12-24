package postgres

import (
	"strings"
	"testing"
)

// The suppression-aware query copies differ from the pinned originals only by
// the marker filter or the v2 index name, so a reworded original cannot leave
// a stale copy behind.
func TestHistoricalPhoneInputSuppressionQueriesTrackOriginals(t *testing.T) {
	marker := "\n AND m." + phoneResetRequestSuppressedColumn + " IS NOT TRUE"
	if strings.Replace(userAnonymizePhoneResetRequestHistoricalInputMarkedObservationSQL, marker, "", 1) != userAnonymizePhoneResetRequestHistoricalInputObservationSQL {
		t.Fatal("marked observation drifted from the original observation")
	}
	if strings.Replace(historicalPhoneResetInputSuppressedRangeReadySQL, historicalPhoneResetInputSuppressedIndexName+"'", "request_key_mappings_phone_reset_historical_input'", 1) != historicalPhoneResetInputRangeReadySQL {
		t.Fatal("v2 range readiness drifted from the original readiness")
	}
	if historicalPhoneResetInputSuppressedSelectionPredicate != historicalPhoneResetInputSelectionPredicate+"\n AND "+phoneResetRequestSuppressedColumn+" IS NOT TRUE" ||
		historicalPhoneResetInputSuppressedIndexPredicate != strings.TrimSuffix(historicalPhoneResetInputIndexPredicate, ")")+" AND ("+phoneResetRequestSuppressedColumn+" IS NOT TRUE))" {
		t.Fatal("v2 predicates drifted from the original predicates")
	}
	// Both page variants derive mechanically from the original page query.
	order := "\n ORDER BY command_id LIMIT $4"
	if strings.Count(historicalPhoneResetInputPageSQL, order) != 1 ||
		historicalPhoneResetInputMarkedPageSQL != strings.Replace(historicalPhoneResetInputPageSQL, order, "\n AND "+phoneResetRequestSuppressedColumn+" IS NOT TRUE"+order, 1) {
		t.Fatal("marked page drifted from the original page")
	}
	if strings.Count(historicalPhoneResetInputPageSQL, historicalPhoneResetInputSelectionPredicate) != 1 ||
		historicalPhoneResetInputSuppressedPageSQL != strings.Replace(historicalPhoneResetInputPageSQL, historicalPhoneResetInputSelectionPredicate, historicalPhoneResetInputSuppressedSelectionPredicate, 1) {
		t.Fatal("v2 page drifted from the original page")
	}
	if got := historicalPhoneCutoffBodies(); len(got) != 2 || got[0] != historicalPhoneCutoffBody() || got[1] != phoneResetRequestSuppressedCutoffBody || got[0] == got[1] {
		t.Fatal("cutoff bodies must be the original and the suppression-aware one")
	}
	states := map[historicalPhoneInputStorage][2]string{
		{}:                          {historicalPhoneResetInputPageSQL, userAnonymizePhoneResetRequestHistoricalInputObservationSQL},
		{marker: true}:              {historicalPhoneResetInputMarkedPageSQL, userAnonymizePhoneResetRequestHistoricalInputMarkedObservationSQL},
		{marker: true, index: true}: {historicalPhoneResetInputSuppressedPageSQL, userAnonymizePhoneResetRequestHistoricalInputMarkedObservationSQL},
	}
	for s, want := range states {
		if s.pageSQL() != want[0] || s.observationSQL() != want[1] {
			t.Fatal("storage state selected the wrong queries", s)
		}
	}
}
