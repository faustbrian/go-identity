package postgres

import "testing"

// A current risk policy or HIBP configuration observation is valid only
// with every identifying field set; each field cleared alone invalidates
// it.
func TestCurrentSnapshotsNeedEveryField(t *testing.T) {
	config, _ := hibpCurrentPolicyConfig(t)
	hibpCurrent, riskCurrent := hibpPolicySnapshots(config)
	if !hibpCurrent.Valid() || !riskCurrent.Valid() {
		t.Fatal("the issued observations are not valid")
	}
	for name, clear := range map[string]func(*RiskCurrentPolicy){
		"tenant":            func(s *RiskCurrentPolicy) { s.tenant = "" },
		"policy":            func(s *RiskCurrentPolicy) { s.policyID = "" },
		"binding":           func(s *RiskCurrentPolicy) { s.binding = RiskCurrentPolicy{}.binding },
		"revision":          func(s *RiskCurrentPolicy) { s.revision = 0 },
		"generation":        func(s *RiskCurrentPolicy) { s.generation = 0 },
		"authority version": func(s *RiskCurrentPolicy) { s.authorityVersion = 0 },
		"key reference":     func(s *RiskCurrentPolicy) { s.keyReference = "" },
		"key generation":    func(s *RiskCurrentPolicy) { s.keyGeneration = 0 },
	} {
		s := riskCurrent
		clear(&s)
		if s.Valid() {
			t.Fatal("a risk policy observation without its field was valid", name)
		}
	}
	for name, clear := range map[string]func(*HIBPCurrentConfiguration){
		"owner":             func(s *HIBPCurrentConfiguration) { s.owner = nil },
		"binding":           func(s *HIBPCurrentConfiguration) { s.binding = HIBPCurrentConfiguration{}.binding },
		"version":           func(s *HIBPCurrentConfiguration) { s.version = 0 },
		"generation":        func(s *HIBPCurrentConfiguration) { s.generation = 0 },
		"authority version": func(s *HIBPCurrentConfiguration) { s.authorityVersion = 0 },
		"global version":    func(s *HIBPCurrentConfiguration) { s.globalVersion = 0 },
		"tenant version":    func(s *HIBPCurrentConfiguration) { s.tenantVersion = 0 },
	} {
		s := hibpCurrent
		clear(&s)
		if s.Valid() {
			t.Fatal("an HIBP configuration observation without its field was valid", name)
		}
	}
}
