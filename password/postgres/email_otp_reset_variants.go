package passwordpostgres

// Nil selections retain the installed ordinary-link profile. The selected
// email-code shapes carry their additional native custody without mode flags
// or optional fields that could combine independent recovery profiles.

//sumtype:decl
type resetCompletionSelection interface{ resetCompletionSelection() }

type linkResetCompletion struct{}

func (linkResetCompletion) resetCompletionSelection()      {}
func (*emailOTPResetCompletion) resetCompletionSelection() {}

func (p *resetCompletionPhase) emailOTP() *emailOTPResetCompletion {
	if p == nil {
		return nil
	}
	switch selected := p.selection.(type) {
	case nil, linkResetCompletion:
		return nil
	case *emailOTPResetCompletion:
		return selected
	}
	return nil
}

//sumtype:decl
type resetRequestSelectionProfile interface{ resetRequestSelectionProfile() }

type linkResetSource struct{}

func (linkResetSource) resetRequestSelectionProfile()      {}
func (*emailOTPResetSource) resetRequestSelectionProfile() {}

func (p *resetRequestPhase) emailOTP() *emailOTPResetSource {
	if p == nil {
		return nil
	}
	switch selected := p.selection.(type) {
	case nil, linkResetSource:
		return nil
	case *emailOTPResetSource:
		return selected
	}
	return nil
}

//sumtype:decl
type resetRequestDeliveryProfile interface{ resetRequestDeliveryProfile() }

type linkResetDelivery struct{}

func (linkResetDelivery) resetRequestDeliveryProfile()      {}
func (*emailOTPResetDelivery) resetRequestDeliveryProfile() {}

func (d resetRequestDelivery) emailOTP() *emailOTPResetDelivery {
	switch selected := d.selection.(type) {
	case nil, linkResetDelivery:
		return nil
	case *emailOTPResetDelivery:
		return selected
	}
	return nil
}
