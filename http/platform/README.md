# platformhttp

Platform authority catalog routes for go-identity: create, update and
delete of platform permission statements and roles on the control-plane
tenant. The deployment supplies an `Owner` that adapts the native platform
catalog owner and rechecks each `session.PlatformAdminAdmission` inside its
protected Work, comparing `RequestIntent` of the request it executes with
the admission's intent.
