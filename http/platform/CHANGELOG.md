# Changelog

## Unreleased

- Add the platform authority catalog routes: POST
  `/v1/platform/permission-statement/{create,update,delete}` and
  `/v1/platform/role/{create,update,delete}`. They answer only on the
  control-plane tenant's HTTPS host, for the current original administrator
  cookie session with a fresh password session and a TOTP confirmation
  within the deployment's bound (`Config.FreshAdminMaximumAge`, at most and
  by default fifteen minutes), with exact Origin, the stored CSRF
  synchronizer and canonical rate.admin. Create and update require exactly
  one Idempotency-Key; deletes refuse one and are repeated until deleted.
  Each request is bound by `RequestIntent` to its admission, which the
  native `Owner` rechecks inside its Work. A stopped delete step answers its
  progress beside the error.
