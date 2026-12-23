# Changelog

## Unreleased

- Add the authorization HTTP module with `GET /v1/admin/permission-check`:
  the current session's verified user asks one hypothetical question on the
  host-mapped tenant, the shared administrative quota is charged first, and
  only the decision and its revision are returned.
