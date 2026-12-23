# Changelog

## Unreleased

- Add the authorization HTTP module with `GET /v1/admin/permission-check`:
  the current session's verified user asks one hypothetical question on the
  host-mapped tenant, canonical rate.safe is charged first, cross-site
  requests and navigations are refused, a raced filled-in revision is retried
  once (then `409`), and only the decision and its revision are returned.
