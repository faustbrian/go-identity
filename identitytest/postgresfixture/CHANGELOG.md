# Changelog

## Unreleased

- Add `IdentitytestReset`, which removes every row from one schema that the
  fixture's Setup created, in one transaction. It refuses databases Open did
  not create or whose ownership marker changed, system and pre-existing
  schemas, and more than 100000 rows, deleting nothing in each case.

- Add test-owned PostgreSQL fixture acquisition, explicit setup and bounded
  cleanup through the existing native container owner.
