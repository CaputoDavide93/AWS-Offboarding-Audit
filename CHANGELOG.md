# Changelog

All notable changes to this project are recorded here.

## [Unreleased]

### Changed

- The default `--role-preference` is now `ReadOnlyAccess`, `SecurityAudit`, `ViewOnlyAccess`, `AWSReadOnlyAccess`. `AdministratorAccess` is no longer in it.

### Security

- Admin is opt-in. The collector uses `AdministratorAccess` only when you pass `--allow-fallback-role` or name it in `--role-preference`; otherwise an account with no read-only permission set is skipped and listed as uncovered.
