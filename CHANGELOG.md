# Changelog

All notable changes to this project are recorded here.

## [Unreleased]

### Changed

- Python 3.12 is now the minimum (3.10 is end of life). CI runs 3.12 and 3.14.
- `make demo` builds a report from synthetic events with no AWS access.
- The default `--role-preference` is now `ReadOnlyAccess`, `SecurityAudit`, `ViewOnlyAccess`, `AWSReadOnlyAccess`. `AdministratorAccess` is no longer in it.

### Security

- Admin is opt-in. The collector uses `AdministratorAccess` only when you name it in `--role-preference`. `--allow-fallback-role` takes the first other permission set alphabetically but skips `AdministratorAccess`, `PowerUserAccess`, `IAMFullAccess` and `AWSOrganizationsFullAccess`, which used to sort first and get picked. An account with no usable permission set is skipped and listed as uncovered.
