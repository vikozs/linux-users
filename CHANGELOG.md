# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/), and this project adheres to
semantic versioning.

## [1.1.0] - 2026-12-30

### Added
- What could not be read on a host is reported, and the host counts as
  incomplete. Output that was cut off is no longer taken for a full audit.
- Exit code 3 when a host failed or was read only in part, or an account could
  not be locked or expired. Exit code 2 with a short message for a missing file.
- Results are written after every host, also when apply is interrupted.
- `declined`, `drifted`, `already_locked` and `expire_failed` in the results.
- Rules for a UID (`#1001`), `!authenticate` and included files in sudoers.
- IPv6 addresses with a port in the host list: `[2001:db8::1]:2222`.

### Changed
- The Sudo column follows groups, lists, aliases and UIDs in sudoers, not only
  membership in wheel and sudo.
- `authorized_keys` of system accounts are listed too.
- Accounts that are already locked are only acted on with `--expire`, and are no
  longer proposed once they are locked and expired.
- Issues counts the rows of the Issues sheet. Flagged accounts have their own
  column.
- The prompt and the report name a host as in the host list. The name it reports
  is shown next to it.
- Plan, results and report are readable by the owner only.

### Fixed
- `apply --stale-days` was ignored.
- `--expire` expired an account that could not be locked, and hid a failed
  `chage`.
- An account with an empty shell field counts as a login account; `shutdown` and
  `halt` do not.
- The last key in a file without a final newline was missed, and a key without a
  comment showed the key as its comment.
- Last logins were not understood on hosts with another language.
- An unknown password state was shown as "password never expires".
- Control characters from a host stopped the report, and reached the terminal.
- A host or user name that starts with `-` is refused.

## [1.0.1] - 2026-12-30

### Security
- Account names are quoted in the lock script. Accounts with an unusual name are
  flagged in the report and never locked automatically.
- The account you log in as is always protected, also when it comes from
  `hosts.txt` or from the live session instead of `-u`.
- Remote output is split on newlines only, so unusual characters in it cannot be
  mistaken for a section header.
- Hosts are matched by their full `user@host:port` label, and a host that is in
  the plan but not in the `-H` list is skipped and reported as `not_in_hosts`.

### Fixed
- apply warns when a locked account still has valid SSH keys and lists it under
  `ssh_keys_still_valid`. Use `--expire` to block key logins too.
- apply reports `error` or `partial` instead of `applied` when the connection
  drops or an account could not be locked, and lists accounts in unknown state.
- A timed-out run keeps the output received so far. With password sudo, the
  staged script goes to `/dev/shm` when possible, so a full `/tmp` no longer
  prevents a connection.

## [1.0.0] - 2026-07-31

Initial release.

### Added
- `discover` mode: enumerate local accounts (passwd, shadow password status and
  aging, last login), sudoers, and per-user authorized_keys. Flag duplicate
  UID 0, empty passwords, never-expiring passwords, never-logged-in accounts,
  and stale accounts. Write a plan (JSON) and an Excel report.
- `apply` mode: lock (and optionally expire, `--expire`) the stale accounts a
  plan proposes, re-validating each host against live last-login first so an
  account that logged in since discover drops out.
- Protected accounts are never touched: root, every UID < 1000, the connecting
  service account, and `--protect` names.
- Stale threshold via `--stale-days` (default 90). Accounts whose last login is
  unknown or "never" are never auto-locked.
- Report-only sudoers and SSH-key inventory, with NOPASSWD and weak-key
  (ssh-dss) flags.
- `report` mode: re-render an existing plan to Excel with no SSH.
- Shadow password hashes are never collected or written.
- Shared `ssh_exec.py` transport and `xlsx_safe.py` Excel safety layer from the
  linux-audit family. Test suite and GitHub Actions CI on Python 3.9-3.12.

### Not in this release (report-only for now)
- Deleting accounts (`userdel`). apply only ever locks or expires.
- Removing SSH keys or editing sudoers.
