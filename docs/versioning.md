# Versioning

How the Eight.ly Backup Server numbers its releases. The same rule as Eight.ly OS (`imogenlabs/eightly`, `docs/versioning.md`).

## Version numbers

The backup server follows [Semantic Versioning 2.0.0](https://semver.org/): `MAJOR.MINOR.PATCH`.

| Part | Raise it when |
|---|---|
| MAJOR | A change breaks an existing setting, API, file format, install or update path. |
| MINOR | A change adds behavior and breaks nothing. |
| PATCH | A change fixes a defect and adds no behavior. |

- Commit and PR titles use Conventional Commits; their types decide the next number: `fix:` → PATCH, `feat:` → MINOR, `!` or `BREAKING CHANGE:` → MAJOR. Read the types since the last tag before tagging.
- Security fixes ship as a PATCH unless they break a documented behavior.
- A tag is `v` plus the version, points at the released commit, and is never moved or deleted. A wrong number is corrected by the next release, never by rewriting tags.

## Release notes

Every release has customer notes in `docs/release-notes/<tag>.txt`, written before the tag is pushed: one `- ` line per change a customer can notice, in the words a customer uses, with no ticket keys and no developer words. `scripts/check-release-notes.py` checks them. The release workflow builds the GitHub release's "What's Changed" from that file and refuses a tag that has none, and the announce workflow posts the same notes to the Imogen Labs announcements channel on Discord.

## Where the numbers go next

v0.1.0 through v0.1.16 shipped features under patch numbers; v0.1.16, for one, added restoring a new server from its cloud copy. Corrected from the next release on:

- The next release that adds a feature is **v0.2.0**. Fix-only releases after it are v0.2.1, v0.2.2 and so on.
- A fix-only release before then is v0.1.17.
