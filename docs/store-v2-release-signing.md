# Store v2 production signing proposal

This proposal covers the production catalog in [Store issue #9](https://github.com/lumenpearson/CDPIUI-Store/issues/9). The existing builder is for short-lived test fixtures. Adoption requires named key custodians, a reviewed signer implementation, and an installed Windows build that supports the v2 test channel.

## Trust and role ownership

| TUF role | Proposed signing policy | Starting lifetime |
| --- | --- | --- |
| Root | Two of three distinct offline keys held by independent custodians. Maintain an offline recovery copy for each key under that custodian's control. | 365 days. Begin renewal with at least 90 days remaining. |
| Targets | Two of three distinct keys. Keep each key on its own hardware-backed signer or offline custody device. Both signers approve the source commit, license inventory and exact candidate digest independently. | 30 days. |
| Snapshot | One separate restricted signing service key. It may sign only after verifying the targets threshold and assembling byte-exact, versioned metadata. | 7 days. |
| Timestamp | One separate restricted signing service key. It may sign only a read-back-verified snapshot on both origins, within the accepted validity window. Refresh at least daily while healthy. | 48 hours, capped by the expiry of required metadata. |

Use distinct key material across roles and across test and production. Confirm the role algorithm and key stores against the chosen interoperable implementation and Windows consumer before the ceremony. The current test fixtures use Ed25519. The production ceremony records the full public key IDs, threshold, named custodians, and bootstrap root SHA-256. Private keys remain with their custodians or scoped signing services. Ordinary GitHub Actions jobs build and verify candidates using public material. Signing and deployment grants are independent.

Supply the production bootstrap root via the reviewed Windows client distribution. Record and compare its SHA-256 through a separate authenticated release channel. The test channel has a distinct bootstrap fingerprint and release configuration. A mirror URL is a delivery location. Its downloaded bootstrap root never supplies initial trust.

## Prepare and publish

1. Use a reviewed Store main commit. Run registry validation, license and supplier review, full Store CI and deterministic compilation. Record the commit, tool versions, catalog length and SHA-256, 17-slot inventory or reviewed replacement set, and tests for the exact revision.
2. Each targets signer verifies the same candidate and signs the same targets metadata. Bind the catalog length and SHA-256, then sign the next snapshot with the targets version, length and SHA-256. Allocate role versions through one release ledger and increase the version when re-signing changed role metadata.
3. Stage identical hash-prefixed targets, versioned metadata and numbered root chain at both public origins. Treat versioned paths as immutable. Retrieve them independently over HTTPS, compare each length and SHA-256, and confirm the origins have the complete snapshot before issuing its new timestamp.
4. Sign and publish the current timestamp last at both origins, with a cache policy that allows timely refresh. Retain the prior versioned objects while prior timestamps can still be valid. If only one timestamp upload succeeds, finish publishing the same timestamp to the other origin. If recovery needs a replacement release, publish higher versions and keep the already issued metadata available until its affected validity windows close.
5. Verify the signed release through each public origin using the same bootstrap trust, both with a clean client cache and a cache already at the previous version. Record the endpoint URLs, exact metadata and target hashes, role versions and expiry, verified result, and UTC observation time.

The release ledger includes a separate decision for each third-party payload. The catalog can point to the exact supplier-hosted download when rehosting has not been approved. Store mirrors publish the signed catalog and metadata. They copy package payloads only after the license review approves the actual build, notices and corresponding source obligations.

## Rotate, revoke and recover

- Publish successive numbered root versions. For a root change, obtain the applicable thresholds of both the previously trusted root and the new root before publishing the replacement.
- On a role compromise, revoke the affected key in a new root, publish the root chain, and issue fresh dependent metadata from replacement keys. Restore known-good catalog content by publishing it as a new authorized release. Preserve higher accepted version checkpoints and the last verified installation.
- On expiry or authentication failure, reject the candidate and keep the current verified installation. Record a precise failure. Use the other origin for a bounded full attempt under the same trust and version constraints. Any verified newer checkpoint already observed must constrain the retry. Promote the visible catalog only after a complete, verified load. Expired metadata cannot authorize new downloads.
- If the previous root threshold cannot be recovered, stop release publication. Establish replacement bootstrap trust through a reviewed application distribution and a separate authenticated announcement.

## Acceptance rehearsal

Use disposable keys and an isolated client cache. Exercise old and new root quorums, insufficient or duplicate signers, revoked role keys, expiration, rollback, altered downloads, interrupted publication and recovery. Confirm that alternating origins cannot lower a trusted version or mix release files. Repeat through the installed Windows client with an explicit test channel. A Windows reference-library run and an installed-product run produce separate receipts.

The Windows receipt names the source commit, installer SHA-256, installed binary provenance, public endpoint URLs, trust fingerprint, selected origin, catalog digest and version. It records primary success, direct mirror success, forced primary outage with successful fallback, and refusal without cache promotion when neither route validates. Normal application launches keep their configured release channel until a separate rollout decision.

[The Update Framework specification](https://theupdateframework.github.io/specification/latest/) · [Python reference implementation](https://github.com/theupdateframework/python-tuf)
