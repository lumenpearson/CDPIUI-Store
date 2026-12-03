# Store catalog v2

The catalog is built from reviewed JSON records in `catalog/packages/` and `catalog/collections/`. The compiler produces a deterministic UTF-8 catalog with schema version 2. Current records cover 13 packages, 17 pinned downloads and three collections. The [v1 compatibility catalog](signed-catalog-v1.md) has its own producer.

## Submit a package or update

Use the [author forms](author-submissions.md). The bot checks the form and explains missing or invalid fields. A maintainer checks the submission against the publisher's release, records the review in a pull request, and edits the corresponding registry record. An accepted update keeps the existing package ID. A new package gets an unused ID.

- Keep the display name, author and source link accurate. Identify the supported Windows architectures and explain any prerequisites in the submission.
- Use the exact official download, release version, file name, byte length and SHA-256 for each asset. The maintainer obtains those bytes independently and checks the final redirect and digest against the proposal. Changing an asset requires a new review. Installer records also pin the expected signer certificate fingerprint. Check the actual Authenticode signature and certificate when updating those records.
- Record license terms and a public reference. A license review covers linked third-party binaries, installers and data as applicable. Redistribution of package files to a mirror requires permission in the applicable terms.
- Record dependencies using existing IDs. Describe actions by their defined names. Submit changes to publisher identity or to installation actions for explicit maintainer review.

The 17 migrated asset entries preserve the exact v1 URLs, digests, file sizes and installer fingerprints. The v2 records resolve the GoodbyeDPI and NoDPI extraction roots to literal paths inspected in the exact pinned ZIP files. See the [pilot license review](store-v2-license-review.md) for per-package evidence and distribution decisions.

## Registry contract

Each record is a single UTF-8 JSON object named after its uppercase ID. The package record has `id`, `kind`, `name`, `author`, `sourceUrl`, `license`, `platforms`, `assets`, `dependencies` and `actions`. A collection has `id`, `name` and an ordered `items` list of package IDs. The compiler rejects unresolved references, duplicate slots, cycles and unknown fields. See the [package](../catalog/packages/CSNIG9025.json) and [collection](../catalog/collections/RKBRTU003.json) examples.

| Kind | Assets | Primary action |
| --- | --- | --- |
| `component` | Windows archive, executable or installer | `register-component` |
| `addon` | Windows archive, executable or installer | `register-goodcheck` or `register-proxifyre` |
| `preset` | Preset archive or package | `import-preset` |
| `subscription` | List or text file | `apply-domain-list` or `apply-ip-list` |

A package uses one `primary` slot or consecutive slots such as `file-1` and `file-2`. A component can include a separate `annotation` XML slot and matching action. Registration actions accept a literal Windows executable file name ending in `.exe`. The catalog cannot supply a script, command line or installation path.

## Build and verify a local test fixture

Use Python 3.12 or later and run these commands from the repository root in an isolated Python environment. Both outputs must use fresh paths.

```text
python -m pip install -r requirements-tuf.txt
python -B -m unittest discover -s scripts/tests -v
python -B scripts/compile_store_registry.py catalog catalog-v2.json
python -B scripts/build_tuf_test_release.py catalog-v2.json tuf-test-release
```

The compiler defaults to `test`. Stable compilation requires a recorded license review with a public reference for every package. The TUF test builder uses four disposable Ed25519 keys in memory and signs `cdpiuiTestOnly=true` into the root. The fixture includes a public bootstrap root, the role metadata and the hash-prefixed catalog. Treat `trusted-root.json` as a separately supplied trust input to the reference client. Timestamp metadata expires after one day. Regenerating the fixture creates a different test identity.

## Release and mirror acceptance

See the [first stable catalog](store-v2-first-stable.md) for the approved selection and the two-origin verifier. The [production signing proposal](store-v2-release-signing.md) defines role custody, publication order, rotation and recovery.

1. Record the source commit, reviewed asset identities, catalog digest and expected package set. Validate the reference client from a clean cache and from an existing trusted cache.
2. Agree on the production key holders, signature thresholds and recovery process. Establish a separate production root, bind trust through a reviewed client release, record role versions, and exercise rotation, revocation, expired metadata and replay recovery before issuing a stable release.
3. Publish one verified release to the primary and independent mirror, with targets and versioned metadata available before the newest timestamp. Fetch and verify the externally served bytes at both addresses with the same trusted root. Record exact URLs, hashes and observed expiry. Mirror third-party payload bytes only where redistribution was approved.
4. Verify the installed Windows client with the designated test channel and both sources, including failover and rejection of altered metadata or assets. Track this work in [the Store acceptance issue](https://github.com/lumenpearson/CDPIUI-Store/issues/9) and [the client issue](https://github.com/lumenpearson/cdpiui/issues/38). Promotion requires a separate release decision.

The repository workflow builds disposable fixtures. Production signing and publishing require independently approved release credentials and a production trust policy.

[The Update Framework specification](https://theupdateframework.github.io/specification/latest/) · [Python reference implementation](https://github.com/theupdateframework/python-tuf)
