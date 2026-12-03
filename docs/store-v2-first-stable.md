# First Store v2 stable catalog

The initial [release selection](../catalog/stable-selection.json) includes ByeDPI `CSBIHA024`, version `v0.17.3`. Its [license decision](store-v2-license-review.md) covers the exact supplier-hosted download. It has no package dependencies. None of the current collections fit this selection. The Store and its mirror serve catalog metadata only.

## Build the release payload

Run this command from the reviewed Store revision and use a new output file.

```text
python -B scripts/compile_store_registry.py catalog stable-candidate.json --channel stable --selection catalog/stable-selection.json
```

Record the source commit, selection, catalog length, SHA-256 and expected TUF role versions in the release ledger. Rebuild and compare the bytes before sending them for signing. The explicit selection blocks unknown or omitted dependencies, pending license records, and collections with omitted members. An ordinary test build still contains the full pilot inventory.

## Verify the signed release

The signer hands back the signed root chain, timestamp, snapshot, targets metadata and hash-prefixed target built over the exact approved payload. Obtain the public bootstrap root and its fingerprint from the separately authenticated release channel. Publish using the [signing and mirror procedure](store-v2-release-signing.md). The common release acceptance command runs from an isolated Python environment.

```text
python -m pip install -r requirements-tuf.txt
python -B scripts/verify_store_release.py stable-candidate.json trusted-root.json EXPECTED_ROOT_SHA256 PRIMARY_HTTPS_BASE MIRROR_HTTPS_BASE --versions ROOT TARGETS SNAPSHOT TIMESTAMP
```

The verifier uses the pinned TUF implementation on both origins, rejects redirects, checks byte equality and matches the expected role versions and catalog bytes. It confirms the public numbered bootstrap root matches the independent pin on both hosts and requires canonical Ed25519 keys for the current release policy. Its receipt includes catalog and metadata digests, role expiry and observation time. For a subsequent release, add `--previous PREVIOUS_PRIMARY_BASE PREVIOUS_MIRROR_BASE` when both previous release paths are retained and their metadata is still valid. The verifier then updates a previously trusted cache from the other origin in each direction and compares those results with clean caches.

## Rehearse without production keys

```text
python -B scripts/build_stable_rehearsal.py stable-candidate.json rehearsal
```

The rehearsal contains two static views under `v1/` and `v2/` with the same exact candidate bytes and earlier and later role versions. The signed root has a test-only marker, the proposed 2-of-3 root and targets thresholds, and distinct snapshot and timestamp keys. The private keys exist only while the builder runs. Publish a rehearsal only under a separate test prefix and use `verify_store_release.py --rehearsal --versions 1 2 2 2` with the two current bases and `--previous` pointing to both v1 views. Verification without `--rehearsal` refuses that bootstrap root.

Production publication uses the [offline ceremony for the first release](store-v2-first-release-ceremony.md), the approved custodians and independently delivered production trust. Track the release ceremony, live endpoints and evidence in [Store issue #9](https://github.com/lumenpearson/CDPIUI-Store/issues/9).
