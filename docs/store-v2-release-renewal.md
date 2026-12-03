# Rehearse a Store catalog update and timestamp renewal

Store publishes static files. This rehearsal exercises a changed catalog release and a separate renewal of its timestamp. It uses disposable Ed25519 keys kept in memory and a signed test-only root. The production verifier refuses that root. No deployment or client configuration is required.

## Run the rehearsal

Compile two different stable catalogs through the registry compiler. Use two reviewed selections or two revisions of the same selection. For a rehearsal, the second revision can change a display field while keeping the same supplier asset pins. Use fresh output paths.

```text
python -m pip install -r requirements-tuf.txt
python -B scripts/build_stable_rehearsal.py first-catalog.json rehearsal --next-catalog second-catalog.json
python -B -m unittest discover -s scripts/tests -p test_store_release_renewal.py -v
```

The root file at the top of the output is a separately supplied public bootstrap for these four views. The table gives versions in root, targets, snapshot and timestamp order.

| View | Versions | What readers receive |
| --- | --- | --- |
| `v1/` | `1 / 1 / 1 / 1` | First catalog and its signed metadata. |
| `v2-staged/` | `1 / 1 / 1 / 1` | First catalog. Second-release objects are present, and timestamp v1 is still served. |
| `v2/` | `1 / 2 / 2 / 2` | Second catalog. The first release's immutable versioned metadata and hash-prefixed target remain available. |
| `v2-refreshed/` | `1 / 2 / 2 / 3` | Second catalog. The later expiry and incremented version are confined to signed `metadata/timestamp.json`. |

For a changed catalog, build the new hash-prefixed target, sign targets and snapshot at higher versions, and stage them on both origins. Preserve the active timestamp and existing immutable objects during staging. Verify the staged bytes from both sources before signing and publishing the new timestamp. For a timestamp-only renewal, confirm both origins still serve the same verified snapshot and targets. Sign a higher timestamp version over the exact same snapshot version, size and digest. Set the new expiry within the validity of root, snapshot and targets. Publish the identical timestamp at both endpoints. When the snapshot or targets are approaching expiry, renew their metadata as part of the release.

Check the update from a previously trusted cache. The older timestamp must be rejected after the cache accepts the renewal. The regression tests use the pinned TUF reference client over local HTTP. The two-origin rehearsal serves separate copies of the artifacts and compares clean and previously trusted caches across them. For separately approved public HTTPS hosts, use the [two-origin verifier](store-v2-first-stable.md#verify-the-signed-release) with independently pinned trust and expected role versions. Run the initial signed release ceremony and adopt an approved recurring production signer before using this procedure for users.

## Transfer responsibility for signing

Repository administration and TUF key custody are separate. The official maintainer can control the repository, release destinations and release job and can operate the separate snapshot and timestamp keys. Under the agreed 2-of-3 policy, independent holders approve root and targets metadata. One person with all the private keys could satisfy both thresholds alone.

For a new production root, enroll public keys generated and held by the intended custodians. For an existing root, version the replacement and obtain signatures meeting the old and new root thresholds. Retain the numbered root chain on both origins, coordinate the cutoff for retired keys, and rehearse the new trust before promotion. Custodians keep their private keys. Track the release decision in [Store issue #9](https://github.com/lumenpearson/CDPIUI-Store/issues/9).

[TUF specification on key management and migration](https://theupdateframework.github.io/specification/latest/#key-management-and-migration)
