# Offline signing for the first Store v2 release

Use this procedure for the initial version-one release. It keeps the Store static and separates release preparation from key custody. Start from the approved [stable candidate](store-v2-first-stable.md) and its release ledger. The public roles use distinct Ed25519 keys.

## Assign the keys

Choose three independent custodians. Each custodian generates one root key and one separate targets key using their own protected storage outside any Git checkout. Two distinct custodians sign for each of those roles. Designate an operator for snapshot and timestamp. Use separate keys for those roles and keep them separate from the offline root and targets keys.

Install the pinned Python dependencies from [requirements-tuf.txt](../requirements-tuf.txt) on the devices that will run the scripts. Test the procedure with disposable keys before generating production keys. Plan recovery copies through each custodian's approved storage. Custodians can exchange public files without access to the Store repository.

## Generate and exchange public key records

Each custodian uses the offline command with paths on their own device.

```text
python -B scripts/store_offline_custodian.py keygen PRIVATE_ENCRYPTED_PEM PUBLIC_KEY_JSON
```

The command prompts for a passphrase in the local terminal. Keep the encrypted PEM and its passphrase with the custodian. Share the public JSON file and confirm its public key identity separately. Populate a JSON roster with arrays named `root`, `targets`, `snapshot` and `timestamp`. Enter three distinct public records per offline role and one per operator role.

## Prepare and sign the first release

The commands below name files for each handoff. Supply future expiry times in UTC from the [release policy](store-v2-release-signing.md). The approved stable compiler output is the input named `catalog-v2.json` in the signing kit. Keep its exact bytes. Root signers reconcile all four roles against the separately authenticated named roster and check the key identities, thresholds, version and expiry. Targets signers verify the approved catalog length and SHA-256 in the request. Record and independently confirm the exact raw SHA-256 of each unsigned request before signing it.

```text
python -B scripts/prepare_store_first_release.py root public-roster.json ROOT_EXPIRY_UTC root.unsigned.json
python -B scripts/prepare_store_first_release.py targets catalog-v2.json TARGETS_EXPIRY_UTC targets.unsigned.json
python -B scripts/store_offline_custodian.py sign root.unsigned.json PRIVATE_ENCRYPTED_PEM root.signature.json --role root --sha256 APPROVED_UNSIGNED_ROOT_SHA256
python -B scripts/prepare_store_first_release.py combine root.unsigned.json root.unsigned.json 1.root.json root-a.signature.json root-b.signature.json
python -B scripts/prepare_store_first_release.py combine 1.root.json targets.unsigned.json 1.targets.json targets-a.signature.json targets-b.signature.json
python -B scripts/prepare_store_first_release.py snapshot 1.root.json 1.targets.json SNAPSHOT_EXPIRY_UTC snapshot.unsigned.json
python -B scripts/prepare_store_first_release.py combine 1.root.json snapshot.unsigned.json 1.snapshot.json snapshot.signature.json
```

Repeat the offline `sign` command for each required role and custodian, using the corresponding request, exact digest, local key and a unique signature filename. Confirm the selected catalog digest in the targets request. Each subordinate signing request is prepared after its required predecessors have been signed. TUF signatures cover the canonical payload. Combining fragments leaves that payload unchanged and requires the role quorum.

## Release handoff

Prepare the static tree with `metadata/1.root.json`, `metadata/1.targets.json`, `metadata/1.snapshot.json` and the approved compiler output copied as `targets/<SHA256>.catalog-v2.json`. Stage those files on both approved origins and retrieve them independently over HTTPS. Confirm every file's exact length and SHA-256 against the approved local tree. Record the source commit, selection, catalog length and digest, approved key IDs, bootstrap root digest, role versions and UTC expiry. Communicate the public bootstrap root SHA-256 through a separate authenticated owner channel.

Once that readback succeeds, prepare the timestamp request. The operator verifies the receipt for both origins and signs with the dedicated timestamp key.

```text
python -B scripts/prepare_store_first_release.py timestamp 1.root.json 1.snapshot.json TIMESTAMP_EXPIRY_UTC timestamp.unsigned.json
python -B scripts/store_offline_custodian.py sign timestamp.unsigned.json PRIVATE_ENCRYPTED_PEM timestamp.signature.json --role timestamp --sha256 APPROVED_UNSIGNED_TIMESTAMP_SHA256
python -B scripts/prepare_store_first_release.py combine 1.root.json timestamp.unsigned.json timestamp.json timestamp.signature.json
```

Publish the same `metadata/timestamp.json` last at both addresses. Use the independent [two-origin verification](store-v2-first-stable.md#verify-the-signed-release) with `--versions 1 1 1 1`. Record the result in [Store issue #9](https://github.com/lumenpearson/CDPIUI-Store/issues/9).

Only public keys, detached signatures, signed metadata and the approved catalog are exchanged. Offline private keys and passphrases stay with their respective custodians. Contacts and tool use for the stores are separate from signature authority.

## Maintainer handoff

The fork is the preparation and rehearsal location. The upstream Store owner decides who can merge releases and which public origin and mirror they operate. When the coordinated transfer is approved, submit the Store changes for upstream review first. Agree on the published release and bootstrap trust before moving the client to it.

For the first official release, the upstream maintainer confirms the named custodians and their public key records, designates the person or system that runs snapshot and timestamp signing, and keeps a release ledger. The first-release commands create version one. Later releases use the same enrolled role keys and the next metadata versions under the [release policy](store-v2-release-signing.md). Follow the [recurring release procedure](store-v2-recurring-release.md) and the [update and timestamp renewal rehearsal](store-v2-release-renewal.md).

On a rotation, add the replacement public key in the next numbered root and obtain the old and new threshold signatures. Apply the documented role cutover and keep every numbered root needed by supported bootstraps. The signed catalog and metadata can be served by plain static hosting on both origins.
