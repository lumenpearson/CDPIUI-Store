# Subsequent Store releases and timestamp renewal

Use this procedure after the [first signed release](store-v2-first-release-ceremony.md) is verified. It keeps the Store static. It requires the already authenticated current root and the exact signed files from the current release. Root rotation is a separate ceremony under the [signing policy](store-v2-release-signing.md).

The release ledger supplies both the current trusted root SHA-256 and the last accepted timestamp SHA-256. Take those pins from an approved receipt, independently of the files you are about to check. The coordinator authenticates the previous signatures and signed links before preparing a new request. For each changed role use a higher version. Give each signer the exact role, version and independently reviewed SHA-256 of their unsigned request. The private key remains on the signer device.

## Set the checkpoint

The examples use PowerShell. Use fresh output filenames and the actual UTC expiry values confirmed by the operator.

```powershell
$storeCheckpoint = @(
    '--root', 'trusted-root.json', '--root-sha256', 'APPROVED_ROOT_SHA256',
    '--previous-targets', '1.targets.json', '--previous-snapshot', '1.snapshot.json',
    '--previous-timestamp', 'timestamp.v1.json',
    '--previous-timestamp-sha256', 'APPROVED_PREVIOUS_TIMESTAMP_SHA256'
)
```

Record the exact catalog bytes and their SHA-256. Use the same previously accepted, signed checkpoint throughout one update. Update the release ledger once the result is accepted.

## Publish a changed catalog or renew the full metadata

Prepare and sign new targets with two enrolled keys. Then assemble the signed targets. In the example the previous targets, snapshot and timestamp versions are all `1`. Record the actual versions separately when they differ. To renew expiring targets or snapshot with the same catalog, submit its exact existing bytes again and increment the signed role versions. The existing hash-prefixed target remains immutable.

```powershell
python -B scripts/prepare_store_update.py targets @storeCheckpoint next-catalog.json 2 TARGETS_EXPIRY_UTC targets-v2.unsigned.json
python -B scripts/store_offline_custodian.py sign targets-v2.unsigned.json PRIVATE_TARGETS_PEM targets-v2-a.signature.json --role targets --version 2 --sha256 APPROVED_REQUEST_SHA256
python -B scripts/prepare_store_update.py combine @storeCheckpoint targets-v2.unsigned.json next-catalog.json 2.targets.json targets-v2-a.signature.json targets-v2-b.signature.json

python -B scripts/prepare_store_update.py snapshot @storeCheckpoint 2.targets.json 2 SNAPSHOT_EXPIRY_UTC snapshot-v2.unsigned.json
python -B scripts/store_offline_custodian.py sign snapshot-v2.unsigned.json PRIVATE_SNAPSHOT_PEM snapshot-v2.signature.json --role snapshot --version 2 --sha256 APPROVED_REQUEST_SHA256
python -B scripts/prepare_store_update.py combine @storeCheckpoint snapshot-v2.unsigned.json 2.targets.json 2.snapshot.json snapshot-v2.signature.json
```

The example shows one targets signer. The second runs the same command using their own key and returns a separate signature. Stage the new versioned targets, snapshot and hash-prefixed catalog on both approved origins. Preserve the still-active timestamp and already published files. Confirm the new files' exact size and SHA-256 by fetching them independently from both hosts before proceeding.

```powershell
python -B scripts/prepare_store_update.py timestamp @storeCheckpoint 2.snapshot.json 2 TIMESTAMP_EXPIRY_UTC timestamp-v2.unsigned.json --targets 2.targets.json
python -B scripts/store_offline_custodian.py sign timestamp-v2.unsigned.json PRIVATE_TIMESTAMP_PEM timestamp-v2.signature.json --role timestamp --version 2 --sha256 APPROVED_REQUEST_SHA256
python -B scripts/prepare_store_update.py combine @storeCheckpoint timestamp-v2.unsigned.json 2.snapshot.json timestamp.v2.json timestamp-v2.signature.json --targets 2.targets.json
```

Publish the exact resulting bytes as `metadata/timestamp.json` last at both origins. Verify both releases with the independent [two-origin verifier](store-v2-first-stable.md#verify-the-signed-release), specifying the expected version of every role. Save the verified result and the exact signed timestamp with the new ledger entry. For the cross-origin warm-cache check, use `--previous` while the previous release is still valid. If it has expired, verify the recovery release with clean caches and record any warm-cache result separately using a cache saved while the prior release was valid. The command cannot recreate that trusted cache from expired metadata.

## Renew only the timestamp

Confirm both public origins still serve the same authorized snapshot, targets and catalog. Use the current accepted signed checkpoint in `$storeCheckpoint`, including its current timestamp digest. Use the exact same signed snapshot as the child. In this example the current timestamp is version `2`, and the renewed one is `3`. Follow the signing policy: refresh at least daily while healthy, with a timestamp lifetime of up to 48 hours, capped by the expiry of the trusted root, snapshot and targets. Renew those dependencies as part of a full release if their expiry cannot accommodate the next timestamp.

```powershell
python -B scripts/prepare_store_update.py timestamp @storeCheckpoint 2.snapshot.json 3 TIMESTAMP_EXPIRY_UTC timestamp-v3.unsigned.json --renew
python -B scripts/store_offline_custodian.py sign timestamp-v3.unsigned.json PRIVATE_TIMESTAMP_PEM timestamp-v3.signature.json --role timestamp --version 3 --sha256 APPROVED_REQUEST_SHA256
python -B scripts/prepare_store_update.py combine @storeCheckpoint timestamp-v3.unsigned.json 2.snapshot.json timestamp.v3.json timestamp-v3.signature.json --renew
```

Publish the renewed timestamp to both origins and record its digest and expiry. The version and signed SHA-256 of the snapshot stay identical. Record new expiry and both-origin verification before retiring the previous receipt. Run the existing [disposable rehearsal](store-v2-release-renewal.md) before the maintainer begins recurring production renewals.
