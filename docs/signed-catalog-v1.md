# Signed Store catalog v1

The signed channel binds each catalog release to its exact catalog files and download bytes. The existing category manifests remain the input for legacy clients. Create and validate the release asset list before publishing a signed channel.

## Catalog files and the asset list

Prepare a candidate directory with the existing `init.json` and catalog directories. Add `catalog-assets-v1.json` with integer `schemaVersion` set to 1 and an `assets` array. Use the same names already visible in the catalog. Use optional `excludedItems` to record an item ID and a reason when the Windows asset cannot be approved. The producer removes excluded cards and their files from the signed snapshot only. It rejects dependencies or kits that still point to those cards. An archive entry can specify `archiveRoot` in its primary slot when the fixed download has a different archive prefix. The producer applies the prefix only in the signed snapshot.

Every reachable download has one entry for its `storeId` and `slot`.

| Slot | Meaning |
| --- | --- |
| `primary` | Main download for an item with one source |
| `file-1`, `file-2` and subsequent entries | Matching one-based position in `files_to_download` |
| `annotation` | Download requested by the designer annotation action |

Each entry has a fixed `version`, a reviewed HTTPS `url`, the exact URL leaf in `fileName`, integer byte `size` and lowercase hex `sha256`. For MSI and elevated EXE installer slots, include the lowercase hex SHA‑256 of the approved signing certificate in `publisherCertificateSha256`. The client must confirm that certificate on the exact downloaded installer and apply its existing Windows trust policy.

In the signed channel, resolve the bytes of every download from its locked slot, including annotations. The action URL in the legacy manifest continues to serve old clients. Use the version of the primary slot or the first file slot as the installed item version. Put the main component in the first slot of a multi-file item.

Review provenance before producing a real lock. Use GitHub or GitLab release assets by tag or archive links by commit. Use raw GitHub links by commit. For approved vendor CDN URLs, record the fixed identity during manual review. Confirm the publisher and a specific vendor release independently of the catalog entry. Record the source, approved bytes and signer where applicable. A computed hash records the file inspected. Publisher and source review determine whether to approve those bytes. Update a file and its record in the same catalog release. The v1 list names one set of bytes per slot. The GitHub and GitLab catalog copies carry identical signed data and asset choices.

## Validate and build

Run these commands in the repository or pass an approved candidate directory in place of `.`.

```text
python -B -m unittest discover -s scripts/tests -v
python -B scripts/validate_catalog.py inventory .
python -B scripts/validate_catalog.py validate .
python -B scripts/validate_catalog.py build . --catalog-id example-store --sequence 1 --expires-at <future-UTC-date> --output <new-directory>
```

`inventory` supports the legacy catalog before a release lock exists. `validate` and `build` require a complete lock and stop on missing, duplicate, or unexpected assets. The validator uses repository data offline. Review external artifacts through the release approval process.

The build writes two files:

- `catalog-v1.zip` contains the exact validated snapshot, including the asset list. Entries use relative paths without an enclosing folder.
- `catalog-v1.json` contains `schemaVersion`, `catalogId`, a positive and increasing `sequence`, `expiresAtUtc` in UTC, and the archive byte `size` and `sha256` under `archive`.

Sign the exact descriptor bytes with a detached DER CMS signature using SHA‑256 and name it `catalog-v1.json.p7s`. Use a separate identity for test and production catalogs. Publish the three files together under one version and mirror their exact bytes. Keep the approved signing identity outside the catalog and register trust through the matching client distribution. Track the highest published sequence and handle emergency corrections by publishing approved contents at a higher sequence.

## Release order

Qualify the Store producer and a test signature in the fork. Verify a Windows client candidate against the signed fork catalog before selecting the new source. For upstream delivery, the Store PR and official signed catalog precede the client PR and activation. Keep the current catalog format available during the agreed client transition. The client must verify the descriptor, its signer, freshness and the exact archive before consuming it. Preserve an installed component if its proposed replacement fails validation.

See [the first vendor evidence record](store-candidate-v1-evidence.md) for the approved byte set and limits. Catalog publication and installed Windows acceptance are tracked under [Store issue #2](https://github.com/lumenpearson/CDPIUI-Store/issues/2) and [the client Store security work](https://github.com/lumenpearson/cdpiui/issues/38). [Publisher policy](https://github.com/lumenpearson/cdpiui/issues/326) and [package custody](https://github.com/lumenpearson/cdpiui/issues/87) supply the remaining installed acceptance.
