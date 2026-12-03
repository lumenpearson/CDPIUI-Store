"""Build local TUF rehearsal views around exact stable catalog bytes."""

import argparse
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import shutil

from securesystemslib.signer import CryptoSigner
from tuf.api.metadata import MetaFile, Metadata, Root, Signed, Snapshot, TargetFile, Targets, Timestamp

from build_tuf_test_release import (
    HASH_ALGORITHMS, TARGET_NAME, TEST_ONLY_FIELD, reject_non_json_number, signed_bytes, unique_json_object,
)


def require_stable_catalog(catalog: bytes) -> None:
    try:
        document = json.loads(
            catalog.decode("utf-8"), object_pairs_hook=unique_json_object,
            parse_constant=reject_non_json_number,
        )
    except (UnicodeError, json.JSONDecodeError) as error:
        raise ValueError("compiled catalog must contain valid UTF-8 JSON") from error
    if not isinstance(document, dict) or set(document) != {"schemaVersion", "channel", "packages", "collections"}:
        raise ValueError("expected a compiled catalog object")
    version = document["schemaVersion"]
    if type(version) is not int or version != 2 or document["channel"] != "stable":
        raise ValueError("compiled catalog requires schemaVersion 2 and channel stable")
    if not isinstance(document["packages"], list) or not document["packages"] or not isinstance(document["collections"], list):
        raise ValueError("compiled catalog requires a nonempty packages array and a collections array")


def signed_by_quorum(payload: Signed, signers: list[CryptoSigner]) -> bytes:
    metadata = Metadata(payload)
    for signer in signers[:2]:
        metadata.sign(signer, append=True)
    return metadata.to_bytes()


def write_timestamp(path, version, expiry, snapshot_link, signer):
    timestamp = Timestamp(version=version, expires=expiry, snapshot_meta=snapshot_link)
    path.write_bytes(signed_bytes(timestamp, signer))


def build_stable_rehearsal(catalog_path: Path, output: Path, *, next_catalog_path: Path | None = None) -> None:
    catalog = catalog_path.read_bytes()
    require_stable_catalog(catalog)
    next_catalog = catalog
    if next_catalog_path is not None:
        next_catalog = next_catalog_path.read_bytes()
        require_stable_catalog(next_catalog)
        if next_catalog == catalog:
            raise ValueError("the next catalog must change the signed target bytes")

    now = datetime.now(timezone.utc).replace(microsecond=0)
    root = Root(
        version=1, expires=now + timedelta(days=30), consistent_snapshot=True,
        unrecognized_fields={TEST_ONLY_FIELD: True},
    )
    root.roles["root"].threshold = 2
    root.roles["targets"].threshold = 2
    signers = {
        role: [CryptoSigner.generate_ed25519() for _ in range(count)]
        for role, count in (("root", 3), ("targets", 3), ("snapshot", 1), ("timestamp", 1))
    }
    for role, role_signers in signers.items():
        for signer in role_signers:
            root.add_key(signer.public_key, role)
    root_bytes = signed_by_quorum(root, signers["root"])
    timestamp_signer = signers["timestamp"][0]

    output.mkdir()
    for version, payload in ((1, catalog), (2, next_catalog)):
        target = TargetFile.from_data(TARGET_NAME, payload, HASH_ALGORITHMS)
        targets = Targets(version=version, expires=now + timedelta(days=7), targets={TARGET_NAME: target})
        targets_bytes = signed_by_quorum(targets, signers["targets"])
        snapshot = Snapshot(
            version=version, expires=now + timedelta(days=3),
            meta={"targets.json": MetaFile.from_data(version, targets_bytes, HASH_ALGORITHMS)},
        )
        snapshot_bytes = signed_bytes(snapshot, signers["snapshot"][0])
        snapshot_link = MetaFile.from_data(version, snapshot_bytes, HASH_ALGORITHMS)

        updating = next_catalog_path is not None and version == 2
        view = output / f"v{version}"
        metadata = view / "metadata"
        if updating:
            shutil.copytree(output / "v1", view)
        else:
            (view / "targets").mkdir(parents=True)
            metadata.mkdir()
            (metadata / "1.root.json").write_bytes(root_bytes)

        digest = target.hashes["sha256"]
        (view / "targets" / f"{digest}.{TARGET_NAME}").write_bytes(payload)
        (metadata / f"{version}.targets.json").write_bytes(targets_bytes)
        (metadata / f"{version}.snapshot.json").write_bytes(snapshot_bytes)
        if updating:
            shutil.copytree(view, output / "v2-staged")
        write_timestamp(metadata / "timestamp.json", version, now + timedelta(days=1), snapshot_link, timestamp_signer)

        if updating:
            refreshed = output / "v2-refreshed"
            shutil.copytree(view, refreshed)
            write_timestamp(refreshed / "metadata" / "timestamp.json", 3, now + timedelta(days=2),
                            snapshot_link, timestamp_signer)

    (output / "trusted-root.json").write_bytes(root_bytes)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("catalog", type=Path, help="first compiled stable catalog JSON file")
    parser.add_argument("output", type=Path, help="new local directory for test-only artifacts")
    parser.add_argument("--next-catalog", type=Path, help="different stable catalog for the update and renewal rehearsal")
    args = parser.parse_args()
    try:
        build_stable_rehearsal(args.catalog, args.output, next_catalog_path=args.next_catalog)
    except (OSError, ValueError) as error:
        parser.exit(1, f"TUF stable rehearsal failed: {error}\n")
    print(f"Created test-only stable TUF rehearsal at {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
