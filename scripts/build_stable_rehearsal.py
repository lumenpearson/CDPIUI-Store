"""Build two local TUF rehearsal views around exact stable catalog bytes."""

import argparse
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path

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


def build_stable_rehearsal(catalog_path: Path, output: Path) -> None:
    catalog = catalog_path.read_bytes()
    require_stable_catalog(catalog)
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

    target_info = TargetFile.from_data(TARGET_NAME, catalog, HASH_ALGORITHMS)
    digest = target_info.hashes["sha256"]
    output.mkdir()
    for version in (1, 2):
        targets = Targets(version=version, expires=now + timedelta(days=7), targets={TARGET_NAME: target_info})
        targets_bytes = signed_by_quorum(targets, signers["targets"])
        snapshot = Snapshot(
            version=version, expires=now + timedelta(days=3),
            meta={"targets.json": MetaFile.from_data(targets.version, targets_bytes, HASH_ALGORITHMS)},
        )
        snapshot_bytes = signed_bytes(snapshot, signers["snapshot"][0])
        timestamp = Timestamp(
            version=version, expires=now + timedelta(days=1),
            snapshot_meta=MetaFile.from_data(snapshot.version, snapshot_bytes, HASH_ALGORITHMS),
        )
        timestamp_bytes = signed_bytes(timestamp, signers["timestamp"][0])

        view = output / f"v{version}"
        targets_dir = view / "targets"
        metadata_dir = view / "metadata"
        targets_dir.mkdir(parents=True)
        metadata_dir.mkdir()
        (targets_dir / f"{digest}.{TARGET_NAME}").write_bytes(catalog)
        (metadata_dir / "1.root.json").write_bytes(root_bytes)
        (metadata_dir / f"{version}.targets.json").write_bytes(targets_bytes)
        (metadata_dir / f"{version}.snapshot.json").write_bytes(snapshot_bytes)
        (metadata_dir / "timestamp.json").write_bytes(timestamp_bytes)

    (output / "trusted-root.json").write_bytes(root_bytes)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("catalog", type=Path, help="compiled stable catalog JSON file")
    parser.add_argument("output", type=Path, help="new local directory for test-only artifacts")
    args = parser.parse_args()
    try:
        build_stable_rehearsal(args.catalog, args.output)
    except (OSError, ValueError) as error:
        parser.exit(1, f"TUF stable rehearsal failed: {error}\n")
    print(f"Created test-only stable TUF rehearsal at {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
