"""Build a local TUF test repository around already compiled Store catalog bytes."""

import argparse
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path

from securesystemslib.signer import CryptoSigner
from tuf.api.metadata import MetaFile, Metadata, Root, Signed, Snapshot, TargetFile, Targets, Timestamp


TARGET_NAME = "catalog-v2.json"
TEST_ONLY_FIELD = "cdpiuiTestOnly"
HASH_ALGORITHMS = ["sha256"]


def unique_json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = {}
    names = set()
    for name, value in pairs:
        comparison_name = name.casefold()
        if comparison_name in names:
            raise ValueError("compiled catalog contains duplicate JSON keys")
        names.add(comparison_name)
        result[name] = value
    return result


def reject_non_json_number(value: str) -> None:
    raise ValueError(f"compiled catalog contains invalid JSON number {value}")


def require_test_catalog(catalog: bytes) -> None:
    try:
        document = json.loads(
            catalog.decode("utf-8"), object_pairs_hook=unique_json_object,
            parse_constant=reject_non_json_number,
        )
    except (UnicodeError, json.JSONDecodeError) as error:
        raise ValueError("compiled catalog must contain valid UTF-8 JSON") from error
    if not isinstance(document, dict):
        raise ValueError("compiled catalog must be a JSON object")
    version = document.get("schemaVersion")
    if type(version) is not int or version != 2 or document.get("channel") != "test":
        raise ValueError("compiled catalog requires schemaVersion 2 and channel test")


def signed_bytes(payload: Signed, signer: CryptoSigner) -> bytes:
    metadata = Metadata(payload)
    metadata.sign(signer)
    return metadata.to_bytes()


def build_test_release(catalog_path: Path, output: Path) -> None:
    """Write version-one metadata with four fresh role keys to a new directory."""
    catalog = catalog_path.read_bytes()
    require_test_catalog(catalog)
    now = datetime.now(timezone.utc).replace(microsecond=0)
    root = Root(
        version=1, expires=now + timedelta(days=30), consistent_snapshot=True,
        unrecognized_fields={TEST_ONLY_FIELD: True},
    )
    signers = {role: CryptoSigner.generate_ed25519() for role in root.roles}
    for role, signer in signers.items():
        root.add_key(signer.public_key, role)
    root_bytes = signed_bytes(root, signers["root"])

    target_info = TargetFile.from_data(TARGET_NAME, catalog, HASH_ALGORITHMS)
    targets = Targets(version=1, expires=now + timedelta(days=7), targets={TARGET_NAME: target_info})
    targets_bytes = signed_bytes(targets, signers["targets"])
    snapshot = Snapshot(
        version=1, expires=now + timedelta(days=3),
        meta={"targets.json": MetaFile.from_data(targets.version, targets_bytes, HASH_ALGORITHMS)},
    )
    snapshot_bytes = signed_bytes(snapshot, signers["snapshot"])
    timestamp = Timestamp(
        version=1, expires=now + timedelta(days=1),
        snapshot_meta=MetaFile.from_data(snapshot.version, snapshot_bytes, HASH_ALGORITHMS),
    )
    timestamp_bytes = signed_bytes(timestamp, signers["timestamp"])
    try:
        output.mkdir()
    except FileExistsError as error:
        raise FileExistsError(f"output already exists: {output}") from error

    metadata_dir = output / "metadata"
    metadata_dir.mkdir()
    targets_dir = output / "targets"
    targets_dir.mkdir()
    digest = target_info.hashes["sha256"]
    (targets_dir / f"{digest}.{TARGET_NAME}").write_bytes(catalog)
    (metadata_dir / "1.root.json").write_bytes(root_bytes)
    (metadata_dir / "1.targets.json").write_bytes(targets_bytes)
    (metadata_dir / "1.snapshot.json").write_bytes(snapshot_bytes)
    (metadata_dir / "timestamp.json").write_bytes(timestamp_bytes)
    (output / "trusted-root.json").write_bytes(root_bytes)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("catalog", type=Path, help="compiled catalog JSON file")
    parser.add_argument("output", type=Path, help="new local directory for test artifacts")
    args = parser.parse_args()
    try:
        build_test_release(args.catalog, args.output)
    except (OSError, ValueError) as error:
        parser.exit(1, f"TUF test release failed: {error}\n")
    print(f"Created test-only TUF repository at {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
