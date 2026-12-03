"""Prepare or assemble later Store metadata under an unchanged, pinned TUF root."""

import argparse
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path

from tuf.api.metadata import MetaFile, Metadata, Root, Snapshot, TargetFile, Targets, Timestamp

from build_stable_rehearsal import require_stable_catalog
from build_tuf_test_release import HASH_ALGORITHMS, TARGET_NAME
from prepare_store_first_release import (
    is_hex, load_metadata, parse_expiry, read_bounded, read_signature_fragments,
    require_metadata_version, verify_signatures, write_metadata,
)
from validate_catalog import MAX_SNAPSHOT_BYTES


@dataclass(frozen=True)
class Checkpoint:
    root: Root
    targets: Targets
    snapshot: Snapshot
    timestamp: Timestamp
    snapshot_bytes: bytes


def require_pin(data, pin, role):
    if not is_hex(pin) or sha256(data).hexdigest() != pin:
        raise ValueError(f"{role} SHA-256 differs from the independent pin")


def verify_link(link, child, data):
    if (link.version != child.version or link.length != len(data)
            or link.hashes.get("sha256") != sha256(data).hexdigest()):
        raise ValueError(f"signed link does not match exact {child.type} version, length and SHA-256")


def read_signed(root, path, role, *, require_future=True):
    raw, metadata = load_metadata(path, role, first_release=False, require_future=require_future)
    verify_signatures(root, metadata)
    return raw, metadata.signed


def read_checkpoint(args):
    root_bytes, root_metadata = load_metadata(args.root, "root", first_release=False)
    require_pin(root_bytes, args.root_sha256, "root")
    root = root_metadata.signed
    verify_signatures(root, root_metadata)

    timestamp_bytes, timestamp = read_signed(root, args.previous_timestamp, "timestamp", require_future=False)
    require_pin(timestamp_bytes, args.previous_timestamp_sha256, "previous timestamp")
    snapshot_bytes, snapshot = read_signed(root, args.previous_snapshot, "snapshot", require_future=False)
    verify_link(timestamp.snapshot_meta, snapshot, snapshot_bytes)
    targets_bytes, targets = read_signed(root, args.previous_targets, "targets", require_future=False)
    verify_link(snapshot.meta["targets.json"], targets, targets_bytes)
    if timestamp.expires > snapshot.expires or snapshot.expires > targets.expires:
        raise ValueError("previous release metadata expires after a dependency")
    return Checkpoint(root, targets, snapshot, timestamp, snapshot_bytes)


def require_newer(role, version, previous):
    require_metadata_version(version, first_release=False)
    if version <= previous.version:
        raise ValueError(f"{role} version must exceed the authenticated previous version {previous.version}")


def authenticate_new_targets(checkpoint, path):
    data, targets = read_signed(checkpoint.root, path, "targets")
    require_newer("targets", targets.version, checkpoint.targets)
    return data, targets


def prepare_payload(checkpoint, role, child_path, version, expires, *, targets_path=None, renew=False):
    if role not in {"targets", "snapshot", "timestamp"}:
        raise ValueError("root rotation is outside recurring release preparation")
    require_newer(role, version, getattr(checkpoint, role))
    if expires > checkpoint.root.expires:
        raise ValueError(f"{role} metadata cannot outlive the root")
    if role != "timestamp" and (targets_path is not None or renew):
        raise ValueError("--targets and --renew apply only to timestamp metadata")

    if role == "targets":
        catalog = read_bounded(child_path, MAX_SNAPSHOT_BYTES)
        require_stable_catalog(catalog)
        target = TargetFile.from_data(TARGET_NAME, catalog, HASH_ALGORITHMS)
        return Targets(version=version, expires=expires, targets={TARGET_NAME: target})

    if role == "snapshot":
        child_bytes, child = authenticate_new_targets(checkpoint, child_path)
    else:
        if renew == (targets_path is not None):
            raise ValueError("timestamp requires either --targets for a new release or --renew")
        child_bytes, child = read_signed(checkpoint.root, child_path, "snapshot")
        if renew:
            if child_bytes != checkpoint.snapshot_bytes:
                raise ValueError("renewal must keep the exact authenticated previous snapshot")
            if checkpoint.targets.is_expired():
                raise ValueError("renewal cannot use expired targets")
            if expires <= checkpoint.timestamp.expires:
                raise ValueError("renewal must extend the previous timestamp expiry")
        else:
            require_newer("snapshot", child.version, checkpoint.snapshot)
            targets_bytes, targets = authenticate_new_targets(checkpoint, targets_path)
            verify_link(child.meta["targets.json"], targets, targets_bytes)
            if child.expires > targets.expires:
                raise ValueError("snapshot metadata cannot outlive targets")

    if expires > child.expires:
        raise ValueError(f"{role} metadata cannot outlive {child.type}")
    link = MetaFile.from_data(child.version, child_bytes, HASH_ALGORITHMS)
    if role == "snapshot":
        return Snapshot(version=version, expires=expires, meta={"targets.json": link})
    return Timestamp(version=version, expires=expires, snapshot_meta=link)


def combine(checkpoint, unsigned_path, child_path, output, fragment_paths, *, targets_path=None, renew=False):
    _, metadata = load_metadata(unsigned_path, first_release=False)
    if metadata.signatures:
        raise ValueError("expected unsigned metadata with an empty signatures list")
    payload = metadata.signed
    expected = prepare_payload(
        checkpoint, payload.type, child_path, payload.version, payload.expires, targets_path=targets_path, renew=renew,
    )
    if metadata.signed_bytes != Metadata(expected).signed_bytes:
        raise ValueError("unsigned metadata differs from the exact authenticated release inputs")
    metadata.signatures = read_signature_fragments(fragment_paths)
    verify_signatures(checkpoint.root, metadata)
    write_metadata(output, metadata)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    checkpoint_flags = argparse.ArgumentParser(add_help=False)
    for path in ("root", "previous-targets", "previous-snapshot", "previous-timestamp"):
        checkpoint_flags.add_argument(f"--{path}", type=Path, required=True)
    for pin in ("root-sha256", "previous-timestamp-sha256"):
        checkpoint_flags.add_argument(f"--{pin}", required=True)

    commands = parser.add_subparsers(dest="command", required=True)
    for role, child in (("targets", "CATALOG_JSON"), ("snapshot", "SIGNED_TARGETS"), ("timestamp", "SIGNED_SNAPSHOT")):
        command = commands.add_parser(role, parents=[checkpoint_flags])
        command.add_argument("child", type=Path, metavar=child)
        command.add_argument("version", type=int, metavar="VERSION")
        command.add_argument("expires_utc", metavar="EXPIRES_UTC")
        command.add_argument("output", type=Path, metavar="OUTPUT")
        if role == "timestamp":
            mode = command.add_mutually_exclusive_group(required=True)
            mode.add_argument("--targets", type=Path, metavar="NEW_SIGNED_TARGETS")
            mode.add_argument("--renew", action="store_true")

    command = commands.add_parser("combine", parents=[checkpoint_flags])
    command.add_argument("unsigned_json", type=Path, metavar="UNSIGNED_JSON")
    command.add_argument("child", type=Path, metavar="CHILD_INPUT")
    command.add_argument("output", type=Path, metavar="OUTPUT")
    command.add_argument("fragment_json", nargs="+", type=Path, metavar="FRAGMENT_JSON")
    mode = command.add_mutually_exclusive_group()
    mode.add_argument("--targets", type=Path, metavar="NEW_SIGNED_TARGETS")
    mode.add_argument("--renew", action="store_true")
    args = parser.parse_args()
    try:
        checkpoint = read_checkpoint(args)
        targets_path, renew = getattr(args, "targets", None), getattr(args, "renew", False)
        if args.command == "combine":
            combine(
                checkpoint, args.unsigned_json, args.child, args.output, args.fragment_json,
                targets_path=targets_path, renew=renew,
            )
        else:
            payload = prepare_payload(
                checkpoint, args.command, args.child, args.version, parse_expiry(args.expires_utc),
                targets_path=targets_path, renew=renew,
            )
            write_metadata(args.output, Metadata(payload))
    except (OSError, ValueError, RecursionError) as error:
        parser.exit(1, f"Store update preparation failed: {error}\n")
    print(f"Wrote public Store metadata to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
