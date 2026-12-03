"""Prepare v1 Store TUF metadata and verify detached signatures using public keys."""

import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import re

from securesystemslib.formats import encode_canonical
from securesystemslib.signer import Key, Signature
from tuf.api.metadata import MetaFile, Metadata, Root, Snapshot, TargetFile, Targets, Timestamp

from build_stable_rehearsal import require_stable_catalog
from build_tuf_test_release import HASH_ALGORITHMS, TARGET_NAME, reject_non_json_number, unique_json_object
from validate_catalog import MAX_SNAPSHOT_BYTES
from verify_store_release import ROLE_POLICY


FIRST_VERSION = 1
UTC_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
METADATA_LIMIT = 64 * 1024
HEX_SHA256 = re.compile(r"[0-9a-f]{64}")
HEX_SIGNATURE = re.compile(r"[0-9a-f]{128}")
COMMON_FIELDS = {"_type", "version", "spec_version", "expires"}
ROLE_FIELDS = {
    "root": {"consistent_snapshot", "keys", "roles"},
    "targets": {"targets"},
    "snapshot": {"meta"},
    "timestamp": {"meta"},
}


def read_bounded(path, limit):
    with path.open("rb") as source:
        data = source.read(limit + 1)
    if not data or len(data) > limit:
        raise ValueError(f"{path.name}: input size outside the permitted range")
    return data


def read_json(path, limit=METADATA_LIMIT):
    data = read_bounded(path, limit)
    try:
        value = json.loads(
            data.decode("utf-8"), object_pairs_hook=unique_json_object,
            parse_constant=reject_non_json_number,
        )
    except (UnicodeError, json.JSONDecodeError, RecursionError) as error:
        raise ValueError(f"{path.name}: expected UTF-8 JSON") from error
    return data, value


def require_fields(value, expected, label):
    if not isinstance(value, dict) or set(value) != expected:
        raise ValueError(f"invalid {label} fields")


def parse_expiry(value, *, require_future=True):
    if not isinstance(value, str):
        raise ValueError("expiry must use YYYY-MM-DDTHH:MM:SSZ")
    try:
        expiry = datetime.strptime(value, UTC_FORMAT).replace(tzinfo=timezone.utc)
    except ValueError as error:
        raise ValueError("expiry must use YYYY-MM-DDTHH:MM:SSZ") from error
    if expiry.strftime(UTC_FORMAT) != value:
        raise ValueError("expiry must use YYYY-MM-DDTHH:MM:SSZ")
    if require_future and expiry <= datetime.now(timezone.utc):
        raise ValueError("metadata expiry must be in the future")
    return expiry


def is_hex(value, pattern=HEX_SHA256):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def public_key(key_id, record):
    require_fields(record, {"keytype", "scheme", "keyval"}, "public key")
    require_fields(record["keyval"], {"public"}, "public key value")
    if (record["keytype"] != "ed25519" or record["scheme"] != "ed25519"
            or not is_hex(record["keyval"]["public"])):
        raise ValueError("role keys require canonical Ed25519 public keys")
    expected_id = sha256(encode_canonical(record).encode("utf-8")).hexdigest()
    if key_id != expected_id:
        raise ValueError("keyid differs from the canonical public key identifier")
    return Key.from_dict(key_id, record.copy())


def check_root(root):
    if root["consistent_snapshot"] is not True:
        raise ValueError("root requires consistent snapshots")
    require_fields(root["roles"], set(ROLE_POLICY), "root roles")
    ids = set()
    for role, (count, threshold) in ROLE_POLICY.items():
        entry = root["roles"][role]
        require_fields(entry, {"keyids", "threshold"}, f"{role} role")
        role_ids = entry["keyids"]
        if (type(entry["threshold"]) is not int or entry["threshold"] != threshold
                or not isinstance(role_ids, list) or len(role_ids) != count
                or not all(is_hex(key_id) for key_id in role_ids)):
            raise ValueError(f"{role} role does not meet the release signing policy")
        distinct_ids = set(role_ids)
        if len(distinct_ids) != count or distinct_ids & ids:
            raise ValueError("signing keys must be distinct across and within roles")
        ids.update(distinct_ids)
    require_fields(root["keys"], ids, "root keys")
    for key_id, record in root["keys"].items():
        public_key(key_id, record)


def check_link(link, limit, *, metadata=False, first_release=True):
    require_fields(link, {"length", "hashes", "version"} if metadata else {"length", "hashes"}, "hash link")
    require_fields(link["hashes"], {"sha256"}, "hash link digest")
    if (type(link["length"]) is not int or not 1 <= link["length"] <= limit
            or not is_hex(link["hashes"]["sha256"])):
        raise ValueError("hash link requires exact length and SHA-256")
    if metadata:
        require_metadata_version(link["version"], first_release)


def require_metadata_version(version, first_release):
    if first_release and (type(version) is not int or version != FIRST_VERSION):
        raise ValueError("only metadata version 1 is supported")
    if type(version) is not int or version < 1:
        raise ValueError("metadata version must be a positive integer")


def parse_fragment(record):
    require_fields(record, {"keyid", "sig"}, "detached signature")
    if not is_hex(record["keyid"]) or not is_hex(record["sig"], HEX_SIGNATURE):
        raise ValueError("expected a canonical Ed25519 signature fragment")
    return Signature.from_dict(record.copy())


def load_metadata(path, expected_role=None, *, first_release=True, require_future=True):
    data, document = read_json(path)
    require_fields(document, {"signed", "signatures"}, "metadata envelope")
    payload = document["signed"]
    role = payload.get("_type") if isinstance(payload, dict) else None
    if not isinstance(role, str) or role not in ROLE_FIELDS or (expected_role and role != expected_role):
        raise ValueError("unexpected metadata role")
    require_fields(payload, COMMON_FIELDS | ROLE_FIELDS[role], f"{role} metadata")
    require_metadata_version(payload["version"], first_release)
    if not isinstance(payload["spec_version"], str) or not re.fullmatch(r"1\.[0-9]+\.[0-9]+", payload["spec_version"]):
        raise ValueError("expected a TUF 1.x specification version")
    parse_expiry(payload["expires"], require_future=require_future)

    if role == "root":
        check_root(payload)
    elif role == "targets":
        require_fields(payload["targets"], {TARGET_NAME}, "targets")
        check_link(payload["targets"][TARGET_NAME], MAX_SNAPSHOT_BYTES)
    else:
        child = "targets.json" if role == "snapshot" else "snapshot.json"
        require_fields(payload["meta"], {child}, f"{role} links")
        check_link(payload["meta"][child], METADATA_LIMIT, metadata=True, first_release=first_release)

    if not isinstance(document["signatures"], list):
        raise ValueError("expected a list of signatures")
    for signature in document["signatures"]:
        parse_fragment(signature)
    return data, Metadata.from_dict(document)


def verify_signatures(root, metadata):
    role = metadata.signed.type
    if metadata.signed.expires > root.expires:
        raise ValueError(f"{role} metadata cannot outlive the root")
    if set(metadata.signatures) - set(root.roles[role].keyids):
        raise ValueError(f"signature key is not authorized for the {role} role")
    result = root.get_verification_result(role, metadata.signed_bytes, metadata.signatures)
    if result.signed.keys() != metadata.signatures.keys():
        raise ValueError(f"invalid signature for {role} metadata")
    if not result.verified:
        raise ValueError(f"insufficient signature quorum for {role} metadata")


def write_metadata(output, metadata):
    data = metadata.to_bytes()
    if len(data) > METADATA_LIMIT:
        raise ValueError("output exceeds the metadata size limit")
    with output.open("xb") as destination:
        destination.write(data)


def prepare_root(roster_path, expires, output):
    _, roster = read_json(roster_path)
    require_fields(roster, set(ROLE_POLICY), "public key roster")
    root = Root(version=FIRST_VERSION, expires=expires, consistent_snapshot=True)
    for role, (count, threshold) in ROLE_POLICY.items():
        entries = roster[role]
        if not isinstance(entries, list) or len(entries) != count:
            raise ValueError(f"{role} requires {count} public keys")
        root.roles[role].threshold = threshold
        for entry in entries:
            require_fields(entry, {"keyid", "keytype", "scheme", "keyval"}, "public signer record")
            record = entry.copy()
            key_id = record.pop("keyid")
            key = public_key(key_id, record)
            if key.keyid in root.keys:
                raise ValueError("signing keys must be distinct across and within roles")
            root.add_key(key, role)
        root.roles[role].keyids.sort()
    write_metadata(output, Metadata(root))


def prepare_targets(catalog_path, expires, output):
    data = read_bounded(catalog_path, MAX_SNAPSHOT_BYTES)
    require_stable_catalog(data)
    target = TargetFile.from_data(TARGET_NAME, data, HASH_ALGORITHMS)
    write_metadata(output, Metadata(Targets(version=FIRST_VERSION, expires=expires, targets={TARGET_NAME: target})))


def prepare_dependent(role, root_path, child_path, expires, output):
    _, root = load_metadata(root_path, "root")
    verify_signatures(root.signed, root)
    child_role = "targets" if role == "snapshot" else "snapshot"
    child_bytes, child = load_metadata(child_path, child_role)
    verify_signatures(root.signed, child)
    if expires > child.signed.expires:
        raise ValueError(f"{role} metadata cannot outlive {child_role}")
    link = MetaFile.from_data(child.signed.version, child_bytes, HASH_ALGORITHMS)
    if role == "snapshot":
        payload = Snapshot(version=FIRST_VERSION, expires=expires, meta={"targets.json": link})
    else:
        payload = Timestamp(version=FIRST_VERSION, expires=expires, snapshot_meta=link)
    write_metadata(output, Metadata(payload))


def read_signature_fragments(fragment_paths):
    signatures = {}
    for path in fragment_paths:
        _, record = read_json(path, 1024)
        fragment = parse_fragment(record)
        if fragment.keyid in signatures:
            raise ValueError("duplicate detached signature keyid")
        signatures[fragment.keyid] = fragment
    return dict(sorted(signatures.items()))


def combine(root_path, unsigned_path, output, fragment_paths):
    _, metadata = load_metadata(unsigned_path)
    if metadata.signatures:
        raise ValueError("expected unsigned metadata with an empty signatures list")
    _, root = load_metadata(root_path, "root")
    if metadata.signed.type == "root":
        if root.signatures or root.signed_bytes != metadata.signed_bytes:
            raise ValueError("root signing requires the same unsigned root as the public trust input")
    else:
        verify_signatures(root.signed, root)

    metadata.signatures = read_signature_fragments(fragment_paths)
    verify_signatures(root.signed, metadata)
    write_metadata(output, metadata)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for role, inputs in (
        ("root", ("key_roster_json",)), ("targets", ("catalog_json",)),
        ("snapshot", ("signed_root", "signed_targets")), ("timestamp", ("signed_root", "signed_snapshot")),
    ):
        command = commands.add_parser(role)
        for label in inputs:
            command.add_argument(label, type=Path, metavar=label.upper())
        command.add_argument("expires_utc", metavar="EXPIRES_UTC")
        command.add_argument("output", type=Path, metavar="OUTPUT")
    command = commands.add_parser("combine")
    command.add_argument("root_json", type=Path, metavar="ROOT_JSON")
    command.add_argument("unsigned_json", type=Path, metavar="UNSIGNED_JSON")
    command.add_argument("output", type=Path, metavar="OUTPUT")
    command.add_argument("fragment_json", nargs="+", type=Path, metavar="FRAGMENT_JSON")
    args = parser.parse_args()
    try:
        if args.command == "combine":
            combine(args.root_json, args.unsigned_json, args.output, args.fragment_json)
        else:
            expires = parse_expiry(args.expires_utc)
            if args.command == "root":
                prepare_root(args.key_roster_json, expires, args.output)
            elif args.command == "targets":
                prepare_targets(args.catalog_json, expires, args.output)
            else:
                child = args.signed_targets if args.command == "snapshot" else args.signed_snapshot
                prepare_dependent(args.command, args.signed_root, child, expires, args.output)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Store metadata preparation failed: {error}\n")
    print(f"Wrote public Store metadata to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
