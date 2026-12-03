"""Compile typed Store records into a deterministic static catalog."""

import argparse
from graphlib import CycleError, TopologicalSorter
from pathlib import Path
import re
import sys

from validate_author_submission import public_https
from validate_catalog import ASSET_EXTENSIONS, CatalogError, json_bytes, plain_leaf, read_object, validate_asset


PACKAGE_FIELDS = {
    "id", "kind", "name", "author", "sourceUrl", "license", "platforms", "assets", "dependencies", "actions",
}
PRIMARY_ACTIONS = {
    "component": {"register-component"},
    "addon": {"register-goodcheck", "register-proxifyre"},
    "preset": {"import-preset"},
    "subscription": {"apply-domain-list", "apply-ip-list"},
}
ASSET_TYPES_BY_KIND = {
    "component": {"archive", "win32application", "msi", "elmsi", "xml"},
    "addon": {"archive", "win32application", "msi", "elmsi"},
    "preset": {"archive", "configpack", "signedzip"},
    "subscription": {"lst", "raw"},
}
EXECUTABLE_ACTIONS = {"register-component", "register-goodcheck", "register-proxifyre"}
PLATFORMS = {"windows-x64", "windows-arm64", "windows-x86", "platform-independent"}
VERSION = re.compile(r"v?[0-9][0-9a-z]*(?:[._+-][0-9a-z]+)*", re.IGNORECASE)
STORE_ID = re.compile(r"[A-Z][A-Z0-9]{2,63}")
FILE_SLOT = re.compile(r"file-[1-9][0-9]*")


def required_string(record, key):
    value = record.get(key)
    if not isinstance(value, str) or not value.strip() or len(value) > 160 or any(ord(char) < 32 for char in value):
        raise CatalogError(f"expected a nonempty {key}")
    return value


def read_records(folder, *, required):
    if not folder.is_dir() or folder.is_symlink() or folder.is_junction():
        raise CatalogError(f"{folder.name}: expected a regular registry directory")

    records = {}
    for path in sorted(folder.iterdir()):
        if not path.is_file() or path.suffix != ".json" or path.is_symlink() or path.is_junction():
            raise CatalogError(f"{folder.name}: unexpected file")
        if not STORE_ID.fullmatch(path.stem):
            raise CatalogError(f"{folder.name}: invalid record file name")
        try:
            if path.stat().st_size > 64 * 1024:
                raise CatalogError("record exceeds the metadata size limit")
            record = read_object({path.name: path.read_bytes()}, path.name)
            if record.get("id") != path.stem:
                raise CatalogError("record id differs from file name")
            records[path.stem] = record
        except CatalogError as error:
            raise CatalogError(f"{folder.name}/{path.name}: {error}") from error
    if required and not records:
        raise CatalogError(f"{folder.name}: expected at least one package")
    return records


def validate_license(license_record, channel):
    if not isinstance(license_record, dict) or set(license_record) != {"review", "references"}:
        raise CatalogError("expected license review metadata")
    review = license_record["review"]
    references = license_record["references"]
    if review not in ("pending", "reviewed") or not isinstance(references, list):
        raise CatalogError("invalid license review metadata")
    if any(
        not isinstance(reference, str) or not public_https(reference, require_path=True)
        for reference in references
    ):
        raise CatalogError("license references must be public HTTPS URLs")
    if review == "reviewed" and not references:
        raise CatalogError("reviewed license requires a public reference")
    if channel == "stable" and review != "reviewed":
        raise CatalogError("license review is pending")


def validate_assets(assets, store_id, kind):
    if not isinstance(assets, list) or not assets:
        raise CatalogError("expected at least one asset")
    slots = set()
    for entry in assets:
        if not isinstance(entry, dict) or set(entry) - {
            "slot", "type", "version", "url", "fileName", "size", "sha256", "publisherCertificateSha256", "archiveRoot",
        }:
            raise CatalogError("unexpected asset fields")
        slot = required_string(entry, "slot")
        asset_type = required_string(entry, "type")
        if slot in slots or (slot not in {"primary", "annotation"} and not FILE_SLOT.fullmatch(slot)):
            raise CatalogError("invalid or duplicate asset slot")
        if asset_type not in ASSET_EXTENSIONS or (slot == "annotation") != (asset_type == "xml"):
            raise CatalogError("invalid asset type")
        if asset_type not in ASSET_TYPES_BY_KIND[kind]:
            raise CatalogError(f"invalid asset type for {kind}")
        if "archiveRoot" in entry:
            prefix = entry["archiveRoot"]
            if (asset_type not in {"archive", "configpack", "signedzip"} or not isinstance(prefix, str)
                or not prefix.endswith("/") or not all(plain_leaf(part) for part in prefix[:-1].split("/"))):
                raise CatalogError("invalid archive root")
        validate_asset(entry, (store_id, slot), asset_type)
        slots.add(slot)

    package_slots = slots - {"annotation"}
    if package_slots != {"primary"} and (
        not package_slots or package_slots != {f"file-{index}" for index in range(1, len(package_slots) + 1)}
    ):
        raise CatalogError("expected a primary asset or consecutive numbered assets")
    return slots


def validate_actions(actions, kind, slots):
    if not isinstance(actions, list):
        raise CatalogError("expected typed actions")
    seen = set()
    for action in actions:
        if not isinstance(action, dict):
            raise CatalogError("expected an action object")
        name = required_string(action, "kind")
        if name in seen:
            raise CatalogError("duplicate action")
        if name == "import-designer-annotation" and kind == "component":
            if set(action) != {"kind", "slot"} or action["slot"] != "annotation" or "annotation" not in slots:
                raise CatalogError("annotation action requires its verified XML slot")
        elif name not in PRIMARY_ACTIONS[kind]:
            raise CatalogError(f"unsupported action for {kind}")
        elif name in EXECUTABLE_ACTIONS:
            executable = action.get("executable")
            if (
                set(action) != {"kind", "executable"}
                or not plain_leaf(executable)
                or not executable.lower().endswith(".exe")
            ):
                raise CatalogError("expected a safe executable name")
        elif set(action) != {"kind"}:
            raise CatalogError("unexpected action parameters")
        seen.add(name)

    if len(seen & PRIMARY_ACTIONS[kind]) != 1 or ("annotation" in slots) != ("import-designer-annotation" in seen):
        raise CatalogError("expected one primary action and a matching annotation action when present")


def validate_package(record, channel):
    if set(record) != PACKAGE_FIELDS:
        raise CatalogError("unknown or missing package fields")
    for field in ("name", "author"):
        required_string(record, field)
    kind = required_string(record, "kind")
    if kind not in PRIMARY_ACTIONS:
        raise CatalogError("unsupported package kind")
    source = record["sourceUrl"]
    if not isinstance(source, str) or not public_https(source):
        raise CatalogError("expected a public HTTPS source URL")
    validate_license(record["license"], channel)
    platforms = record["platforms"]
    if (not isinstance(platforms, list) or not platforms
            or any(not isinstance(platform, str) or platform not in PLATFORMS for platform in platforms)
            or len(set(platforms)) != len(platforms)):
        raise CatalogError("invalid platforms")
    if kind in {"component", "addon"} and "platform-independent" in platforms:
        raise CatalogError("executable packages require a Windows platform")
    slots = validate_assets(record["assets"], record["id"], kind)
    validate_actions(record["actions"], kind, slots)


def dependencies_of(record, packages):
    dependencies = record["dependencies"]
    if not isinstance(dependencies, list):
        raise CatalogError("expected dependency list")
    result = set()
    for entry in dependencies:
        if not isinstance(entry, dict) or set(entry) != {"id", "minimumVersion"}:
            raise CatalogError("invalid dependency")
        package = required_string(entry, "id")
        minimum = required_string(entry, "minimumVersion")
        if package not in packages:
            raise CatalogError(f"unknown package {package}")
        if package in result or not VERSION.fullmatch(minimum):
            raise CatalogError("duplicate dependency or invalid minimum version")
        result.add(package)
    return result


def select_records(records, requested, kind, *, required=False):
    if not isinstance(requested, list) or not all(isinstance(record_id, str) for record_id in requested):
        raise CatalogError(f"selection {kind} IDs must be a list of strings")
    if required and not requested:
        raise CatalogError(f"selection requires at least one {kind}")
    selected_ids = set(requested)
    if len(selected_ids) != len(requested):
        raise CatalogError(f"selection has duplicate {kind} IDs")
    unknown_ids = selected_ids - records.keys()
    if unknown_ids:
        raise CatalogError(f"selection has unknown {kind} {', '.join(sorted(unknown_ids))}")
    return {record_id: record for record_id, record in records.items() if record_id in selected_ids}


def compile_catalog(root, channel, *, selection=None):
    if channel not in {"test", "stable"}:
        raise CatalogError("unknown release channel")
    if selection is not None and channel != "stable":
        raise CatalogError("selection requires the stable channel")
    packages = read_records(root / "packages", required=True)
    collections = read_records(root / "collections", required=False)
    if packages.keys() & collections.keys():
        raise CatalogError("package and collection share a record id")
    if selection is not None:
        profile = read_object({selection.name: selection.read_bytes()}, selection.name)
        if set(profile) != {"packages", "collections"}:
            raise CatalogError("selection requires packages and collections fields")
        packages = select_records(packages, profile["packages"], "package", required=True)
        collections = select_records(collections, profile["collections"], "collection")

    graph = TopologicalSorter()
    for store_id, record in packages.items():
        try:
            validate_package(record, channel)
            graph.add(store_id, *dependencies_of(record, packages))
        except CatalogError as error:
            raise CatalogError(f"{store_id}: {error}") from error
    try:
        tuple(graph.static_order())
    except CycleError as error:
        raise CatalogError("dependency cycle in registry") from error

    for collection in collections.values():
        if set(collection) != {"id", "name", "items"}:
            raise CatalogError("unknown or missing collection fields")
        required_string(collection, "name")
        members = collection["items"]
        if not isinstance(members, list) or not members or not all(isinstance(item, str) for item in members):
            raise CatalogError("expected collection items")
        if len(set(members)) != len(members):
            raise CatalogError("duplicate member in collection")
        for item in members:
            if item not in packages:
                raise CatalogError(f"unknown package {item}")

    return {
        "schemaVersion": 2,
        "channel": channel,
        "packages": list(packages.values()),
        "collections": list(collections.values()),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry", type=Path)
    parser.add_argument("output", type=Path, help="new output file")
    parser.add_argument("--channel", choices=("test", "stable"), default="test")
    parser.add_argument("--selection", type=Path, help="explicit package and collection IDs for the stable channel")
    args = parser.parse_args()
    try:
        catalog = compile_catalog(args.registry, args.channel, selection=args.selection)
        with args.output.open("xb") as output:
            output.write(json_bytes(catalog))
    except (OSError, ValueError) as error:
        print(f"registry: {error}", file=sys.stderr)
        return 1
    print(f"Compiled {len(catalog['packages'])} packages and {len(catalog['collections'])} collections ({args.channel})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
