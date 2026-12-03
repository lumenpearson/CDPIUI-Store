"""Validate Store catalog data and build the exact bytes for offline signing."""

import argparse
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import sys
from urllib.parse import unquote, urlsplit
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo


LOCK_PATH = "catalog-assets-v1.json"
STORE_DIRECTORIES = {"AddOns", "Components", "Configs", "EN", "RU", "ReadyKits", "Subscriptions"}
REVIEWED_HOSTS = {
    "github.com", "raw.githubusercontent.com", "gitlab.com",
    "download.microsoft.com", "download.visualstudio.microsoft.com",
    "gvcoder09.github.io",
}
ASSET_EXTENSIONS = {
    "archive": {".zip"},
    "configpack": {".cdpiconfigpack"},
    "signedzip": {".cdpisignedpack"},
    "win32application": {".exe"},
    "msi": {".msi"},
    "elmsi": {".exe"},
    "lst": {".lst"},
    "raw": {"", ".txt"},
    "xml": {".xml"},
}
AFTER_ACTIONS = {
    "finish_component_setup", "finish_goodcheck_setup", "finish_proxifyre_setup",
    "apply_config", "apply_hosts", "apply_list", "apply_ilist",
}
DIGEST = re.compile(r"[0-9a-f]{64}")
IDENTIFIER = re.compile(r"[A-Za-z0-9]{1,64}")
RESERVED_NAMES = {"CON", "PRN", "AUX", "NUL", *(f"COM{n}" for n in range(1, 10)), *(f"LPT{n}" for n in range(1, 10))}
MAX_SNAPSHOT_BYTES = 64 * 1024 * 1024
MAX_SNAPSHOT_FILES = 4096


class CatalogError(ValueError):
    """The catalog cannot be used for a release."""


def plain_leaf(value):
    return (
        isinstance(value, str) and value not in ("", ".", "..")
        and bool(re.fullmatch(r"[A-Za-z0-9._ -]+", value))
        and value == value.strip(" .")
        and value.partition(".")[0].rstrip(" ").upper() not in RESERVED_NAMES
    )


def unique_object(pairs):
    result = {}
    keys = set()
    for key, value in pairs:
        folded = key.casefold()
        if folded in keys:
            raise CatalogError(f"duplicate JSON key {key}")
        keys.add(folded)
        result[key] = value
    return result


def require_canonical_fields(document, known_fields):
    for name in document:
        if name != name.casefold() and name.casefold() in known_fields:
            raise CatalogError(f"use canonical field name {name.casefold()}")


def read_object(files, name):
    if name not in files:
        raise CatalogError(f"missing {name}")
    try:
        value = json.loads(files[name].decode("utf-8-sig"), object_pairs_hook=unique_object)
    except (UnicodeError, ValueError) as error:
        raise CatalogError(f"{name}: {error}") from error
    if not isinstance(value, dict):
        raise CatalogError(f"{name}: expected an object")
    return value


def store_directories(root):
    for name in sorted(STORE_DIRECTORIES):
        directory = root / name
        if directory.is_symlink() or directory.is_junction():
            raise CatalogError(f"{name}: linked catalog path")
        if directory.is_dir():
            yield from sorted(directory.rglob("*"))


def read_snapshot(root):
    paths = [root / "init.json", *store_directories(root)]
    lock = root / LOCK_PATH
    if lock.exists() or lock.is_symlink():
        paths.append(lock)
    files = {}
    spellings = set()
    total = 0
    for path in paths:
        name = path.relative_to(root).as_posix()
        if path.is_symlink() or path.is_junction():
            raise CatalogError(f"{name}: linked catalog path")
        if path.is_dir():
            continue
        if not path.is_file() or path.suffix not in {".json", ".md", ".txt"}:
            raise CatalogError(f"{name}: unsupported catalog file")
        if not all(plain_leaf(part) for part in PurePosixPath(name).parts):
            raise CatalogError(f"{name}: unsupported catalog path")
        if name.casefold() in spellings:
            raise CatalogError(f"{name}: duplicate case-insensitive catalog path")
        if len(files) >= MAX_SNAPSHOT_FILES:
            raise CatalogError("catalog contains too many files")
        with path.open("rb") as stream:
            data = stream.read(MAX_SNAPSHOT_BYTES - total + 1)
        total += len(data)
        if total > MAX_SNAPSHOT_BYTES:
            raise CatalogError("catalog exceeds the snapshot size limit")
        spellings.add(name.casefold())
        files[name] = data
    return files


def mapped_names(document, names_key, mapping_key):
    names = document.get(names_key)
    mapping = document.get(mapping_key)
    if not isinstance(names, list) or not isinstance(mapping, dict):
        raise CatalogError(f"expected a list of {names_key} and an object of {mapping_key}")
    seen_names = set()
    seen_paths = set()
    for name in names:
        if not isinstance(name, str) or name in seen_names or not plain_leaf(mapping.get(name)):
            raise CatalogError(f"invalid or duplicate {names_key} entry")
        path = mapping[name]
        if path.casefold() in seen_paths:
            raise CatalogError(f"duplicate {mapping_key} directory {path}")
        seen_names.add(name)
        seen_paths.add(path.casefold())
        yield path


def add_id(ids, document):
    store_id = document.get("store_id")
    if not isinstance(store_id, str) or not IDENTIFIER.fullmatch(store_id):
        raise CatalogError("catalog object has an invalid store ID")
    if store_id.casefold() in ids:
        raise CatalogError(f"duplicate store ID {store_id}")
    ids.add(store_id.casefold())
    return store_id


def approved_action(item, store_id, field):
    value = item.get(field)
    if value in (None, ""):
        return None
    pattern = r"\$RUNSCRIPT\(([a-z_]+)(?:, ([^()\s,]+))?\)"
    match = re.fullmatch(pattern, value) if isinstance(value, str) else None
    if match is None:
        raise CatalogError(f"{store_id}: unsupported install action in {field}")
    name, argument = match.groups()
    if field == "before_install_actions":
        if name == "download_easy_designer_annotation_file" and argument:
            return name
    elif name in AFTER_ACTIONS:
        expected = item.get("name") if name == "finish_component_setup" else store_id
        if name in {"finish_goodcheck_setup", "finish_proxifyre_setup"}:
            expected = None
        if expected == argument:
            return name
    raise CatalogError(f"{store_id}: unsupported install action in {field}")


def add_asset(assets, key, file_type):
    normalized = file_type.casefold() if isinstance(file_type, str) else None
    if normalized not in ASSET_EXTENSIONS or (normalized == "xml") != (key[1] == "annotation"):
        raise CatalogError(f"{key[0]}/{key[1]}: unsupported file type")
    assets[key] = normalized


def required_assets(files):
    root = read_object(files, "init.json")
    require_canonical_fields(root, {"categories", "categories_directory", "kits_directory", "localized_strings_directory"})
    ids = set()
    items = {}
    assets = {}
    for category_path in mapped_names(root, "categories", "categories_directory"):
        if category_path not in STORE_DIRECTORIES:
            raise CatalogError(f"unsupported category directory {category_path}")
        category = read_object(files, f"{category_path}/init.json")
        require_canonical_fields(category, {"store_id", "type", "items", "items_directories"})
        add_id(ids, category)
        if category.get("type") not in ("basic_category", "second_category"):
            raise CatalogError(f"{category_path}: unsupported category type")
        for directory in mapped_names(category, "items", "items_directories"):
            item = read_object(files, f"{category_path}/{directory}/init.json")
            require_canonical_fields(item, {
                "store_id", "name", "type", "version_control", "files_to_download", "filetype",
                "before_install_actions", "after_install_actions", "dependencies",
            })
            store_id = add_id(ids, item)
            if not isinstance(item.get("name"), str) or not item["name"].strip():
                raise CatalogError(f"{store_id}: missing item name")
            items[store_id] = item
            mode = item.get("version_control")
            if mode == "several_repos":
                downloads = item.get("files_to_download")
                if not isinstance(downloads, list) or not downloads:
                    raise CatalogError(f"{store_id}: expected a nonempty files_to_download array")
                for index, download in enumerate(downloads, start=1):
                    if not isinstance(download, dict):
                        raise CatalogError(f"{store_id}: invalid download entry")
                    require_canonical_fields(download, {"type"})
                    add_asset(assets, (store_id, f"file-{index}"), download.get("type"))
            elif mode in ("git", "git_only_last", "subscription"):
                add_asset(assets, (store_id, "primary"), item.get("filetype"))
            else:
                raise CatalogError(f"{store_id}: unsupported download mode")
            if approved_action(item, store_id, "before_install_actions"):
                add_asset(assets, (store_id, "annotation"), "xml")
            approved_action(item, store_id, "after_install_actions")

    for store_id, item in items.items():
        dependencies = item.get("dependencies", [])
        if not isinstance(dependencies, list):
            raise CatalogError(f"{store_id}: invalid dependencies")
        for entry in dependencies:
            if (
                not isinstance(entry, list) or len(entry) != 2
                or not all(isinstance(value, str) and value for value in entry)
            ):
                raise CatalogError(f"{store_id}: invalid dependency entry")
            if entry[0] not in items:
                raise CatalogError(f"{store_id}: missing dependency {entry[0]}")

    kit_path = root.get("kits_directory")
    if kit_path != "ReadyKits":
        raise CatalogError("unsupported kit directory")
    kits = read_object(files, f"{kit_path}/init.json")
    require_canonical_fields(kits, {"kits", "kits_directories"})
    for directory in mapped_names(kits, "kits", "kits_directories"):
        kit = read_object(files, f"{kit_path}/{directory}/init.json")
        require_canonical_fields(kit, {"store_id", "items"})
        store_id = add_id(ids, kit)
        members = kit.get("items")
        if not isinstance(members, list) or not members:
            raise CatalogError(f"{store_id}: empty or invalid kit")
        for member in members:
            if not isinstance(member, str) or member not in items:
                raise CatalogError(f"{store_id}: missing kit item {member}")
    return assets


def digest(value):
    return isinstance(value, str) and DIGEST.fullmatch(value) is not None


def versioned_route(host, parts):
    commit = r"[0-9a-f]{40}"
    if host == "github.com":
        tail = parts[3:]
        return (
            (len(tail) == 4 and tail[:2] == ["releases", "download"] and bool(tail[2]))
            or (len(tail) == 2 and tail[0] == "archive" and re.fullmatch(commit + r"\.zip", tail[1]))
        )
    if host == "raw.githubusercontent.com":
        return len(parts) >= 5 and re.fullmatch(commit, parts[3])
    if host == "gitlab.com":
        if "-" not in parts:
            return False
        tail = parts[parts.index("-") + 1:]
        return (
            (len(tail) >= 4 and tail[0] == "releases" and bool(tail[1]) and tail[2] == "downloads")
            or (len(tail) == 3 and tail[0] == "archive" and re.fullmatch(commit, tail[1]))
        )
    return True


def validate_asset(asset, key, file_type):
    context = f"{key[0]}/{key[1]}"
    version = asset.get("version")
    if not isinstance(version, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}", version) or version.casefold() == "latest":
        raise CatalogError(f"{context}: expected a fixed version")
    if not digest(asset.get("sha256")):
        raise CatalogError(f"{context}: invalid SHA-256")
    size = asset.get("size")
    if type(size) is not int or not 1 <= size <= 2**63 - 1:
        raise CatalogError(f"{context}: invalid asset size")
    file_name = asset.get("fileName")
    if not plain_leaf(file_name):
        raise CatalogError(f"{context}: invalid file name")
    allowed_extensions = ASSET_EXTENSIONS[file_type]
    if PurePosixPath(file_name).suffix.casefold() not in allowed_extensions:
        expected = " or ".join(sorted(extension or "extensionless" for extension in allowed_extensions))
        raise CatalogError(f"{context}: expected a {expected} file")
    url = asset.get("url")
    if not isinstance(url, str) or any(character.isspace() or character == "\\" for character in url):
        raise CatalogError(f"{context}: expected a version-specific HTTPS URL")
    link = urlsplit(url)
    path_parts = unquote(link.path).casefold().split("/")
    if (
        link.scheme != "https" or link.netloc.lower() not in REVIEWED_HOSTS
        or not versioned_route(link.netloc.lower(), path_parts)
        or link.query or link.fragment or {"latest", "heads", "main", "master", ".", ".."}.intersection(path_parts)
        or {"main.zip", "master.zip", "main.tar.gz", "master.tar.gz"}.intersection(path_parts)
    ):
        raise CatalogError(f"{context}: expected a version-specific HTTPS URL from a reviewed host")
    if unquote(link.path.rsplit("/", 1)[-1]) != file_name:
        raise CatalogError(f"{context}: URL file name differs from the declared file name")
    publisher = asset.get("publisherCertificateSha256")
    if (file_type in {"msi", "elmsi"} or publisher is not None) and not digest(publisher):
        raise CatalogError(f"{context}: expected a SHA-256 publisher certificate fingerprint")


def json_bytes(document):
    return (json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")


def project_signed_catalog(files, document):
    exclusions = document.get("excludedItems", {})
    if not isinstance(exclusions, dict) or any(
        not IDENTIFIER.fullmatch(store_id) or not isinstance(reason, str) or not reason.strip()
        for store_id, reason in exclusions.items()
    ):
        raise CatalogError("expected excluded item IDs with a reason for each")
    assets = document.get("assets")
    roots = {}
    if isinstance(assets, list):
        for asset in assets:
            if not isinstance(asset, dict) or "archiveRoot" not in asset:
                continue
            store_id, root = asset.get("storeId"), asset["archiveRoot"]
            if (
                not isinstance(store_id, str) or store_id in roots or asset.get("slot") != "primary"
                or not isinstance(root, str) or not root.endswith("/")
                or not all(plain_leaf(part) for part in root[:-1].split("/"))
            ):
                raise CatalogError("invalid or duplicate signed archive root")
            roots[store_id] = root
    if not exclusions and not roots:
        return files

    result = files.copy()
    catalog = read_object(files, "init.json")
    excluded = set()
    changed_roots = set()
    for category_path in mapped_names(catalog, "categories", "categories_directory"):
        category_name = f"{category_path}/init.json"
        category = read_object(files, category_name)
        category_changed = False
        for name in list(category["items"]):
            directory = category["items_directories"][name]
            item_prefix = f"{category_path}/{directory}/"
            item_path = item_prefix + "init.json"
            item = read_object(files, item_path)
            store_id = item["store_id"]
            if store_id in exclusions:
                category["items"].remove(name)
                del category["items_directories"][name]
                for filename in files:
                    if filename.startswith(item_prefix):
                        del result[filename]
                excluded.add(store_id)
                category_changed = True
            elif store_id in roots:
                if item.get("filetype", "").casefold() not in {"archive", "configpack", "signedzip"}:
                    raise CatalogError(f"{store_id}: archive root requires an archive download")
                item["archive_root_folder"] = roots[store_id]
                result[item_path] = json_bytes(item)
                changed_roots.add(store_id)
        if category_changed:
            result[category_name] = json_bytes(category)
    if excluded != set(exclusions) or changed_roots != set(roots):
        raise CatalogError("an excluded item or signed archive root does not match a published item")
    return result


def validate_lock(document, required):
    assets = document.get("assets")
    if set(document) - {"schemaVersion", "assets", "excludedItems"}:
        raise CatalogError("unexpected asset list fields")
    if type(document.get("schemaVersion")) is not int or document["schemaVersion"] != 1 or not isinstance(assets, list):
        raise CatalogError("expected schemaVersion 1 and an assets array")
    seen = set()
    for asset in assets:
        if not isinstance(asset, dict):
            raise CatalogError("expected an asset object")
        if set(asset) - {"storeId", "slot", "version", "url", "fileName", "size", "sha256", "publisherCertificateSha256", "archiveRoot"}:
            raise CatalogError("unexpected asset fields")
        key = (asset.get("storeId"), asset.get("slot"))
        if not all(isinstance(part, str) for part in key):
            raise CatalogError("expected storeId and slot in every asset")
        name = "/".join(key)
        if key in seen:
            raise CatalogError(f"duplicate asset {name}")
        if key not in required:
            raise CatalogError(f"unexpected asset {name}")
        validate_asset(asset, key, required[key])
        seen.add(key)
    for store_id, slot in sorted(set(required) - seen):
        raise CatalogError(f"missing asset {store_id}/{slot}")
    if not seen:
        raise CatalogError("candidate contains no approved assets")


def build(files, args):
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", args.catalog_id):
        raise CatalogError("invalid catalog ID")
    if not 1 <= args.sequence <= 2**63 - 1:
        raise CatalogError("sequence must be a positive signed 64-bit integer")
    expiry = datetime.strptime(args.expires_at, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    if expiry <= datetime.now(timezone.utc):
        raise CatalogError("expiry must be in the future")

    output = io.BytesIO()
    with ZipFile(output, mode="w") as archive:
        for name, data in sorted(files.items()):
            entry = ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            archive.writestr(entry, data, compress_type=ZIP_DEFLATED, compresslevel=9)
    archive_bytes = output.getvalue()
    if len(archive_bytes) > MAX_SNAPSHOT_BYTES:
        raise CatalogError("compressed catalog exceeds the snapshot size limit")
    descriptor = {
        "schemaVersion": 1,
        "catalogId": args.catalog_id,
        "sequence": args.sequence,
        "expiresAtUtc": expiry.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "archive": {"size": len(archive_bytes), "sha256": hashlib.sha256(archive_bytes).hexdigest()},
    }
    args.output.mkdir(parents=True)
    (args.output / "catalog-v1.zip").write_bytes(archive_bytes)
    (args.output / "catalog-v1.json").write_bytes(
        (json.dumps(descriptor, sort_keys=True, indent=2) + "\n").encode("utf-8")
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("inventory", "validate", "build"):
        subcommand = commands.add_parser(command)
        subcommand.add_argument("root", type=Path)
        if command == "build":
            subcommand.add_argument("--catalog-id", required=True)
            subcommand.add_argument("--sequence", type=int, required=True)
            subcommand.add_argument("--expires-at", required=True)
            subcommand.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        files = read_snapshot(args.root)
        required = required_assets(files)
        if args.command == "inventory":
            for store_id, slot in sorted(required):
                print(f"{store_id} {slot}")
            print(f"{len(required)} required assets")
        else:
            lock_document = read_object(files, LOCK_PATH)
            files = project_signed_catalog(files, lock_document)
            required = required_assets(files)
            validate_lock(lock_document, required)
            if args.command == "build":
                build(files, args)
            print(f"Validated {len(required)} assets")
    except (OSError, ValueError) as error:
        print(f"catalog: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
