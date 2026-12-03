"""Verify an exact Store stable release from both static origins."""

import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
import re
from pathlib import Path
import shutil
import sys
import tempfile
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import build_opener, HTTPRedirectHandler

from tuf.api.exceptions import DownloadError, DownloadHTTPError, RepositoryError
from tuf.api.metadata import Metadata, Root
from tuf.ngclient import Updater
from tuf.ngclient.fetcher import FetcherInterface

from build_tuf_test_release import TARGET_NAME, TEST_ONLY_FIELD
from validate_author_submission import public_https
from validate_catalog import MAX_SNAPSHOT_BYTES, read_object


ROLES = ("root", "targets", "snapshot", "timestamp")
ROLE_POLICY = {"root": (3, 2), "targets": (3, 2), "snapshot": (1, 1), "timestamp": (1, 1)}


class DirectFetch(FetcherInterface):
    """Report redirects as errors so each result comes from the requested origin."""

    class NoRedirect(HTTPRedirectHandler):
        def redirect_request(self, request, response, code, message, headers, new_url):
            raise HTTPError(request.full_url, code, message, headers, response)

    def _fetch(self, url):
        try:
            with build_opener(self.NoRedirect()).open(url, timeout=20) as response:
                while chunk := response.read(64 * 1024):
                    yield chunk
        except HTTPError as error:
            error.close()
            raise DownloadHTTPError(f"HTTP {error.code} from {url}", error.code) from error
        except OSError as error:
            raise DownloadError(f"could not fetch {url}: {error}") from error


def validate_root(data, rehearsal):
    read_object({"root.json": data}, "root.json")
    metadata = Metadata.from_bytes(data)
    root = metadata.signed
    if not isinstance(root, Root) or root.consistent_snapshot is not True:
        raise ValueError("expected a TUF root with consistent snapshots")
    marker = root.unrecognized_fields.get(TEST_ONLY_FIELD)
    if rehearsal and marker is not True:
        raise ValueError("rehearsal requires a signed test-only root marker")
    if not rehearsal and marker is not None and marker is not False:
        raise ValueError("stable verification refuses test-only roots")

    public_keys = []
    for name, (key_count, threshold) in ROLE_POLICY.items():
        role = root.roles.get(name)
        if (
            role is None or len(role.keyids) != key_count
            or type(role.threshold) is not int or role.threshold != threshold
        ):
            raise ValueError(f"{name} role does not meet the release signing policy")
        for key_id in role.keyids:
            key = root.keys.get(key_id)
            public = key.keyval.get("public") if key is not None else None
            if (not isinstance(public, str) or not re.fullmatch(r"[a-f0-9]{64}", public)
                    or key.keytype != "ed25519" or key.scheme != "ed25519"):
                raise ValueError(f"{name} role requires canonical Ed25519 public keys")
            public_keys.append(bytes.fromhex(public))
    if len(set(public_keys)) != len(public_keys):
        raise ValueError("signing keys must be distinct across and within roles")
    root.verify_delegate("root", metadata.signed_bytes, metadata.signatures)


def read_release(base, cache, bootstrap, rehearsal, expected=None):
    base = base.rstrip("/") + "/"
    fetcher = DirectFetch()
    if bootstrap is not None:
        version = Metadata.from_bytes(bootstrap).signed.version
        with fetcher.download_file(f"{base}metadata/{version}.root.json", len(bootstrap)) as downloaded:
            if downloaded.read() != bootstrap:
                raise ValueError("published numbered root bytes differ from the independently pinned root")
    updater = Updater(str(cache), base + "metadata/", target_base_url=base + "targets/",
                      bootstrap=bootstrap, fetcher=fetcher)
    target = updater.get_targetinfo(TARGET_NAME)
    if target is None:
        raise ValueError("signed targets do not include the Store catalog")
    validate_root((cache / "root.json").read_bytes(), rehearsal)
    if type(target.length) is not int or not 1 <= target.length <= MAX_SNAPSHOT_BYTES or "sha256" not in target.hashes:
        raise ValueError("signed catalog target requires a bounded size and SHA-256")
    if expected is not None and (target.length != len(expected) or target.hashes["sha256"] != sha256(expected).hexdigest()):
        raise ValueError("signed target hash or length differs from the expected catalog")
    path = cache / "verified-catalog.json"
    updater.download_target(target, str(path))

    receipt = {}
    metadata = {}
    for role in ROLES:
        data = (cache / f"{role}.json").read_bytes()
        signed = Metadata.from_bytes(data).signed
        metadata[role] = signed
        receipt[role] = {"version": signed.version, "sha256": sha256(data).hexdigest(),
                         "size": len(data), "expires": signed.expires.isoformat()}
    for link, child in (
        (metadata["timestamp"].snapshot_meta, "snapshot"),
        (metadata["snapshot"].meta["targets.json"], "targets"),
    ):
        if (type(link.length) is not int or link.length != receipt[child]["size"]
                or not link.hashes or link.hashes.get("sha256") != receipt[child]["sha256"]):
            raise ValueError(f"signed {child} metadata requires its exact size and SHA-256")
    receipt["rootChain"] = {
        file.name: sha256(file.read_bytes()).hexdigest()
        for file in sorted((cache / "root_history").glob("*.root.json"))
    }
    return receipt, path.read_bytes()


def verify_release(expected, bootstrap, root_digest, origins, versions, rehearsal=False, previous=None):
    if sha256(bootstrap).hexdigest() != root_digest:
        raise ValueError("bootstrap root SHA-256 differs from the independent pin")
    validate_root(bootstrap, rehearsal)
    catalog = read_object({TARGET_NAME: expected}, TARGET_NAME)
    if type(catalog.get("schemaVersion")) is not int or catalog["schemaVersion"] != 2 or catalog.get("channel") != "stable":
        raise ValueError("expected a compiled stable Store v2 catalog")

    with tempfile.TemporaryDirectory(prefix="store-release-verify-") as folder:
        work = Path(folder)
        prior_receipt = None
        if previous is not None:
            for index, base in enumerate(previous):
                cache = work / f"prior-{index}"
                cache.mkdir()
                receipt = read_release(base, cache, bootstrap, rehearsal)
                if prior_receipt is not None and receipt != prior_receipt:
                    raise ValueError("previous origins returned different signed release bytes")
                prior_receipt = receipt
                if receipt[0]["timestamp"]["version"] >= versions[-1]:
                    raise ValueError("previous timestamp must be older than the expected release")
        accepted = None
        for index, base in enumerate(origins):
            cache = work / f"clean-{index}"
            cache.mkdir()
            receipt, catalog_bytes = read_release(base, cache, bootstrap, rehearsal, expected)
            if tuple(receipt[role]["version"] for role in ROLES) != tuple(versions):
                raise ValueError("trusted role versions differ from the expected release ledger")
            if catalog_bytes != expected:
                raise ValueError("trusted catalog bytes differ from the expected release")
            if accepted is not None and receipt != accepted:
                raise ValueError("origins returned different signed metadata bytes")
            accepted = receipt
            if previous is not None:
                # Carry trusted checkpoints from the other origin into this update.
                warm = work / f"warm-{index}"
                shutil.copytree(work / f"prior-{1-index}", warm)
                if read_release(base, warm, None, rehearsal, expected) != (receipt, expected):
                    raise ValueError("update from the other origin's prior state differs from the clean result")
    return {"observedAt": datetime.now(timezone.utc).isoformat(), "catalogSha256": sha256(expected).hexdigest(), "catalogSize": len(expected),
            "bootstrapSha256": root_digest, "origins": list(origins), "previousOrigins": previous,
            "rehearsal": rehearsal, "roles": accepted}


def verify_public_urls(parser, origins, previous):
    urls = list(origins) + list(previous or ())
    if any(not public_https(url, require_path=True) or "?" in url for url in urls):
        parser.error("origins must be public HTTPS release paths without query strings")
    hosts = [urlsplit(url).hostname.encode("idna").decode("ascii").lower().rstrip(".") for url in urls]
    if hosts[0] == hosts[1] or (previous and hosts[:2] != hosts[2:]):
        parser.error("provide two distinct hosts and use their same order for previous release paths")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("catalog", type=Path, help="exact compiled stable catalog from the release ledger")
    parser.add_argument("root", type=Path, help="trusted public root from an independent release channel")
    parser.add_argument("root_sha256", help="expected SHA-256 of that root from the independent channel")
    parser.add_argument("origins", nargs=2, metavar="HTTPS_ORIGIN")
    parser.add_argument("--versions", nargs=4, type=int, required=True,
                        metavar=("ROOT", "TARGETS", "SNAPSHOT", "TIMESTAMP"))
    parser.add_argument("--previous", nargs=2, metavar="HTTPS_ORIGIN")
    parser.add_argument("--rehearsal", action="store_true", help="allow only a marked disposable test root")
    args = parser.parse_args()
    verify_public_urls(parser, args.origins, args.previous)
    try:
        receipt = verify_release(args.catalog.read_bytes(), args.root.read_bytes(), args.root_sha256.lower(),
                                 args.origins, args.versions, args.rehearsal, args.previous)
    except (OSError, ValueError, DownloadError, RepositoryError) as error:
        parser.exit(1, f"Store release verification failed: {error}\n")
    print(json.dumps(receipt, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
