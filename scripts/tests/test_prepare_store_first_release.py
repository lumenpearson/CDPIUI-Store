from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from urllib.parse import urlsplit

try:
    from securesystemslib.signer import CryptoSigner
    from tuf.api.exceptions import DownloadHTTPError
    from tuf.api.metadata import Metadata
    from tuf.ngclient import Updater
    from tuf.ngclient.fetcher import FetcherInterface
except ModuleNotFoundError as error:
    if error.name not in {"securesystemslib", "tuf"}:
        raise
    raise unittest.SkipTest("Install requirements-tuf.txt to run the Store metadata tests") from error


SCRIPT = Path(__file__).resolve().parents[1] / "prepare_store_first_release.py"
TARGET = "catalog-v2.json"
CATALOG = b'{"schemaVersion":2,"channel":"stable","packages":[{"id":"FIXTURE1"}],"collections":[]}\n'
ROLE_POLICY = {"root": (3, 2), "targets": (3, 2), "snapshot": (1, 1), "timestamp": (1, 1)}


class RehearsalFetcher(FetcherInterface):
    def __init__(self, files):
        self.files = files

    def _fetch(self, url):
        try:
            data = self.files[urlsplit(url).path]
        except KeyError as error:
            raise DownloadHTTPError("unavailable fixture path", 404) from error
        yield data


class PrepareStoreFirstReleaseTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)
        self.signers = {
            role: [CryptoSigner.generate_ed25519() for _ in range(count)]
            for role, (count, _) in ROLE_POLICY.items()
        }
        self.roster = {
            role: [{"keyid": signer.public_key.keyid, **signer.public_key.to_dict()} for signer in keys]
            for role, keys in self.signers.items()
        }
        self.roster_path = self.write_json("roster.json", self.roster)
        self.catalog = self.work / TARGET
        self.catalog.write_bytes(CATALOG)
        now = datetime.now(timezone.utc)
        self.expiry = {
            role: (now + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
            for role, days in (("root", 30), ("targets", 7), ("snapshot", 3), ("timestamp", 1))
        }

    def write_json(self, name, value):
        path = self.work / name
        path.write_text(json.dumps(value), encoding="utf-8")
        return path

    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, "-B", str(SCRIPT), *map(str, args)],
            capture_output=True, text=True, encoding="utf-8", check=False,
        )

    def run_success(self, *args):
        result = self.run_cli(*args)
        self.assertEqual(result.returncode, 0, result.stderr)

    def assert_rejected(self, output, message, *args):
        result = self.run_cli(*args)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn(message, result.stderr)
        self.assertFalse(output.exists())

    def fragments(self, unsigned, role):
        payload = Metadata.from_file(unsigned).signed_bytes
        return [
            self.write_json(f"{role}-{index}.signature", signer.sign(payload).to_dict())
            for index, signer in enumerate(self.signers[role][:ROLE_POLICY[role][1]])
        ]

    def prepare_root(self):
        unsigned = self.work / "root.unsigned.json"
        self.run_success("root", self.roster_path, self.expiry["root"], unsigned)
        signed = self.work / "1.root.json"
        self.run_success("combine", unsigned, unsigned, signed, *self.fragments(unsigned, "root"))
        return signed

    def prepare_targets(self):
        unsigned = self.work / "targets.unsigned.json"
        self.run_success("targets", self.catalog, self.expiry["targets"], unsigned)
        return unsigned

    def assert_hash_link(self, link, data):
        self.assertEqual(link.length, len(data))
        self.assertEqual(link.hashes, {"sha256": sha256(data).hexdigest()})

    def test_completes_the_first_release_with_only_public_inputs_and_signature_fragments(self):
        root_path = self.prepare_root()
        unsigned_targets = self.prepare_targets()
        targets_path = self.work / "1.targets.json"
        self.run_success("combine", root_path, unsigned_targets, targets_path, *self.fragments(unsigned_targets, "targets"))

        unsigned_snapshot = self.work / "snapshot.unsigned.json"
        self.run_success("snapshot", root_path, targets_path, self.expiry["snapshot"], unsigned_snapshot)
        snapshot_path = self.work / "1.snapshot.json"
        self.run_success("combine", root_path, unsigned_snapshot, snapshot_path, *self.fragments(unsigned_snapshot, "snapshot"))

        unsigned_timestamp = self.work / "timestamp.unsigned.json"
        self.run_success("timestamp", root_path, snapshot_path, self.expiry["timestamp"], unsigned_timestamp)
        timestamp_path = self.work / "timestamp.json"
        self.run_success("combine", root_path, unsigned_timestamp, timestamp_path, *self.fragments(unsigned_timestamp, "timestamp"))

        root, targets, snapshot, timestamp = map(Metadata.from_file, (root_path, targets_path, snapshot_path, timestamp_path))
        self.assertTrue(root.signed.consistent_snapshot)
        self.assertNotIn("cdpiuiTestOnly", root.signed.unrecognized_fields)
        self.assertEqual(len(root.signed.keys), 8)
        for item in (root, targets, snapshot, timestamp):
            role = item.signed.type
            count, threshold = ROLE_POLICY[role]
            self.assertEqual(item.signed.version, 1)
            self.assertEqual((len(root.signed.roles[role].keyids), root.signed.roles[role].threshold), (count, threshold))
            self.assertEqual(len(item.signatures), threshold)
            root.signed.verify_delegate(role, item.signed_bytes, item.signatures)

        self.assert_hash_link(targets.signed.targets[TARGET], CATALOG)
        self.assert_hash_link(snapshot.signed.meta["targets.json"], targets_path.read_bytes())
        self.assert_hash_link(timestamp.signed.snapshot_meta, snapshot_path.read_bytes())

        files = {f"/metadata/{path.name}": path.read_bytes() for path in (root_path, targets_path, snapshot_path, timestamp_path)}
        files[f"/targets/{sha256(CATALOG).hexdigest()}.{TARGET}"] = CATALOG
        cache = self.work / "client"
        cache.mkdir()
        updater = Updater(
            str(cache), "https://fixture.invalid/metadata/", target_base_url="https://fixture.invalid/targets/",
            bootstrap=root_path.read_bytes(), fetcher=RehearsalFetcher(files),
        )
        target_info = updater.get_targetinfo(TARGET)
        self.assertIsNotNone(target_info)
        result = self.work / "verified-catalog.json"
        updater.download_target(target_info, str(result))
        self.assertEqual(result.read_bytes(), CATALOG)

    def test_combine_rejects_duplicate_wrong_unknown_and_insufficient_signatures(self):
        root = self.prepare_root()
        unsigned = self.prepare_targets()
        first, second = self.fragments(unsigned, "targets")
        payload = Metadata.from_file(unsigned).signed_bytes
        foreign = self.write_json("foreign.signature", CryptoSigner.generate_ed25519().sign(payload).to_dict())
        other_role = self.write_json("root-role.signature", self.signers["root"][0].sign(payload).to_dict())
        wrong_bytes = self.write_json("wrong.signature", self.signers["targets"][1].sign(b"different payload").to_dict())
        extra_field = self.write_json("extra.signature", {**json.loads(second.read_bytes()), "extra": True})
        output = self.work / "rejected.json"
        for message, fragments in (
            ("duplicate detached signature", (first, first)),
            ("not authorized", (first, second, foreign)),
            ("not authorized", (first, second, other_role)),
            ("invalid signature", (first, wrong_bytes)),
            ("insufficient signature quorum", (first,)),
            ("invalid detached signature fields", (first, extra_field)),
        ):
            with self.subTest(message=message, fragments=fragments):
                self.assert_rejected(output, message, "combine", root, unsigned, output, *fragments)

        output.write_bytes(b"existing bytes")
        result = self.run_cli("combine", root, unsigned, output, first, second)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(output.read_bytes(), b"existing bytes")

    def test_dependent_metadata_refuses_unsigned_and_tampered_children(self):
        root = self.prepare_root()
        unsigned = self.prepare_targets()
        snapshot = self.work / "rejected-snapshot.json"
        self.assert_rejected(snapshot, "insufficient signature quorum", "snapshot", root, unsigned, self.expiry["snapshot"], snapshot)

        signed = self.work / "1.targets.json"
        self.run_success("combine", root, unsigned, signed, *self.fragments(unsigned, "targets"))
        modified = json.loads(signed.read_bytes())
        modified["signed"]["targets"][TARGET]["length"] += 1
        tampered = self.write_json("tampered-targets.json", modified)
        self.assert_rejected(snapshot, "invalid signature", "snapshot", root, tampered, self.expiry["snapshot"], snapshot)
        self.assert_rejected(snapshot, "cannot outlive targets", "snapshot", root, signed, self.expiry["root"], snapshot)

    def test_root_refuses_reused_keys_and_nonpublic_key_fields(self):
        root = self.work / "rejected-root.json"
        self.roster["timestamp"][0] = self.roster["snapshot"][0]
        roster = self.write_json("reused-roster.json", self.roster)
        self.assert_rejected(root, "signing keys must be distinct", "root", roster, self.expiry["root"], root)

        self.roster["timestamp"][0] = {**self.roster["timestamp"][0], "keyval": {"public": "0" * 64, "private": "unexpected"}}
        roster = self.write_json("unexpected-key-field.json", self.roster)
        self.assert_rejected(root, "invalid public key value fields", "root", roster, self.expiry["root"], root)
