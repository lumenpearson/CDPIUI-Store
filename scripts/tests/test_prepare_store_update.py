from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
from functools import partial
from hashlib import sha256
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from threading import Thread
from types import SimpleNamespace
import unittest

try:
    from securesystemslib.signer import CryptoSigner
    from tuf.api.metadata import MetaFile, Metadata, Root, Snapshot, TargetFile, Targets, Timestamp
except ModuleNotFoundError as error:
    if error.name not in {"securesystemslib", "tuf"}:
        raise
    raise unittest.SkipTest("Install requirements-tuf.txt to run the Store update coordinator tests") from error

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from build_tuf_test_release import HASH_ALGORITHMS, TARGET_NAME
from prepare_store_first_release import UTC_FORMAT, combine as combine_first_release
from prepare_store_update import combine, prepare_payload, read_checkpoint
from verify_store_release import ROLE_POLICY, verify_release


SCRIPT = Path(__file__).resolve().parents[1] / "prepare_store_update.py"
PREVIOUS_CATALOG = b'{"schemaVersion":2,"channel":"stable","packages":[{"id":"PILOT1"}],"collections":[]}\n'
NEXT_CATALOG = PREVIOUS_CATALOG.replace(b'"PILOT1"', b'"PILOT2"')


class QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, *_):
        pass


class PrepareStoreUpdateTests(unittest.TestCase):
    def setUp(self):
        self.resources = ExitStack()
        self.addCleanup(self.resources.close)
        self.work = Path(self.resources.enter_context(tempfile.TemporaryDirectory()))
        self.now = datetime.now(timezone.utc).replace(microsecond=0)
        self.signers = {
            role: [CryptoSigner.generate_ed25519() for _ in range(count)]
            for role, (count, _) in ROLE_POLICY.items()
        }
        self.root = self.work / "1.root.json"
        root = Root(version=1, expires=self.expiry(90), consistent_snapshot=True)
        for role, (_, threshold) in ROLE_POLICY.items():
            root.roles[role].threshold = threshold
            for signer in self.signers[role]:
                root.add_key(signer.public_key, role)
        self.write_signed(self.root, root)
        self.previous = self.make_checkpoint(self.work / "previous", (3, 4, 5), (30, 20, 1))
        self.catalog = self.work / "new-catalog.json"
        self.catalog.write_bytes(NEXT_CATALOG)

    def expiry(self, days):
        return self.now + timedelta(days=days)

    def write_signed(self, path, payload):
        metadata = Metadata(payload)
        role = payload.type
        for signer in self.signers[role][:ROLE_POLICY[role][1]]:
            metadata.sign(signer, append=True)
        metadata.to_file(path)

    def make_checkpoint(self, folder, versions, days):
        folder.mkdir()
        target_version, snapshot_version, timestamp_version = versions
        targets_path, snapshot_path, timestamp_path = (
            folder / f"{target_version}.targets.json", folder / f"{snapshot_version}.snapshot.json", folder / "timestamp.json",
        )
        target = TargetFile.from_data(TARGET_NAME, PREVIOUS_CATALOG, HASH_ALGORITHMS)
        self.write_signed(targets_path, Targets(version=target_version, expires=self.expiry(days[0]), targets={TARGET_NAME: target}))
        target_link = MetaFile.from_data(target_version, targets_path.read_bytes(), HASH_ALGORITHMS)
        self.write_signed(snapshot_path, Snapshot(version=snapshot_version, expires=self.expiry(days[1]), meta={"targets.json": target_link}))
        snapshot_link = MetaFile.from_data(snapshot_version, snapshot_path.read_bytes(), HASH_ALGORITHMS)
        self.write_signed(timestamp_path, Timestamp(version=timestamp_version, expires=self.expiry(days[2]), snapshot_meta=snapshot_link))
        return SimpleNamespace(
            root=self.root, root_sha256=sha256(self.root.read_bytes()).hexdigest(),
            previous_targets=targets_path, previous_snapshot=snapshot_path, previous_timestamp=timestamp_path,
            previous_timestamp_sha256=sha256(timestamp_path.read_bytes()).hexdigest(),
        )

    def run_success(self, checkpoint, *arguments):
        flags = [value for name, argument in vars(checkpoint).items() for value in ("--" + name.replace("_", "-"), str(argument))]
        result = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), *map(str, arguments), *flags],
            capture_output=True, text=True, encoding="utf-8", check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def fragments(self, unsigned):
        metadata = Metadata.from_file(unsigned)
        role = metadata.signed.type
        fragments = []
        for index, signer in enumerate(self.signers[role][:ROLE_POLICY[role][1]]):
            path = unsigned.with_suffix(f".{index}.signature")
            signature = signer.sign(metadata.signed_bytes)
            path.write_text(json.dumps(signature.to_dict()), encoding="utf-8")
            fragments.append(path)
        return fragments

    def prepare_and_combine(self, checkpoint, role, child, version, days, output, *options):
        unsigned = self.work / f"{role}-{version}.unsigned.json"
        self.run_success(checkpoint, role, child, version, self.expiry(days).strftime(UTC_FORMAT), unsigned, *options)
        self.run_success(checkpoint, "combine", unsigned, child, output, *self.fragments(unsigned), *options)

    def write_view(self, directory, checkpoint, catalog):
        metadata, targets = directory / "metadata", directory / "targets"
        metadata.mkdir(parents=True)
        targets.mkdir()
        for path in (checkpoint.root, checkpoint.previous_targets, checkpoint.previous_snapshot, checkpoint.previous_timestamp):
            shutil.copyfile(path, metadata / path.name)
        (targets / f"{sha256(catalog).hexdigest()}.{TARGET_NAME}").write_bytes(catalog)

    def serve(self, folder):
        handler = partial(QuietHandler, directory=folder)
        server = self.resources.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), handler))
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
        thread.start()
        self.resources.callback(thread.join)
        self.resources.callback(server.shutdown)
        return f"http://127.0.0.1:{server.server_port}"

    def test_changed_release_and_timestamp_only_renewal(self):
        targets, snapshot = self.work / "4.targets.json", self.work / "5.snapshot.json"
        later = self.work / "later"
        later.mkdir()
        timestamp = later / "timestamp.json"
        self.prepare_and_combine(self.previous, "targets", self.catalog, 4, 25, targets)
        self.prepare_and_combine(self.previous, "snapshot", targets, 5, 15, snapshot)
        self.prepare_and_combine(self.previous, "timestamp", snapshot, 6, 2, timestamp, "--targets", targets)
        current = SimpleNamespace(
            root=self.root, root_sha256=self.previous.root_sha256, previous_targets=targets,
            previous_snapshot=snapshot, previous_timestamp=timestamp,
            previous_timestamp_sha256=sha256(timestamp.read_bytes()).hexdigest(),
        )
        renewal = self.work / "renewal"
        renewal.mkdir()
        refreshed = renewal / "timestamp.json"
        self.prepare_and_combine(current, "timestamp", snapshot, 7, 3, refreshed, "--renew")
        renewed = SimpleNamespace(**{**vars(current), "previous_timestamp": refreshed})

        primary = self.work / "primary"
        self.write_view(primary / "old", self.previous, PREVIOUS_CATALOG)
        self.write_view(primary / "new", current, NEXT_CATALOG)
        self.write_view(primary / "renewed", renewed, NEXT_CATALOG)
        mirror = self.work / "mirror"
        shutil.copytree(primary, mirror)
        origins = (self.serve(primary), self.serve(mirror))
        root_bytes = self.root.read_bytes()
        pin = self.previous.root_sha256
        later_receipt = verify_release(
            NEXT_CATALOG, root_bytes, pin, [base + "/new/" for base in origins], (1, 4, 5, 6),
            previous=[base + "/old/" for base in origins],
        )
        renewal_receipt = verify_release(
            NEXT_CATALOG, root_bytes, pin, [base + "/renewed/" for base in origins], (1, 4, 5, 7),
            previous=[base + "/new/" for base in origins],
        )
        for role in ("root", "targets", "snapshot"):
            self.assertEqual(later_receipt["roles"][role], renewal_receipt["roles"][role])
        self.assertEqual(later_receipt["catalogSha256"], renewal_receipt["catalogSha256"])
        self.assertEqual(later_receipt["catalogSize"], renewal_receipt["catalogSize"])
        self.assertEqual(Metadata.from_file(timestamp).signed.snapshot_meta, Metadata.from_file(refreshed).signed.snapshot_meta)

    def test_checkpoint_pins_and_exact_predecessor_bytes_are_required(self):
        for name, expected in (("root_sha256", "root SHA-256"), ("previous_timestamp_sha256", "previous timestamp SHA-256")):
            with self.subTest(pin=name), self.assertRaisesRegex(ValueError, expected):
                read_checkpoint(SimpleNamespace(**{**vars(self.previous), name: "0" * 64}))
        for role in ("snapshot", "targets"):
            field = f"previous_{role}"
            modified = self.work / f"different-{role}.json"
            modified.write_bytes(getattr(self.previous, field).read_bytes() + b"\n")
            with self.subTest(role=role), self.assertRaisesRegex(ValueError, f"exact {role} version, length and SHA-256"):
                read_checkpoint(SimpleNamespace(**{**vars(self.previous), field: modified}))

    def test_refuses_stale_versions_and_renewal_over_changed_or_expired_metadata(self):
        checkpoint = read_checkpoint(self.previous)
        with self.assertRaisesRegex(ValueError, "must exceed the authenticated previous version"):
            prepare_payload(checkpoint, "targets", self.catalog, 3, self.expiry(5))
        with self.assertRaisesRegex(ValueError, "must extend the previous timestamp expiry"):
            prepare_payload(checkpoint, "timestamp", self.previous.previous_snapshot, 6, self.expiry(1), renew=True)
        with self.assertRaisesRegex(ValueError, "root rotation is outside"):
            prepare_payload(checkpoint, "root", self.root, 2, self.expiry(5))

        different = self.work / "changed-snapshot.json"
        different.write_bytes(self.previous.previous_snapshot.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "exact authenticated previous snapshot"):
            prepare_payload(checkpoint, "timestamp", different, 6, self.expiry(5), renew=True)

        expired = self.make_checkpoint(self.work / "expired", (3, 4, 5), (-1, -2, -3))
        historical = read_checkpoint(expired)
        self.assertEqual(prepare_payload(historical, "targets", self.catalog, 4, self.expiry(5)).version, 4)
        with self.assertRaisesRegex(ValueError, "expiry must be in the future"):
            prepare_payload(historical, "timestamp", expired.previous_snapshot, 6, self.expiry(5), renew=True)

    def test_expired_non_root_chain_can_be_renewed_with_the_same_catalog(self):
        expired = self.make_checkpoint(self.work / "expired", (3, 4, 5), (-1, -2, -3))
        checkpoint = read_checkpoint(expired)
        same_catalog = self.work / "retained-catalog.json"
        same_catalog.write_bytes(PREVIOUS_CATALOG)
        targets, snapshot = self.work / "4.targets.json", self.work / "5.snapshot.json"
        current_targets = prepare_payload(checkpoint, "targets", same_catalog, 4, self.expiry(25))
        self.assertEqual(current_targets.targets[TARGET_NAME], checkpoint.targets.targets[TARGET_NAME])
        self.write_signed(targets, current_targets)
        current_snapshot = prepare_payload(checkpoint, "snapshot", targets, 5, self.expiry(15))
        self.write_signed(snapshot, current_snapshot)
        current_timestamp = prepare_payload(checkpoint, "timestamp", snapshot, 6, self.expiry(3), targets_path=targets)
        self.assertEqual(current_timestamp.snapshot_meta.version, 5)
        self.assertEqual(current_timestamp.expires, self.expiry(3))

    def test_combine_checks_the_child_before_writing_output(self):
        checkpoint = read_checkpoint(self.previous)
        unsigned = self.work / "unsigned.json"
        Metadata(prepare_payload(checkpoint, "targets", self.catalog, 4, self.expiry(5))).to_file(unsigned)
        wrong_catalog = self.work / "different-catalog.json"
        wrong_catalog.write_bytes(NEXT_CATALOG.replace(b"PILOT2", b"PILOT3"))
        output = self.work / "combined.json"
        with self.assertRaisesRegex(ValueError, "differs from the exact authenticated release inputs"):
            combine(checkpoint, unsigned, wrong_catalog, output, self.fragments(unsigned))
        self.assertFalse(output.exists())
        with self.assertRaisesRegex(ValueError, "only metadata version 1 is supported"):
            combine_first_release(self.root, unsigned, output, self.fragments(unsigned))
        self.assertFalse(output.exists())
