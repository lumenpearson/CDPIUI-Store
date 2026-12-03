from datetime import datetime, timezone
import functools
import hashlib
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest

try:
    from tuf.api.exceptions import (
        BadVersionNumberError, ExpiredMetadataError, LengthOrHashMismatchError,
        UnsignedMetadataError,
    )
    from tuf.api.metadata import Metadata
    from tuf.ngclient import Updater
    from securesystemslib.signer import CryptoSigner
except ModuleNotFoundError as error:
    if error.name != "tuf":
        raise
    raise unittest.SkipTest("Install requirements-tuf.txt to run the TUF reference-client tests") from error


SCRIPT = Path(__file__).resolve().parents[1] / "build_tuf_test_release.py"
CATALOG = b'{\n  "schemaVersion": 2, "channel": "test", "packages": [], "collections": []\n}\n'
TARGET = "catalog-v2.json"


class QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, format, *args):
        pass


class TufTestReleaseTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.workspace = Path(temp.name)
        self.catalog = self.workspace / "catalog-source.json"
        self.catalog.write_bytes(CATALOG)
        self.output = self.workspace / "test-release"
        self.client = self.workspace / "client"
        self.client.mkdir()

    def publish(self, output=None):
        return subprocess.run(
            [sys.executable, "-B", str(SCRIPT), str(self.catalog), str(output or self.output)],
            text=True, capture_output=True, check=False,
        )

    def serve(self, output):
        handler = functools.partial(QuietHandler, directory=output)
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.addCleanup(server.server_close)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)
        return f"http://127.0.0.1:{server.server_port}"

    def updater(self, base, bootstrap):
        return Updater(
            str(self.client), f"{base}/metadata/", target_base_url=f"{base}/targets/",
            bootstrap=bootstrap,
        )

    def bootstrap(self):
        result = self.publish()
        self.assertEqual(result.returncode, 0, result.stderr)
        return self.updater(self.serve(self.output), (self.output / "trusted-root.json").read_bytes())

    def prepare_timestamp_fixture(self):
        result = self.publish()
        self.assertEqual(result.returncode, 0, result.stderr)
        root_path = self.output / "trusted-root.json"
        root = Metadata.from_file(root_path)
        # Replace these roles before bootstrapping any client. Keep all other signed metadata.
        root_signer = CryptoSigner.generate_ed25519()
        timestamp_signer = CryptoSigner.generate_ed25519()
        for role, signer in (("root", root_signer), ("timestamp", timestamp_signer)):
            root.signed.revoke_key(root.signed.roles[role].keyids[0], role)
            root.signed.add_key(signer.public_key, role)
        root.sign(root_signer)
        root_bytes = root.to_bytes()
        root_path.write_bytes(root_bytes)
        (self.output / "metadata" / "1.root.json").write_bytes(root_bytes)
        return root_bytes, timestamp_signer, self.output / "metadata" / "timestamp.json"

    def test_reference_updater_downloads_exact_input_bytes(self):
        updater = self.bootstrap()
        target = updater.get_targetinfo(TARGET)
        self.assertIsNotNone(target)
        downloaded = self.workspace / "downloaded.json"
        updater.download_target(target, str(downloaded))
        self.assertEqual(downloaded.read_bytes(), CATALOG)

        root = Metadata.from_file(self.output / "trusted-root.json").signed
        self.assertIs(root.unrecognized_fields["cdpiuiTestOnly"], True)
        self.assertTrue(root.consistent_snapshot)
        self.assertEqual(
            {name: role.threshold for name, role in root.roles.items()},
            dict.fromkeys(("root", "targets", "snapshot", "timestamp"), 1),
        )
        self.assertEqual(len(root.keys), 4)
        self.assertEqual(len({role.keyids[0] for role in root.roles.values()}), 4)
        self.assertEqual({key.scheme for key in root.keys.values()}, {"ed25519"})
        self.assertEqual(
            {path.relative_to(self.output).as_posix() for path in self.output.rglob("*") if path.is_file()},
            {
                "metadata/1.root.json", "metadata/1.targets.json",
                "metadata/1.snapshot.json", "metadata/timestamp.json",
                f"targets/{hashlib.sha256(CATALOG).hexdigest()}.{TARGET}",
                "trusted-root.json",
            },
        )

    def test_reference_updater_rejects_modified_target_bytes(self):
        updater = self.bootstrap()
        target = updater.get_targetinfo(TARGET)
        self.assertIsNotNone(target)
        target_hash = hashlib.sha256(CATALOG).hexdigest()
        tampered = CATALOG.replace(b'"schemaVersion": 2', b'"schemaVersion": 3')
        (self.output / "targets" / f"{target_hash}.{TARGET}").write_bytes(tampered)
        downloaded = self.workspace / "rejected.json"

        with self.assertRaises(LengthOrHashMismatchError):
            updater.download_target(target, str(downloaded))

        self.assertFalse(downloaded.exists())

    def test_reference_updater_rejects_an_unrelated_test_identity(self):
        unrelated_output = self.workspace / "unrelated-release"
        for output in (self.output, unrelated_output):
            result = self.publish(output)
            self.assertEqual(result.returncode, 0, result.stderr)
        root_bytes = (self.output / "trusted-root.json").read_bytes()
        unrelated_root_bytes = (unrelated_output / "trusted-root.json").read_bytes()
        self.assertNotEqual(root_bytes, unrelated_root_bytes)

        updater = self.updater(self.serve(unrelated_output), root_bytes)
        with self.assertRaises(UnsignedMetadataError):
            updater.refresh()

        self.assertFalse((self.client / "timestamp.json").exists())

    def test_reference_updater_rejects_expired_timestamp(self):
        root, signer, path = self.prepare_timestamp_fixture()
        timestamp = Metadata.from_file(path)
        timestamp.signed.expires = datetime(2000, 1, 1, tzinfo=timezone.utc)
        timestamp.sign(signer)
        timestamp.to_file(path)

        updater = self.updater(self.serve(self.output), root)
        with self.assertRaisesRegex(ExpiredMetadataError, "timestamp"):
            updater.refresh()

        self.assertFalse((self.client / "timestamp.json").exists())

    def test_reference_updater_rejects_replayed_older_timestamp(self):
        root, signer, path = self.prepare_timestamp_fixture()
        timestamp = Metadata.from_file(path)
        timestamp.sign(signer)
        earlier_bytes = timestamp.to_bytes()
        base = self.serve(self.output)
        path.write_bytes(earlier_bytes)
        self.updater(base, root).refresh()

        timestamp.signed.version = 2
        timestamp.sign(signer)
        newer_bytes = timestamp.to_bytes()
        path.write_bytes(newer_bytes)
        self.updater(base, bootstrap=None).refresh()
        cached_path = self.client / "timestamp.json"
        self.assertEqual(cached_path.read_bytes(), newer_bytes)

        path.write_bytes(earlier_bytes)
        with self.assertRaisesRegex(BadVersionNumberError, "timestamp version 1 must be >= 2"):
            self.updater(base, bootstrap=None).refresh()
        self.assertEqual(cached_path.read_bytes(), newer_bytes)

    def test_cli_rejects_inputs_outside_version_two_test_channel(self):
        cases = {
            "stable": CATALOG.replace(b'"test"', b'"stable"'),
            "unknown": CATALOG.replace(b'"test"', b'"other"'),
            "v1": CATALOG.replace(b'"schemaVersion": 2', b'"schemaVersion": 1'),
            "fraction": CATALOG.replace(b'"schemaVersion": 2', b'"schemaVersion": 2.0'),
            "duplicate-channel": CATALOG.replace(b'"test"', b'"stable", "channel": "test"'),
            "invalid": b'{',
        }
        for name, catalog in cases.items():
            with self.subTest(name=name):
                self.catalog.write_bytes(catalog)
                output = self.workspace / name
                result = self.publish(output)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(output.exists())

    def test_cli_refuses_existing_output_directory(self):
        self.output.mkdir()
        marker = self.output / "keep.txt"
        marker.write_text("existing", encoding="utf-8")

        result = self.publish()

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("already exists", result.stderr)
        self.assertEqual(list(self.output.iterdir()), [marker])
