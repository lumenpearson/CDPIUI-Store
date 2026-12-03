from contextlib import ExitStack
import datetime
from functools import partial
from hashlib import sha256
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import sys
import tempfile
from threading import Thread
import unittest
from unittest.mock import patch

try:
    from tuf.api.exceptions import BadVersionNumberError, ExpiredMetadataError
    from tuf.api.metadata import Metadata
    from tuf.ngclient import Updater
except ModuleNotFoundError as error:
    if error.name != "tuf":
        raise
    raise unittest.SkipTest("Install requirements-tuf.txt to run the Store renewal rehearsal") from error

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from build_stable_rehearsal import build_stable_rehearsal
from build_tuf_test_release import TARGET_NAME, TEST_ONLY_FIELD
from verify_store_release import validate_root


INITIAL_CATALOG = b'{"schemaVersion":2,"channel":"stable","packages":[{"id":"PILOT1"}],"collections":[]}\n'
NEXT_CATALOG = b'{"schemaVersion":2,"channel":"stable","packages":[{"id":"PILOT1","name":"Updated"}],"collections":[]}\n'
ROLES = ("root", "targets", "snapshot", "timestamp")
TIMESTAMP = "metadata/timestamp.json"


class QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, *_):
        pass


class StoreReleaseRenewalTests(unittest.TestCase):
    def setUp(self):
        self.resources = ExitStack()
        self.addCleanup(self.resources.close)
        self.work = Path(self.resources.enter_context(tempfile.TemporaryDirectory()))
        initial = self.work / "initial.json"
        initial.write_bytes(INITIAL_CATALOG)
        later = self.work / "later.json"
        later.write_bytes(NEXT_CATALOG)
        self.fixture = self.work / "fixture"
        build_stable_rehearsal(initial, self.fixture, next_catalog_path=later)
        self.root = (self.fixture / "trusted-root.json").read_bytes()

    def files_in(self, view):
        directory = self.fixture / view
        return {file.relative_to(directory).as_posix(): file.read_bytes() for file in directory.rglob("*") if file.is_file()}

    def serve(self):
        handler = partial(QuietHandler, directory=self.fixture)
        server = self.resources.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), handler))
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
        thread.start()
        self.resources.callback(thread.join)
        self.resources.callback(server.shutdown)
        return f"http://127.0.0.1:{server.server_port}"

    def test_only_timestamp_changes_during_cutover_and_renewal(self):
        initial = self.files_in("v1")
        staged = self.files_in("v2-staged")
        later = self.files_in("v2")
        renewed = self.files_in("v2-refreshed")
        self.assertIs(Metadata.from_bytes(self.root).signed.unrecognized_fields[TEST_ONLY_FIELD], True)
        with self.assertRaisesRegex(ValueError, "refuses test-only roots"):
            validate_root(self.root, rehearsal=False)
        for view in (initial, staged, later, renewed):
            self.assertEqual(view["metadata/1.root.json"], self.root)

        self.assertEqual(staged[TIMESTAMP], initial[TIMESTAMP])
        for name, old_bytes in initial.items():
            if name != TIMESTAMP:
                self.assertEqual(staged[name], old_bytes, name)
                self.assertEqual(later[name], old_bytes, name)
        next_target = f"targets/{sha256(NEXT_CATALOG).hexdigest()}.{TARGET_NAME}"
        self.assertEqual(staged[next_target], NEXT_CATALOG)
        self.assertEqual(later[next_target], NEXT_CATALOG)

        for left, right in ((staged, later), (later, renewed)):
            self.assertEqual(left.keys(), right.keys())
            self.assertEqual({name for name in left if left[name] != right[name]}, {TIMESTAMP})

        previous_timestamp = Metadata.from_bytes(later[TIMESTAMP]).signed
        renewed_timestamp = Metadata.from_bytes(renewed[TIMESTAMP]).signed
        self.assertEqual((previous_timestamp.version, renewed_timestamp.version), (2, 3))
        self.assertEqual(previous_timestamp.snapshot_meta, renewed_timestamp.snapshot_meta)
        self.assertGreater(renewed_timestamp.expires, previous_timestamp.expires)
        self.assertLessEqual(renewed_timestamp.expires, Metadata.from_bytes(later["metadata/2.snapshot.json"]).signed.expires)

    def test_equal_catalog_bytes_are_refused_before_output_creation(self):
        duplicate = self.work / "duplicate.json"
        duplicate.write_bytes(INITIAL_CATALOG)
        output = self.work / "rejected"
        with self.assertRaisesRegex(ValueError, "must change the signed target bytes"):
            build_stable_rehearsal(self.work / "initial.json", output, next_catalog_path=duplicate)
        self.assertFalse(output.exists())

    def refresh(self, base, view, cache, bootstrap=None):
        updater = Updater(
            str(cache), f"{base}/{view}/metadata/", target_base_url=f"{base}/{view}/targets/", bootstrap=bootstrap,
        )
        updater.refresh()
        return updater

    def assert_catalog(self, updater, expected, output):
        target = updater.get_targetinfo(TARGET_NAME)
        self.assertIsNotNone(target)
        self.assertEqual(target.length, len(expected))
        self.assertEqual(target.hashes, {"sha256": sha256(expected).hexdigest()})
        updater.download_target(target, str(output))
        self.assertEqual(output.read_bytes(), expected)

    def assert_checkpoint(self, cache, view, expected_versions):
        for role, version in zip(ROLES, expected_versions):
            with self.subTest(view=view, role=role):
                trusted = (cache / f"{role}.json").read_bytes()
                served_name = "timestamp.json" if role == "timestamp" else f"{version}.{role}.json"
                self.assertEqual(trusted, (self.fixture / view / "metadata" / served_name).read_bytes())
                metadata = Metadata.from_bytes(trusted).signed
                self.assertEqual(metadata.version, version)
                self.assertFalse(metadata.is_expired())

    def test_reference_updater_preserves_trust_after_replay(self):
        base = self.serve()
        clean = self.work / "clean"
        clean.mkdir()
        staged = self.refresh(base, "v2-staged", clean, self.root)
        self.assert_catalog(staged, INITIAL_CATALOG, self.work / "clean-staged.json")
        self.assert_checkpoint(clean, "v2-staged", (1, 1, 1, 1))

        warm = self.work / "warm"
        warm.mkdir()
        for index, (view, expected, versions) in enumerate((
            ("v1", INITIAL_CATALOG, (1, 1, 1, 1)),
            ("v2-staged", INITIAL_CATALOG, (1, 1, 1, 1)),
            ("v2", NEXT_CATALOG, (1, 2, 2, 2)),
            ("v2-refreshed", NEXT_CATALOG, (1, 2, 2, 3)),
        )):
            updater = self.refresh(base, view, warm, self.root if index == 0 else None)
            self.assert_catalog(updater, expected, self.work / f"verified-{view}.json")
            self.assert_checkpoint(warm, view, versions)

        for older_view in ("v2", "v2-staged", "v1"):
            with self.subTest(older_view=older_view):
                with self.assertRaises(BadVersionNumberError):
                    self.refresh(base, older_view, warm)
                self.assert_checkpoint(warm, "v2-refreshed", (1, 2, 2, 3))
                self.assertEqual((self.work / "verified-v2-refreshed.json").read_bytes(), NEXT_CATALOG)

    def test_refreshed_timestamp_still_works_after_previous_expiry(self):
        base = self.serve()
        cache = self.work / "expiring"
        cache.mkdir()
        self.refresh(base, "v2", cache, self.root)
        prior = Metadata.from_file(self.fixture / "v2" / TIMESTAMP).signed
        checked_at = prior.expires + datetime.timedelta(seconds=1)

        # The reference updater has no public clock option. Freeze its clock only.
        with patch("tuf.ngclient._internal.trusted_metadata_set.datetime", wraps=datetime) as clock:
            clock.datetime.now.return_value = checked_at
            with self.assertRaises(ExpiredMetadataError):
                self.refresh(base, "v2", cache)
            updater = self.refresh(base, "v2-refreshed", cache)
            self.assert_catalog(updater, NEXT_CATALOG, self.work / "verified-after-expiry.json")

        self.assert_checkpoint(cache, "v2-refreshed", (1, 2, 2, 3))
