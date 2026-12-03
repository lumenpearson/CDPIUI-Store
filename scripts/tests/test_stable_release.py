from contextlib import ExitStack
from functools import partial
from hashlib import sha256
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import shutil
import sys
import tempfile
from threading import Thread
import unittest

try:
    from tuf.api.exceptions import DownloadHTTPError, LengthOrHashMismatchError
except ModuleNotFoundError as error:
    if error.name != "tuf":
        raise
    raise unittest.SkipTest("Install requirements-tuf.txt to run stable release verification") from error

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from build_stable_rehearsal import build_stable_rehearsal
from verify_store_release import validate_root, verify_release


CATALOG = b'{"schemaVersion":2,"channel":"stable","packages":[{"id":"CSBIHA024"}],"collections":[]}\n'


class QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, *_):
        pass


class StableReleaseTests(unittest.TestCase):
    def setUp(self):
        self.resources = ExitStack()
        self.addCleanup(self.resources.close)
        self.work = Path(self.resources.enter_context(tempfile.TemporaryDirectory()))
        source = self.work / "source.json"
        source.write_bytes(CATALOG)
        fixture = self.work / "fixture"
        build_stable_rehearsal(source, fixture)
        self.trust = (fixture / "trusted-root.json").read_bytes()
        self.trust_digest = sha256(self.trust).hexdigest()
        primary = self.serve(fixture)
        self.mirror_dir = self.work / "mirror"
        shutil.copytree(fixture, self.mirror_dir)
        mirror = self.serve(self.mirror_dir)
        self.origins = (primary + "/v2/", mirror + "/v2/")
        self.previous = (primary + "/v1/", mirror + "/v1/")

    def serve(self, folder):
        handler = partial(QuietHandler, directory=folder)
        server = self.resources.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), handler))
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
        thread.start()
        self.resources.callback(thread.join)
        self.resources.callback(server.shutdown)
        return f"http://127.0.0.1:{server.server_port}"

    def verify(self, rehearsal=True, origins=None):
        return verify_release(CATALOG, self.trust, self.trust_digest, origins or self.origins,
                              (1, 2, 2, 2), rehearsal=rehearsal, previous=self.previous)

    def test_exact_stable_bytes_on_both_origins_with_clean_and_prior_caches(self):
        receipt = self.verify()
        self.assertEqual(receipt["catalogSha256"], sha256(CATALOG).hexdigest())
        self.assertEqual(receipt["roles"]["root"]["version"], 1)
        self.assertEqual(receipt["roles"]["timestamp"]["version"], 2)

    def test_disposable_root_is_refused_in_production_mode(self):
        with self.assertRaisesRegex(ValueError, "refuses test-only roots"):
            self.verify(rehearsal=False)

    def test_wrong_bootstrap_fingerprint_is_refused(self):
        self.trust_digest = "0" * 64
        with self.assertRaisesRegex(ValueError, "independent pin"):
            self.verify()

    def test_public_bootstrap_version_must_exist_on_both_origins(self):
        (self.mirror_dir / "v2" / "metadata" / "1.root.json").unlink()
        with self.assertRaises(DownloadHTTPError):
            self.verify()

    def test_numbered_public_root_must_match_the_pin_byte_for_byte(self):
        path = self.mirror_dir / "v2" / "metadata" / "1.root.json"
        data = path.read_bytes()
        path.write_bytes(b" " + data[:-1])
        with self.assertRaisesRegex(ValueError, "independently pinned root"):
            self.verify()

    def test_root_rejects_noncanonical_key_encoding(self):
        marker = b'"public":"'
        offset = self.trust.index(marker) + len(marker)
        encoded = self.trust[offset:offset + 64]
        data = self.trust[:offset] + encoded.upper() + self.trust[offset + 64:]
        with self.assertRaisesRegex(ValueError, "canonical Ed25519"):
            validate_root(data, rehearsal=True)

    def test_altered_mirror_target_is_refused(self):
        path = self.mirror_dir / "v2" / "targets" / f"{sha256(CATALOG).hexdigest()}.catalog-v2.json"
        path.write_bytes(CATALOG.replace(b"CSBIHA024", b"CSBIHA025"))
        with self.assertRaises(LengthOrHashMismatchError):
            self.verify()

    def test_origins_must_serve_identical_signed_metadata_bytes(self):
        path = self.mirror_dir / "v2" / "metadata" / "timestamp.json"
        path.write_bytes(path.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "different signed metadata bytes"):
            self.verify()

    def test_valid_but_older_mirror_release_is_refused(self):
        with self.assertRaisesRegex(ValueError, "expected release ledger"):
            self.verify(origins=(self.origins[0], self.previous[1]))


if __name__ == "__main__":
    unittest.main()
