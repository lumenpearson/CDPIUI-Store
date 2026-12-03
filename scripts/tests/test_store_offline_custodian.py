from contextlib import redirect_stderr
from datetime import datetime, timedelta, timezone
from getpass import GetPassWarning
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch
import warnings

try:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from securesystemslib.signer import SSlibKey, Signature
    from tuf.api.metadata import MetaFile, Metadata, Root, Snapshot, Targets, Timestamp
except ModuleNotFoundError as error:
    if error.name not in {"cryptography", "securesystemslib", "tuf"}:
        raise
    raise unittest.SkipTest("Install requirements-tuf.txt to run the offline custodian tests") from error

from scripts import store_offline_custodian as custodian


PASSPHRASE = "disposable test passphrase"


class OfflineCustodianTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.private_path = self.root / "custodian.pem"
        self.public_path = self.root / "custodian.json"
        self.metadata_path = self.root / "metadata.json"
        self.signature_path = self.root / "signature.json"
        self.expiry = datetime.now(timezone.utc) + timedelta(days=1)

    def generate(self):
        with patch.object(custodian, "getpass", side_effect=[PASSPHRASE, PASSPHRASE]) as prompt:
            self.assertEqual(custodian.main(["keygen", str(self.private_path), str(self.public_path)]), 0)
        self.assertEqual(prompt.call_count, 2)

    def sign_args(self, role, digest, *, version=None):
        args = [
            "sign", str(self.metadata_path), str(self.private_path), str(self.signature_path),
            "--role", role, "--sha256", digest,
        ]
        if version is not None:
            args += ["--version", str(version)]
        return args

    def write_metadata(self, signed):
        raw = Metadata(signed).to_bytes()
        self.metadata_path.write_bytes(raw + b"\n")
        return hashlib.sha256(raw + b"\n").hexdigest()

    def rejected(self, args):
        error = io.StringIO()
        with redirect_stderr(error), self.assertRaises(SystemExit) as exit_reason:
            custodian.main(args)
        self.assertEqual(exit_reason.exception.code, 1)
        return error.getvalue()

    def test_keygen_writes_encrypted_pkcs8_and_public_tuf_key(self):
        self.generate()
        protected = self.private_path.read_bytes()
        self.assertTrue(protected.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"))
        with self.assertRaises(TypeError):
            serialization.load_pem_private_key(protected, password=None)
        private_key = serialization.load_pem_private_key(protected, password=PASSPHRASE.encode())
        self.assertIsInstance(private_key, Ed25519PrivateKey)
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(self.private_path.stat().st_mode), 0o600)

        official_key = SSlibKey.from_crypto(private_key.public_key())
        self.assertEqual(json.loads(self.public_path.read_bytes()), {"keyid": official_key.keyid, **official_key.to_dict()})

    def test_keygen_refuses_empty_or_unconfirmed_passphrase(self):
        for responses in (("", ""), (PASSPHRASE, "different")):
            with self.subTest(responses=responses), patch.object(custodian, "getpass", side_effect=responses):
                self.rejected(["keygen", str(self.private_path), str(self.public_path)])
                self.assertFalse(self.private_path.exists())
                self.assertFalse(self.public_path.exists())

    def test_keygen_refuses_echoing_input_fallback(self):
        def terminal_unavailable(_prompt):
            warnings.warn("hidden input unavailable", GetPassWarning)
            self.fail("getpass would continue by reading with echo enabled")

        with patch.object(custodian, "getpass", side_effect=terminal_unavailable):
            error = self.rejected(["keygen", str(self.private_path), str(self.public_path)])
        self.assertIn("terminal with hidden input is required", error)
        self.assertFalse(self.private_path.exists())
        self.assertFalse(self.public_path.exists())

    def test_keygen_refuses_private_key_beneath_git_ancestor(self):
        (self.root / ".git").write_text("gitdir: synthetic", encoding="utf-8")
        custody = self.root / "nested"
        custody.mkdir()
        private = custody / "custodian.pem"
        with patch.object(custodian, "getpass") as prompt:
            self.rejected(["keygen", str(private), str(self.public_path)])
        prompt.assert_not_called()
        self.assertFalse(private.exists())
        self.assertFalse(self.public_path.exists())

    def test_keygen_preserves_either_existing_output(self):
        for path in (self.private_path, self.public_path):
            with self.subTest(existing=path.name):
                path.write_bytes(b"existing")
                with patch.object(custodian, "getpass") as prompt:
                    self.rejected(["keygen", str(self.private_path), str(self.public_path)])
                prompt.assert_not_called()
                self.assertEqual(path.read_bytes(), b"existing")
                other = self.public_path if path == self.private_path else self.private_path
                self.assertFalse(other.exists())
                path.unlink()

    def test_keygen_preserves_public_file_created_while_prompting(self):
        def prompts():
            yield PASSPHRASE
            self.public_path.write_bytes(b"another process owns this output")
            yield PASSPHRASE

        with patch.object(custodian, "getpass", side_effect=prompts()):
            self.rejected(["keygen", str(self.private_path), str(self.public_path)])
        self.assertFalse(self.private_path.exists())
        self.assertEqual(self.public_path.read_bytes(), b"another process owns this output")

    def test_signing_returns_verifiable_detached_signatures_for_each_role(self):
        self.generate()
        key_record = json.loads(self.public_path.read_bytes())
        public = SSlibKey.from_dict(key_record.pop("keyid"), key_record)
        root = Root(version=1, expires=self.expiry)
        root.add_key(public, "root")
        fixtures = (
            root, Targets(version=1, expires=self.expiry), Snapshot(version=1, expires=self.expiry),
            Timestamp(version=1, expires=self.expiry, snapshot_meta=MetaFile(1)),
        )
        for signed in fixtures:
            with self.subTest(role=signed.type):
                digest = self.write_metadata(signed)
                raw = self.metadata_path.read_bytes()
                with patch.object(custodian, "getpass", return_value=PASSPHRASE) as prompt:
                    self.assertEqual(custodian.main(self.sign_args(signed.type, digest)), 0)
                prompt.assert_called_once()
                signature = json.loads(self.signature_path.read_bytes())
                self.assertEqual(set(signature), {"keyid", "sig"})
                public.verify_signature(Signature.from_dict(signature), Metadata.from_bytes(raw).signed_bytes)
                self.assertEqual(self.metadata_path.read_bytes(), raw)
                self.signature_path.unlink()

    def test_explicit_higher_versions_sign_each_non_root_role(self):
        self.generate()
        key_record = json.loads(self.public_path.read_bytes())
        public = SSlibKey.from_dict(key_record.pop("keyid"), key_record)
        fixtures = (
            Targets(version=3, expires=self.expiry), Snapshot(version=4, expires=self.expiry),
            Timestamp(version=5, expires=self.expiry, snapshot_meta=MetaFile(4)),
        )
        for signed in fixtures:
            with self.subTest(role=signed.type):
                digest = self.write_metadata(signed)
                raw = self.metadata_path.read_bytes()
                with patch.object(custodian, "getpass", return_value=PASSPHRASE) as prompt:
                    args = self.sign_args(signed.type, digest, version=signed.version)
                    self.assertEqual(custodian.main(args), 0)
                prompt.assert_called_once()
                signature = Signature.from_dict(json.loads(self.signature_path.read_bytes()))
                public.verify_signature(signature, Metadata.from_bytes(raw).signed_bytes)
                self.assertEqual(self.metadata_path.read_bytes(), raw)
                self.signature_path.unlink()

    def test_explicit_version_rejects_mismatch_or_nonpositive_version_before_prompting(self):
        digest = self.write_metadata(Targets(version=3, expires=self.expiry))
        for version in (2, 0, -1):
            with self.subTest(version=version), patch.object(custodian, "getpass") as prompt:
                error = self.rejected(self.sign_args("targets", digest, version=version))
                self.assertIn("version", error)
                prompt.assert_not_called()
                self.assertFalse(self.signature_path.exists())

    def test_root_rotation_is_refused_even_when_version_matches(self):
        self.generate()
        key_record = json.loads(self.public_path.read_bytes())
        public = SSlibKey.from_dict(key_record.pop("keyid"), key_record)
        root = Root(version=2, expires=self.expiry)
        root.add_key(public, "root")
        digest = self.write_metadata(root)
        with patch.object(custodian, "getpass") as prompt:
            error = self.rejected(self.sign_args("root", digest, version=2))
            self.assertIn("root signing requires version 1", error)
        prompt.assert_not_called()
        self.assertFalse(self.signature_path.exists())

    def test_higher_version_retains_digest_and_test_only_checks(self):
        digest = self.write_metadata(Snapshot(
            version=2, expires=self.expiry, unrecognized_fields={"cdpiuiTestOnly": True},
        ))
        for supplied_digest, message in (("0" * 64, "SHA-256 differs"), (digest, "test-only metadata")):
            with self.subTest(message=message), patch.object(custodian, "getpass") as prompt:
                error = self.rejected(self.sign_args("snapshot", supplied_digest, version=2))
                self.assertIn(message, error)
                prompt.assert_not_called()
                self.assertFalse(self.signature_path.exists())

    def test_rejects_bad_digest_wrong_role_noninitial_version_and_marked_test_root(self):
        cases = (
            (Targets(version=1, expires=self.expiry), "targets", "0" * 64),
            (Targets(version=1, expires=self.expiry), "snapshot", None),
            (Targets(version=2, expires=self.expiry), "targets", None),
            (Root(version=1, expires=self.expiry, unrecognized_fields={"cdpiuiTestOnly": True}), "root", None),
        )
        for signed, role, wrong_digest in cases:
            with self.subTest(role=role, metadata=signed.to_dict()):
                digest = self.write_metadata(signed)
                with patch.object(custodian, "getpass") as prompt:
                    self.rejected(self.sign_args(role, wrong_digest or digest))
                prompt.assert_not_called()
                self.assertFalse(self.signature_path.exists())

    def test_rejects_unencrypted_pem_and_wrong_passphrase(self):
        digest = self.write_metadata(Targets(version=1, expires=self.expiry))
        private = Ed25519PrivateKey.generate()
        for protection in (serialization.NoEncryption(), serialization.BestAvailableEncryption(b"other")):
            with self.subTest(protection=type(protection)):
                self.private_path.write_bytes(private.private_bytes(
                    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, protection,
                ))
                with patch.object(custodian, "getpass", return_value=PASSPHRASE):
                    self.rejected(self.sign_args("targets", digest))
                self.assertFalse(self.signature_path.exists())

    def test_signing_preserves_existing_signature(self):
        self.generate()
        digest = self.write_metadata(Targets(version=1, expires=self.expiry))
        self.signature_path.write_bytes(b"existing signature")
        with patch.object(custodian, "getpass") as prompt:
            self.rejected(self.sign_args("targets", digest))
        prompt.assert_not_called()
        self.assertEqual(self.signature_path.read_bytes(), b"existing signature")


if __name__ == "__main__":
    unittest.main()
