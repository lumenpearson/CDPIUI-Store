import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


COMPILER = Path(__file__).resolve().parents[1] / "compile_store_registry.py"


def component(store_id):
    return {
        "id": store_id,
        "kind": "component",
        "name": "Example component",
        "author": "Example maintainer",
        "sourceUrl": "https://github.com/example/example",
        "license": {"review": "pending", "references": []},
        "platforms": ["windows-x64"],
        "assets": [{
            "slot": "primary",
            "type": "archive",
            "version": "1.2.0",
            "url": "https://github.com/example/example/releases/download/v1.2.0/example.zip",
            "fileName": "example.zip",
            "size": 24,
            "sha256": "a" * 64,
        }],
        "dependencies": [],
        "actions": [{"kind": "register-component", "executable": "example.exe"}],
    }


class StoreRegistryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name) / "registry"
        self.packages = self.root / "packages"
        self.collections = self.root / "collections"
        self.packages.mkdir(parents=True)
        self.collections.mkdir()
        self.output = self.root.with_name("catalog-v2.json")
        self.package = component("EXAMPLE01")
        self.save(self.packages / "EXAMPLE01.json", self.package)
        self.save(self.collections / "COLLECTION01.json", {
            "id": "COLLECTION01",
            "name": "Example kit",
            "items": ["EXAMPLE01"],
        })

    def save(self, path, value):
        path.write_text(json.dumps(value), encoding="utf-8")

    def compile(self, *args, expected=0):
        result = subprocess.run(
            [sys.executable, "-B", str(COMPILER), str(self.root), str(self.output), *args],
            encoding="utf-8", capture_output=True, check=False,
        )
        self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
        return result

    def rejected(self, message):
        result = self.compile(expected=1)
        self.assertIn(message, result.stderr)
        self.assertFalse(self.output.exists())

    def test_compiles_neutral_typed_test_catalog(self):
        self.compile()
        data = json.loads(self.output.read_text(encoding="utf-8"))
        self.assertEqual(data["schemaVersion"], 2)
        self.assertEqual(data["channel"], "test")
        self.assertEqual(data["packages"], [self.package])
        self.assertEqual(data["collections"][0]["items"], ["EXAMPLE01"])

    def test_compilation_is_deterministic(self):
        self.compile()
        first = self.output.read_bytes()
        self.output.unlink()
        self.compile()
        self.assertEqual(first, self.output.read_bytes())

    def test_unknown_action_does_not_compile(self):
        self.package["actions"] = [{"kind": "run-script", "executable": "example.exe"}]
        self.save(self.packages / "EXAMPLE01.json", self.package)
        self.rejected("unsupported action")

    def test_nonleaf_executable_does_not_compile(self):
        self.package["actions"][0]["executable"] = "dir/example.exe"
        self.save(self.packages / "EXAMPLE01.json", self.package)
        self.rejected("expected a safe executable name")

    def test_dependency_cycle_refused(self):
        other = component("EXAMPLE02")
        other["dependencies"] = [{"id": "EXAMPLE01", "minimumVersion": "1.2.0"}]
        self.package["dependencies"] = [{"id": "EXAMPLE02", "minimumVersion": "1.2.0"}]
        self.save(self.packages / "EXAMPLE01.json", self.package)
        self.save(self.packages / "EXAMPLE02.json", other)
        self.rejected("dependency cycle")

    def test_unresolved_collection_entry_refused(self):
        self.save(self.collections / "COLLECTION01.json", {"id": "COLLECTION01", "name": "Missing", "items": ["UNKNOWN01"]})
        self.rejected("unknown package UNKNOWN01")

    def test_digest_is_required(self):
        del self.package["assets"][0]["sha256"]
        self.save(self.packages / "EXAMPLE01.json", self.package)
        self.rejected("invalid SHA-256")

    def test_installer_requires_publisher_digest(self):
        self.package["assets"].append({
            "slot": "file-1", "type": "msi", "version": "1.2.0",
            "url": "https://github.com/example/example/releases/download/v1.2.0/example.msi",
            "fileName": "example.msi", "size": 25, "sha256": "b" * 64,
        })
        self.save(self.packages / "EXAMPLE01.json", self.package)
        self.rejected("publisher certificate")

    def test_subscription_cannot_reference_executable_asset(self):
        self.package["kind"] = "subscription"
        self.package["actions"] = [{"kind": "apply-domain-list"}]
        asset = self.package["assets"][0]
        asset.update(type="win32application", fileName="example.exe")
        asset["url"] = asset["url"].replace("example.zip", "example.exe")
        self.save(self.packages / "EXAMPLE01.json", self.package)
        self.rejected("invalid asset type for subscription")

    def test_preset_cannot_reference_component_executable(self):
        self.package["kind"] = "preset"
        self.package["actions"] = [{"kind": "import-preset"}]
        asset = self.package["assets"][0]
        asset.update(type="win32application", fileName="example.exe")
        asset["url"] = asset["url"].replace("example.zip", "example.exe")
        self.save(self.packages / "EXAMPLE01.json", self.package)
        self.rejected("invalid asset type for preset")

    def test_stable_requires_recorded_license_review(self):
        result = self.compile("--channel", "stable", expected=1)
        self.assertIn("license review is pending", result.stderr)
        self.assertFalse(self.output.exists())

    def test_stable_rejects_nonpublic_license_reference(self):
        for reference in ("https://localhost/LICENSE", "https://192.168.10.1/LICENSE"):
            with self.subTest(reference=reference):
                self.package["license"] = {"review": "reviewed", "references": [reference]}
                self.save(self.packages / "EXAMPLE01.json", self.package)
                result = self.compile("--channel", "stable", expected=1)
                self.assertIn("license references must be public HTTPS URLs", result.stderr)
                self.assertFalse(self.output.exists())

    def test_invalid_archive_root_does_not_compile(self):
        self.package["assets"][0]["archiveRoot"] = "release/../"
        self.save(self.packages / "EXAMPLE01.json", self.package)
        self.rejected("invalid archive root")

    def test_stable_accepts_recorded_license_reference(self):
        self.package["license"] = {
            "review": "reviewed", "references": ["https://github.com/example/example/blob/v1.2.0/LICENSE"],
        }
        self.save(self.packages / "EXAMPLE01.json", self.package)
        self.compile("--channel", "stable")
        self.assertEqual(json.loads(self.output.read_text())["channel"], "stable")


if __name__ == "__main__":
    unittest.main()
