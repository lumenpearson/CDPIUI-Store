import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile


SCRIPT = Path(__file__).resolve().parents[1] / "validate_catalog.py"


class CatalogTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name) / "catalog"
        self.output = Path(temporary.name) / "output"
        self.category = {
            "store_id": "CAT1",
            "type": "basic_category",
            "items": ["example"],
            "items_directories": {"example": "Example"},
        }
        self.item = {
            "store_id": "ITEM1",
            "type": "component",
            "name": "example",
            "version_control": "git",
            "version_control_link": "https://github.com/example/example",
            "filetype": "archive",
            "after_install_actions": "$RUNSCRIPT(finish_component_setup, example)",
            "dependencies": [],
        }
        self.asset = {
            "storeId": "ITEM1",
            "slot": "primary",
            "version": "1.0.0",
            "url": "https://github.com/example/example/releases/download/v1.0.0/example.zip",
            "fileName": "example.zip",
            "size": 73,
            "sha256": "1" * 64,
        }
        self.write("init.json", {
            "categories": ["components"],
            "categories_directory": {"components": "Components"},
            "kits_directory": "ReadyKits",
        })
        self.write("Components/init.json", self.category)
        self.write("Components/Example/init.json", self.item)
        self.write("ReadyKits/init.json", {"kits": [], "kits_directories": {}})
        self.write_lock(self.asset)

    def write(self, name, value):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(value), encoding="utf-8")

    def write_lock(self, *assets):
        self.write("catalog-assets-v1.json", {"schemaVersion": 1, "assets": list(assets)})

    def run_catalog(self, *args):
        return subprocess.run(
            [sys.executable, "-B", str(SCRIPT), *args, str(self.root)],
            text=True, capture_output=True, check=False,
        )

    def assert_rejected(self, reason):
        result = self.run_catalog("validate")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(reason, result.stderr)

    def test_inventory_accepts_legacy_catalog_without_a_lock(self):
        (self.root / "catalog-assets-v1.json").unlink()
        result = self.run_catalog("inventory")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("ITEM1 primary", result.stdout)

    def test_one_asset_per_slot_is_accepted(self):
        result = self.run_catalog("validate")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_category_must_have_a_supported_type(self):
        self.write("Components/init.json", {**self.category, "type": "unsupported"})
        self.assert_rejected("unsupported category type")

    def test_item_must_have_a_display_name(self):
        self.write("Components/Example/init.json", {**self.item, "name": "  "})
        self.assert_rejected("missing item name")

    def test_github_download_requires_a_release_tag_or_commit(self):
        self.write_lock({
            **self.asset,
            "url": "https://github.com/example/example/downloads/example.zip",
        })
        self.assert_rejected("version-specific HTTPS URL")

    def test_case_variant_duplicate_json_member_is_rejected(self):
        self.write("Components/Example/init.json", {**self.item, "FileType": "archive"})
        self.assert_rejected("duplicate JSON key FileType")

    def test_case_variant_optional_manifest_field_is_rejected(self):
        self.write("Components/Example/init.json", {
            **self.item,
            "Before_Install_Actions": "$RUNSCRIPT(download_easy_designer_annotation_file, https://example.com/v1/commands.xml)",
        })
        self.assert_rejected("use canonical field name before_install_actions")

    def test_missing_asset_is_rejected(self):
        self.write_lock()
        self.assert_rejected("missing asset ITEM1/primary")

    def test_duplicate_asset_is_rejected(self):
        self.write_lock(self.asset, self.asset)
        self.assert_rejected("duplicate asset ITEM1/primary")

    def test_asset_for_an_unpublished_item_is_rejected(self):
        self.write_lock(self.asset, {**self.asset, "storeId": "OLDITEM"})
        self.assert_rejected("unexpected asset OLDITEM/primary")

    def test_invalid_digest_is_rejected(self):
        self.write_lock({**self.asset, "sha256": "z" * 64})
        self.assert_rejected("invalid SHA-256")

    def test_latest_release_url_is_rejected(self):
        self.write_lock({**self.asset, "url": "https://github.com/example/example/releases/latest/download/example.zip"})
        self.assert_rejected("version-specific HTTPS URL")

    def test_url_leaf_must_match_exact_file_name(self):
        self.write_lock({**self.asset, "fileName": "different.zip"})
        self.assert_rejected("URL file name")

    def test_file_type_must_use_a_supported_symbolic_name(self):
        for file_type in (" msi ", "7", "UPDmsi"):
            with self.subTest(file_type=file_type):
                self.write("Components/Example/init.json", {**self.item, "filetype": file_type})
                self.assert_rejected("unsupported file type")

    def test_archive_slot_requires_a_zip_file(self):
        self.write_lock({
            **self.asset,
            "fileName": "example.exe",
            "url": self.asset["url"].replace(".zip", ".exe"),
        })
        self.assert_rejected("expected a .zip file")

    def test_install_action_uses_legacy_separator(self):
        self.write("Components/Example/init.json", {
            **self.item, "after_install_actions": "$RUNSCRIPT(finish_component_setup,example)",
        })
        self.assert_rejected("unsupported install action")

    def test_msi_requires_a_publisher_identifier(self):
        self.write("Components/Example/init.json", {**self.item, "filetype": "msi"})
        self.write_lock({**self.asset, "fileName": "example.msi", "url": self.asset["url"].replace(".zip", ".msi")})
        self.assert_rejected("publisher certificate")

    def test_additional_download_action_needs_its_own_asset(self):
        self.item["before_install_actions"] = (
            "$RUNSCRIPT(download_easy_designer_annotation_file, https://example.com/v1/commands.xml)"
        )
        self.write("Components/Example/init.json", self.item)
        self.assert_rejected("missing asset ITEM1/annotation")

    def test_unknown_install_action_is_rejected(self):
        self.write("Components/Example/init.json", {**self.item, "after_install_actions": "$RUNSCRIPT(unapproved)"})
        self.assert_rejected("unsupported install action")

    def test_missing_dependency_is_rejected(self):
        self.write("Components/Example/init.json", {**self.item, "dependencies": [["MISSING", "1.0"]]})
        self.assert_rejected("missing dependency MISSING")

    def test_duplicate_case_insensitive_item_id_is_rejected(self):
        self.category["items"].append("another")
        self.category["items_directories"]["another"] = "Another"
        self.write("Components/init.json", self.category)
        self.write("Components/Another/init.json", {**self.item, "store_id": "item1", "name": "another"})
        self.assert_rejected("duplicate store ID item1")

    def test_snapshot_bytes_are_bound_to_the_descriptor_and_repeatable(self):
        args = (
            "build", "--catalog-id", "test-store", "--sequence", "1",
            "--expires-at", "2099-01-01T00:00:00Z",
        )
        first = self.run_catalog(*args, "--output", str(self.output))
        self.assertEqual(first.returncode, 0, first.stderr)
        second_output = self.output.with_name("second")
        second = self.run_catalog(*args, "--output", str(second_output))
        self.assertEqual(second.returncode, 0, second.stderr)
        archive = self.output / "catalog-v1.zip"
        descriptor = json.loads((self.output / "catalog-v1.json").read_bytes())
        signed_bytes = archive.read_bytes()
        self.assertEqual(descriptor["archive"], {
            "size": len(signed_bytes), "sha256": hashlib.sha256(signed_bytes).hexdigest(),
        })
        self.assertEqual(descriptor["catalogId"], "test-store")
        self.assertEqual(descriptor["sequence"], 1)
        self.assertEqual((second_output / archive.name).read_bytes(), signed_bytes)
        with zipfile.ZipFile(archive) as snapshot:
            self.assertEqual(set(snapshot.namelist()), {
                "init.json", "Components/init.json", "Components/Example/init.json",
                "ReadyKits/init.json", "catalog-assets-v1.json",
            })

    def test_signed_exclusion_removes_item_but_preserves_the_legacy_source(self):
        excluded = {**self.item, "store_id": "ITEM2", "name": "withheld"}
        excluded.pop("after_install_actions")
        self.category["items"].append("withheld")
        self.category["items_directories"]["withheld"] = "Withheld"
        self.write("Components/init.json", self.category)
        self.write("Components/Withheld/init.json", excluded)
        self.write("catalog-assets-v1.json", {
            "schemaVersion": 1,
            "assets": [{**self.asset, "archiveRoot": "pinned-package/bin/"}],
            "excludedItems": {"ITEM2": "A verified compatible vendor release is unavailable."},
        })
        result = self.run_catalog(
            "build", "--catalog-id", "test-store", "--sequence", "1",
            "--expires-at", "2099-01-01T00:00:00Z", "--output", str(self.output),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        with zipfile.ZipFile(self.output / "catalog-v1.zip") as snapshot:
            self.assertNotIn("Components/Withheld/init.json", snapshot.namelist())
            self.assertEqual(json.loads(snapshot.read("Components/init.json"))["items"], ["example"])
            item = json.loads(snapshot.read("Components/Example/init.json"))
            self.assertEqual(item["archive_root_folder"], "pinned-package/bin/")
        self.assertNotIn("archive_root_folder", json.loads((self.root / "Components/Example/init.json").read_bytes()))
        self.assertTrue((self.root / "Components/Withheld/init.json").exists())
        self.assertIn("ITEM2 primary", self.run_catalog("inventory").stdout)

    def test_exclusion_cannot_leave_a_dangling_kit(self):
        self.write("ReadyKits/init.json", {"kits": ["example"], "kits_directories": {"example": "Example"}})
        self.write("ReadyKits/Example/init.json", {"store_id": "KIT1", "items": ["ITEM1"]})
        self.write("catalog-assets-v1.json", {
            "schemaVersion": 1, "assets": [], "excludedItems": {"ITEM1": "Vendor review pending."},
        })
        self.assert_rejected("missing kit item ITEM1")

    def test_build_rejects_an_expired_catalog(self):
        result = self.run_catalog(
            "build", "--catalog-id", "test-store", "--sequence", "1",
            "--expires-at", "2020-01-01T00:00:00Z", "--output", str(self.output),
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("expiry must be in the future", result.stderr)
        self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
