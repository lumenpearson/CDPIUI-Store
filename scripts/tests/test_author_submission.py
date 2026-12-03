import json
import re
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
VALIDATOR = ROOT / "scripts" / "validate_author_submission.py"
MARKER = "<!-- cdpiui-store-author-check -->"
NEW = "[New material] Sample preset"
UPDATE = "[Material update] Example release"
DRAFT_URL = "https://downloads.example.org/preset/v1.2.0/preset.cdpiconfigpack"
NEW_FIELDS = {
    "Material name / Название материала": "Sample preset",
    "Material type / Тип материала": "Preset / Пресет",
    "Author / Автор": "Sample author",
    "Project URL / Ссылка на проект": "https://example.org/preset",
    "License / Лицензия": "MIT",
    "Version / Версия": "v1.2.0",
    "Download URL / Ссылка на файл": DRAFT_URL,
    "Description / Описание": "A starter set of example presets.",
    "Windows platforms / Платформы Windows": "_No response_",
    "Installation / Установка": "_No response_",
    "SHA-256": "_No response_",
}
UPDATE_FIELDS = {
    "Material ID or URL / ID или ссылка на материал": "EXAMPLE01",
    "Version / Версия": "v2.0.0-beta.1",
    "Download URL / Ссылка на файл": DRAFT_URL,
    "What changed / Что изменилось": "Improved sample defaults.",
    "SHA-256": "a" * 64,
    "Install or license changes / Изменения установки или лицензии": "_No response_",
}


def render_body(fields):
    return "\r\n\r\n".join(f"### {heading}\r\n\r\n{value}" for heading, value in fields.items())


class AuthorSubmissionTests(unittest.TestCase):
    def run_validator(self, title, body):
        with tempfile.TemporaryDirectory() as folder:
            payload = Path(folder) / "issue.json"
            payload.write_text(json.dumps({"title": title, "body": body}), encoding="utf-8")
            result = subprocess.run(
                [sys.executable, "-B", str(VALIDATOR), str(payload)],
                encoding="utf-8",
                capture_output=True,
                check=False,
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def test_complete_preset_has_reviewer_feedback(self):
        feedback = self.run_validator(NEW, render_body(NEW_FIELDS))
        self.assertTrue(feedback.startswith(MARKER))
        self.assertIn("Ready for review", feedback)

    def test_complete_update_accepts_a_card_url_and_checked_digest(self):
        fields = {**UPDATE_FIELDS, "Material ID or URL / ID или ссылка на материал": "https://github.com/example/store/tree/main/Configs/Sample"}
        feedback = self.run_validator(UPDATE, render_body(fields))
        self.assertIn("Ready for review", feedback)

    def test_neutral_issue_leaves_no_comment(self):
        self.assertEqual(self.run_validator("Window closes after setup", "A regular issue."), "")
        self.assertEqual(self.run_validator("Asked about labels", "Mention [Material update] as text."), "")

    def test_changed_title_still_uses_the_rendered_form(self):
        feedback = self.run_validator("Rename the update before review", render_body(UPDATE_FIELDS))
        self.assertIn("Ready for review", feedback)

    def test_missing_fields_have_specific_feedback(self):
        fields = {**NEW_FIELDS, "License / Лицензия": "_No response_", "Version / Версия": ""}
        feedback = self.run_validator(NEW, render_body(fields))
        self.assertIn("Changes needed", feedback)
        self.assertIn("License / Лицензия", feedback)
        self.assertIn("Version / Версия", feedback)

    def test_driver_requires_platform_and_install_details(self):
        fields = {**NEW_FIELDS, "Material type / Тип материала": "Driver / Драйвер"}
        feedback = self.run_validator(NEW, render_body(fields))
        self.assertIn("Windows platforms / Платформы Windows", feedback)
        self.assertIn("Installation / Установка", feedback)

    def test_component_with_platform_and_install_details_passes(self):
        fields = {
            **NEW_FIELDS,
            "Material type / Тип материала": "Component / Компонент",
            "Windows platforms / Платформы Windows": "x64",
            "Installation / Установка": "ZIP archive; no administrator rights.",
        }
        self.assertIn("Ready for review", self.run_validator(NEW, render_body(fields)))

    def test_bad_url_and_hash_are_reported_without_echoing_content(self):
        fields = {**UPDATE_FIELDS, "Download URL / Ссылка на файл": "https://user:placeholder@example.org/file", "SHA-256": "hello"}
        feedback = self.run_validator(UPDATE, render_body(fields))
        self.assertIn("Download URL / Ссылка на файл", feedback)
        self.assertIn("SHA-256", feedback)
        self.assertNotIn("placeholder", feedback)
        self.assertNotIn("hello", feedback)

    def test_insecure_local_or_incomplete_download_urls_are_rejected(self):
        for url in ("http://example.org/download.zip", "https://127.0.0.1/file", "https://localhost/file", "https://ex ample.org/z", "https://example.org/"):
            with self.subTest(url=url):
                fields = {**UPDATE_FIELDS, "Download URL / Ссылка на файл": url}
                self.assertIn("Changes needed", self.run_validator(UPDATE, render_body(fields)))

    def test_duplicate_response_heading_is_rejected(self):
        body = render_body(NEW_FIELDS) + "\r\n\r\n### License / Лицензия\r\n\r\nMIT"
        feedback = self.run_validator(NEW, body)
        self.assertIn("Changes needed", feedback)
        self.assertIn("appears more than once", feedback)

    def test_subheadings_are_supported_in_multiline_notes(self):
        fields = {**UPDATE_FIELDS, "What changed / Что изменилось": "Adjusted defaults.\n\n### Compatibility\n\nWorks with the current demo config."}
        self.assertIn("Ready for review", self.run_validator(UPDATE, render_body(fields)))

    def test_known_heading_inside_fenced_example_is_ordinary_content(self):
        fields = {
            **UPDATE_FIELDS,
            "What changed / Что изменилось": "A sample:\n\n```markdown\n### Version / Версия\n```",
        }
        self.assertIn("Ready for review", self.run_validator(UPDATE, render_body(fields)))

    def test_forms_use_the_same_titles_and_headings_as_the_validator_fixtures(self):
        forms = (
            (NEW, "publish-material.yml", NEW_FIELDS),
            (UPDATE, "update-material.yml", UPDATE_FIELDS),
        )
        for title, template, fields in forms:
            with self.subTest(template=template):
                text = (ROOT / ".github" / "ISSUE_TEMPLATE" / template).read_text(encoding="utf-8")
                raw_title = re.search(r"^title: (.+)$", text, re.MULTILINE).group(1)
                self.assertTrue(title.startswith(json.loads(raw_title)))
                labels = re.findall(r"^      label: (.+)$", text, re.MULTILINE)
                self.assertEqual(list(fields), [json.loads(label) for label in labels])

    def test_documented_examples_are_ready_for_review(self):
        documentation = (ROOT / "docs" / "author-submissions.md").read_text(encoding="utf-8")
        for example, title in (("new", NEW), ("update", UPDATE)):
            with self.subTest(example=example):
                pattern = rf"<!-- example:{example}:start -->\n\x60{{3}}markdown\n(.*?)\n\x60{{3}}\n<!-- example:{example}:end -->"
                body = re.search(pattern, documentation, re.DOTALL).group(1)
                self.assertIn("Ready for review", self.run_validator(title, body))

    def test_version_needs_specific_value(self):
        fields = {**UPDATE_FIELDS, "Version / Версия": "latest"}
        feedback = self.run_validator(UPDATE, render_body(fields))
        self.assertIn("Changes needed", feedback)
        self.assertIn("Version / Версия", feedback)


if __name__ == "__main__":
    unittest.main()
