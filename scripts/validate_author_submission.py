"""Check a rendered Store author issue and print a GitHub feedback comment."""

import argparse
import ipaddress
import json
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit


MARKER = "<!-- cdpiui-store-author-check -->"
NEW_PREFIX = "[New material]"
UPDATE_PREFIX = "[Material update]"
NAME = "Material name / Название материала"
KIND = "Material type / Тип материала"
AUTHOR = "Author / Автор"
PROJECT = "Project URL / Ссылка на проект"
LICENSE = "License / Лицензия"
VERSION = "Version / Версия"
DOWNLOAD = "Download URL / Ссылка на файл"
DESCRIPTION = "Description / Описание"
PLATFORMS = "Windows platforms / Платформы Windows"
INSTALL = "Installation / Установка"
DIGEST = "SHA-256"
MATERIAL = "Material ID or URL / ID или ссылка на материал"
CHANGES = "What changed / Что изменилось"
COMPATIBILITY = "Install or license changes / Изменения установки или лицензии"

TYPES = {
    "Preset / Пресет", "List / Список", "Component / Компонент", "Driver / Драйвер",
}
BINARY_TYPES = {"Component / Компонент", "Driver / Драйвер"}
NEW_FIELDS = (NAME, KIND, AUTHOR, PROJECT, LICENSE, VERSION, DOWNLOAD,
              DESCRIPTION, PLATFORMS, INSTALL, DIGEST)
UPDATE_FIELDS = (MATERIAL, VERSION, DOWNLOAD, CHANGES, DIGEST, COMPATIBILITY)
KNOWN_FIELDS = frozenset((*NEW_FIELDS, *UPDATE_FIELDS))
HEADING = re.compile(r"^ {0,3}###\s+(.+?)\s*$")
FENCE = re.compile(r"^ {0,3}(\x60{3,}|~{3,})(.*)$")
HOST_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
VERSION_PATTERN = re.compile(r"v?[0-9][a-z0-9]*(?:[._+-][a-z0-9]+)*", re.IGNORECASE)
STORE_ID = re.compile(r"[a-z0-9][a-z0-9_-]{1,63}", re.IGNORECASE)


def read_fields(body):
    fields = {}
    duplicates = set()
    current = None
    opened_fence = None
    for line in body.splitlines():
        fence = FENCE.match(line)
        if fence:
            boundary, tail = fence.groups()
            if opened_fence is None:
                opened_fence = boundary
            elif boundary[0] == opened_fence[0] and len(boundary) >= len(opened_fence) and not tail.strip():
                opened_fence = None
        elif opened_fence is None:
            heading = HEADING.match(line)
            if heading and heading.group(1) in KNOWN_FIELDS:
                current = heading.group(1)
                if current in fields:
                    duplicates.add(current)
                fields[current] = []
                continue
        if current is not None:
            fields[current].append(line)

    answers = {label: "\n".join(lines).strip() for label, lines in fields.items()}
    for label, answer in answers.items():
        if answer.casefold() == "_no response_":
            answers[label] = ""
    return answers, duplicates, opened_fence is not None


def public_https(value, require_path=False):
    if len(value) > 2048 or any(character.isspace() or ord(character) < 32 or ord(character) == 127 for character in value):
        return False
    if "\\" in value:
        return False

    try:
        parts = urlsplit(value)
        if (parts.scheme != "https" or not parts.hostname or parts.username is not None
                or parts.password is not None or parts.port == 0):
            return False
        host = parts.hostname.encode("idna").decode("ascii").lower().removesuffix(".")
    except (UnicodeError, ValueError):
        return False

    try:
        absolute_public = ipaddress.ip_address(host).is_global
    except ValueError:
        labels = host.split(".")
        absolute_public = (
            len(labels) >= 2
            and labels[-1] not in {"localhost", "local", "internal", "invalid", "test"}
            and all(HOST_LABEL.fullmatch(label) for label in labels)
            and not labels[-1].isdigit()
        )

    return absolute_public and (not require_path or (bool(parts.path.strip("/")) and not parts.fragment))


def find_form(title, answers):
    if title.casefold().startswith(NEW_PREFIX.casefold()):
        return "new"
    if title.casefold().startswith(UPDATE_PREFIX.casefold()):
        return "update"
    if NAME in answers:
        return "new"
    if MATERIAL in answers:
        return "update"
    return None


def validate(form, answers, duplicates, open_fence):
    fields = NEW_FIELDS if form == "new" else UPDATE_FIELDS
    required = (
        {NAME, KIND, AUTHOR, PROJECT, LICENSE, VERSION, DOWNLOAD, DESCRIPTION}
        if form == "new" else {MATERIAL, VERSION, DOWNLOAD, CHANGES}
    )
    if form == "new" and answers.get(KIND) in BINARY_TYPES:
        required.update({PLATFORMS, INSTALL})

    errors = []
    for field in fields:
        value = answers.get(field, "")
        if field in duplicates:
            errors.append((field, "Оставьте один ответ на поле. / This field appears more than once. Keep one answer."))
            continue
        if not value:
            if field in required:
                errors.append((field, "Заполните поле. / Add a value for this field."))
            continue

        message = None
        if field == KIND and value not in TYPES:
            message = "Выберите один из типов в форме. / Select one of the material types in the form."
        elif field == PROJECT and not public_https(value):
            message = "Укажите публичную ссылку HTTPS на проект. / Enter a public HTTPS project URL."
        elif field == DOWNLOAD and not public_https(value, require_path=True):
            message = "Укажите публичную ссылку HTTPS на файл без логина и пароля. / Enter a public HTTPS file URL without credentials."
        elif field == MATERIAL and not (STORE_ID.fullmatch(value) or public_https(value)):
            message = "Укажите ID магазина или публичную ссылку HTTPS на материал. / Enter a Store ID or public HTTPS material URL."
        elif field == VERSION and (len(value) > 64 or not VERSION_PATTERN.fullmatch(value)):
            message = "Укажите конкретную версию, например v1.2.0. / Enter a specific version, such as v1.2.0."
        elif field == DIGEST and not re.fullmatch(r"[a-fA-F0-9]{64}", value):
            message = "Введите 64 шестнадцатеричных символа или оставьте поле пустым. / Enter 64 hex digits or leave the field blank."
        if message:
            errors.append((field, message))

    if open_fence:
        errors.append(("Markdown", "Закройте блок кода. / Close the fenced code block."))
    return errors


def render_report(title, body):
    answers, duplicates, open_fence = read_fields(body)
    form = find_form(title, answers)
    if form is None:
        return ""
    lines = [MARKER, "### Проверка заявки / Submission check", ""]
    errors = validate(form, answers, duplicates, open_fence)
    if errors:
        lines.extend(["**Нужны правки / Changes needed**", "",
                      "Исправьте ответы в этой заявке. / Edit the answers in this issue.", ""])
        lines.extend(f"- **{field}** — {message}" for field, message in errors)
    else:
        lines.extend(["**Готово к рассмотрению / Ready for review**", "",
                      "Поля заполнены. Сопровождающий проверит источник, лицензию и файл. / "
                      "The fields are complete. A maintainer will review the source, license, and file."])
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("issue", type=Path, help="GitHub REST issue JSON")
    args = parser.parse_args()
    try:
        issue = json.loads(args.issue.read_text(encoding="utf-8-sig"))
        if not isinstance(issue, dict) or not isinstance(issue.get("title"), str):
            raise ValueError("expected an issue title")
        body = issue.get("body")
        if body is not None and not isinstance(body, str):
            raise ValueError("expected an issue body")
        report = render_report(issue["title"], body or "")
    except (OSError, ValueError):
        print("Cannot read the issue payload.", file=sys.stderr)
        return 1
    sys.stdout.buffer.write(report.encode("utf-8"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
