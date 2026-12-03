# Публикация материалов / Author submissions

- [Новый материал / New material](https://github.com/lumenpearson/CDPIUI-Store/issues/new?template=publish-material.yml)
- [Обновление материала / Update material](https://github.com/lumenpearson/CDPIUI-Store/issues/new?template=update-material.yml)

Заявка будет публичной. Вставляйте общедоступные ссылки на проект и файл выпуска. Для компонента или драйвера укажите архитектуры Windows, формат установщика, системные изменения и необходимые права. SHA-256 можно добавить, если он известен. Сообщение проверки перечислит поля для исправления. Отредактируйте ответы в той же заявке, чтобы обновить результат.

Issues are public. Use public project and release file links. For a component or driver, specify the Windows architectures, installer format, system changes and required privileges. You can include a SHA-256 if you know it. The feedback lists fields to correct. Edit the same issue to refresh its result.

**Готово к рассмотрению / Ready for review** означает, что поля заполнены. Дальше сопровождающий проверяет происхождение, лицензию и файл. Публикация происходит в отдельном проверенном выпуске каталога.

**Ready for review** means the fields are complete. A maintainer checks provenance, license and the file. Publication happens through a separate verified catalog release.

## Примеры / Examples

Адреса и названия ниже вымышлены. / The example names and addresses are fictional.

### Первая публикация пресета / First preset submission

<!-- example:new:start -->
```markdown
### Material name / Название материала

Sample preset

### Material type / Тип материала

Preset / Пресет

### Author / Автор

Sample author

### Project URL / Ссылка на проект

https://example.org/preset

### License / Лицензия

MIT

### Version / Версия

v1.2.0

### Download URL / Ссылка на файл

https://downloads.example.org/preset/v1.2.0/preset.cdpiconfigpack

### Description / Описание

Пример базового набора настроек для тестового компонента.
```
<!-- example:new:end -->

### Обновление пресета / Preset update

<!-- example:update:start -->
```markdown
### Material ID or URL / ID или ссылка на материал

EXAMPLE01

### Version / Версия

v1.3.0

### Download URL / Ссылка на файл

https://downloads.example.org/preset/v1.3.0/preset.cdpiconfigpack

### What changed / Что изменилось

Обновлены настройки по умолчанию. Добавлен пример конфигурации.
```
<!-- example:update:end -->

## Проверка для сопровождающих / Maintainer checks

```text
python3 -B -m unittest discover -s scripts/tests -p test_author_submission.py -v
python3 -B scripts/validate_author_submission.py issue.json
```

Команда читает JSON ответа GitHub Issues с полями `title` и `body`. Проверка читает ответы как текст и проверяет формат. Решение о принятии пакета остаётся за сопровождающим.

The command reads GitHub issue JSON with `title` and `body` fields. The check reads issue answers as text and validates their format. A maintainer makes the package acceptance decision.
