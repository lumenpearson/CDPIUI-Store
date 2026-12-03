# Передача Store и официальных выпусков / Store and release handoff

[Русский](#русский) · [English](#english)

## Русский

### Кто чем управляет

В оригинальном `Storik4pro/CDPIUI-Store` владелец принимает изменения, утверждает политику подписи и выбирает два публичных адреса. Официальный релиз и объявления он публикует со своего аккаунта. Рабочий форк `lumenpearson/CDPIUI-Store` остаётся у своего владельца и служит рабочим местом для PR и репетиций. Существующую историю коммитов и авторство сохраняем.

Чтобы `lumenpearson` сохранил доступ на запись к оригинальному Store, Storik4pro после согласования открывает **Settings → Collaborators → Add people**, приглашает `lumenpearson` и проверяет, что приглашение принято. Согласуйте, кто может обновлять ветку публикации и выполнять релиз. Хранителям для локальной подписи доступ к GitHub, Vercel или учётной записи владельца не нужен. Если нужны права на зеркало, его владелец выдаёт их отдельно. Для текущей передачи достаточно сохранить свой форк, согласовать роль и принять явное приглашение в оригинал. [Права GitHub для личного репозитория](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/repository-access-and-collaboration/permission-levels-for-a-personal-account-repository)

### Какие ключи создавать

| Роль | Кто создаёт и хранит | Когда используется |
| --- | --- | --- |
| `root` | Каждый из трёх независимых хранителей создаёт один ключ Ed25519 | Первый доверенный корень и последующая смена ключей. Для утверждения нужны две подписи |
| `targets` | Каждый из тех же хранителей создаёт отдельный ключ Ed25519 | Утверждение точного размера и SHA‑256 каталога. Нужны две подписи |
| `snapshot` | Назначенный оператор создаёт отдельный ключ Ed25519 | Связать подписанные метаданные выпуска |
| `timestamp` | Назначенный оператор создаёт ещё один отдельный ключ Ed25519 | Публиковать актуальность снимка и обновлять её до истечения срока |

Если Storik4pro будет одним из хранителей и оператором, ему нужны четыре отдельных ключа — по одному для каждой роли. Два других хранителя создают каждый по два ключа, для `root` и `targets`. Закрытая часть и пароль остаются на устройстве хранителя. В реестр ролей попадают открытые записи. Для обмена между хранителями используются открытые JSON и отдельные подписи. [Команды создания и привязки](store-v2-first-release-ceremony.md)

### Первый боевой выпуск

1. **Принять Store первым.** После отдельного разрешения открыть PR в оригинальный Store. Сверить точный исходный коммит, независимое ревью и CI. Владелец решает, включать ли Discussions и обратную связь бота для заявок. Бот пишет комментарии в том репозитории, где запущен. Работа с источником в клиенте идёт отдельным PR после принятия Store и публикации каталога.
2. **Подтвердить доступ и места публикации.** Принять приглашение для `lumenpearson` и проверить права. Утвердить основной HTTPS-адрес статических файлов и независимое зеркало под управлением официального сопровождающего. Записать, кто может публиковать, обновлять и восстанавливать каждый адрес. Учётные данные форка и его тестового зеркала в передачу не входят.
3. **Собрать точные байты.** На первом выпуске отобран ByeDPI v0.17.3 по ссылке поставщика. Собрать каталог дважды из принятого коммита, сверить результат, записать SHA исходников, хеш, размер и список пакетов. Оставить остальные карточки в пилотном реестре до их лицензионного допуска. [Сборка стабильной выборки](store-v2-first-stable.md)
4. **Учредить доверие.** Утвердить владельцев публичных ключей и схему 2 из 3. Собрать и подписать `1.root.json`, затем собрать две подписи для `1.targets.json` и подпись для `1.snapshot.json`. Отпечаток корня подтвердить отдельно, по каналу владельца. Закрытые ключи на адреса раздачи не загружать.
5. **Выложить статические файлы.** Сначала разместить номерной корень, подписанные targets и snapshot и каталог с его SHA‑256 в имени. Прочитать файлы с обоих постоянных адресов и сверить байты. Только после этого подписать и выложить один и тот же `metadata/timestamp.json` на оба адреса. [Порядок выкладки](store-v2-first-release-ceremony.md#release-handoff)
6. **Проверить и передать обслуживание.** Запустить проверяющий инструмент с отдельно подтверждённым корнем, точным каталогом, двумя URL и версиями `1 1 1 1`. Записать результаты и расписание обновления timestamp. Отработать регулярное продление, второй выпуск и восстановление по руководству. Убедиться, что права доступа и восстановление до истечения срока проверены. [Второй выпуск и обновление timestamp](store-v2-recurring-release.md)

### Что считается принятием

У сопровождающего есть принятый коммит, подтверждённый доступ, утверждённые хранители, подтверждённый SHA‑256 корня, рабочие адреса и контрольный отчёт первого выпуска. В последующих выпусках сохранять номерные файлы и доверенную историю. Для ротации корня нужно утверждение кворумом прежнего и нового наборов ключей. Схема перехода и отката проверяется отдельно. Активация каталога в установленном CDPI UI остаётся отдельной задачей. [Задача Store #9](https://github.com/lumenpearson/CDPIUI-Store/issues/9)

## English

### Ownership and continued access

The owner of the upstream `Storik4pro/CDPIUI-Store` accepts changes, approves the signing policy and selects the two public origins. The upstream maintainer publishes official releases and announcements from their own account. `lumenpearson` retains ownership of the working fork for proposals and rehearsals. Preserve commit history and attribution.

To give `lumenpearson` ongoing upstream write access, the upstream owner opens **Settings → Collaborators → Add people**, invites `lumenpearson`, and verifies acceptance. Agree who can update the publication branch and run releases. Offline custodians can sign without GitHub, Vercel or the maintainer's account access. The mirror owner grants mirror access separately. Preserve the existing fork and confirm the upstream invitation as separate steps. [GitHub personal repository permissions](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/repository-access-and-collaboration/permission-levels-for-a-personal-account-repository)

### Key inventory

| Role | Custody | Use |
| --- | --- | --- |
| `root` | Three independent custodians generate one Ed25519 key each | First trust root and later rotations. Two signatures required |
| `targets` | The three custodians each generate a separate Ed25519 key | Approve the exact catalog length and SHA-256. Two signatures required |
| `snapshot` | The release operator generates a separate Ed25519 key | Link the signed metadata for a release |
| `timestamp` | The release operator generates a separate Ed25519 key | Identify the current snapshot and renew freshness before expiry |

If the upstream maintainer serves as both a custodian and the operator, they generate four distinct keys, one per role. Each of the other two custodians generates a root key and a targets key. Private keys and passphrases remain on their respective devices. Exchange public key records and detached signatures. [Offline key creation and enrollment](store-v2-first-release-ceremony.md)

### First production release

1. **Accept Store first.** After explicit authorization, open the Store PR upstream. Check its exact source, independent review and CI. The owner chooses whether to enable Discussions and the author submission feedback workflow. The bot posts comments in the repository that runs it. A separate client proposal follows Store acceptance and publication.
2. **Confirm access and destinations.** Verify that the collaborator invitation was accepted. Approve a primary static HTTPS origin and a separate mirror under official maintainer control. Record who controls publication and recovery at both origins. The fork's credentials and preview mirror remain outside the handoff.
3. **Build the exact approved catalog.** For the initial release, use the reviewed ByeDPI v0.17.3 supplier-hosted record. Build twice from the accepted commit. Record the source commit, selection, length and SHA-256. Keep pending records outside the initial selection. [Stable catalog build](store-v2-first-stable.md)
4. **Establish trust.** Approve the public-key roster and 2-of-3 policy. Assemble signed `1.root.json`, two targets signatures for `1.targets.json`, and signed `1.snapshot.json`. Authenticate the public bootstrap root SHA-256 separately through the maintainer's channel. Hosts receive public artifacts only.
5. **Stage and publish.** Stage the numbered root, targets and snapshot metadata and hash-prefixed catalog on both origins. Fetch and compare their exact bytes. Then sign and publish the same `metadata/timestamp.json` last at both origins. [Publication sequence](store-v2-first-release-ceremony.md#release-handoff)
6. **Verify and hand over operations.** Run the two-origin verifier with the independent root pin, exact target, both base URLs and versions `1 1 1 1`. Save the receipt. Confirm recurring renewal and a second release with a rollback and recovery rehearsal. [Recurring release procedure](store-v2-recurring-release.md)

### Acceptance boundary

Acceptance records the merged commit, verified collaborator access, approved key custody and bootstrap pin, both hosting endpoints and the first verified production receipt. Keep versioned metadata and numbered roots. A root rotation needs both old and new threshold approval. Installed client acceptance and source activation stay separate. [Store issue #9](https://github.com/lumenpearson/CDPIUI-Store/issues/9)
