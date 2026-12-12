<div align="center">

<img src="assets/icon.png" width="115" height="115" alt="Antigravity Logo" />

# Antigravity Bypass Russia

### ⚡ Google Antigravity и Gemini в России без VPN
**Убирает региональную блокировку одной кнопкой на Windows, macOS и Linux**

[![Платформы](https://img.shields.io/badge/Платформа-Windows_•_macOS_•_Linux-0078D4.svg?style=flat-square&logo=linux&logoColor=white)](README.md)
[![Сеть](https://img.shields.io/badge/Сеть-VPN_не_нужен-2ea44f.svg?style=flat-square&logo=shield&logoColor=white)](README.md)
[![Размер](https://img.shields.io/badge/Размер-2.7_МБ_(Rust)-8A2BE2.svg?style=flat-square&logo=rust&logoColor=white)](https://github.com/vezlin1/antigravity-bypass-russia/releases)
[![Лицензия](https://img.shields.io/badge/Лицензия-MIT-informational.svg?style=flat-square)](LICENSE)

<p align="center">
  <a href="#-что-это-такое">О проекте</a> •
  <a href="#account-errors">Ошибки аккаунта</a> •
  <a href="#-быстрый-старт">Быстрый старт</a> •
  <a href="#-пункты-меню">Меню</a> •
  <a href="#-если-не-работает">Если не работает</a> •
  <a href="#-частые-вопросы">Вопросы</a> •
  <a href="#️-для-продвинутых">Для продвинутых</a>
</p>

</div>

---

## Локальный автопатч agy на macOS ARM64

В этом форке доступен профиль `agy-arm64-v4` для официального CLI 1.5.30. Дополнительная пользовательская команда `patch-cli` не запрашивает права администратора. Поддерживаются атомарный патч при открытых сессиях, повторный запуск и точный откат по резервной копии.

```bash
cargo build --locked --release
./target/release/antigravity-bypass-russia patch-cli ~/.local/bin/agy
```

Для автоматического восстановления патча после обновления `agy`:

```bash
./scripts/install_agy_autopatch.sh
```

Установщик создаёт LaunchAgent `local.agypatcher`: он реагирует на замену `~/.local/bin/agy` и повторяет проверку каждые 5 минут. При неизвестной сигнатуре файл не изменяется, а уведомление предлагает добавить новый профиль. Журнал находится в `~/Library/Logs/AgyAutopatch/events.log`.

Отключение автопатча:

```bash
./scripts/install_agy_autopatch.sh --uninstall
```

Проверка профиля на официальном бинарнике:

```bash
AGY_ARM64_FIXTURE=/path/to/antigravity AGY_ARM64_EXPECTED_PROFILE=agy-arm64-v4 \
  cargo test --locked --bin antigravity-bypass-russia -- official_arm64_cli_fixture --ignored --nocapture
```

---

## 💡 Что это такое

Утилита убирает ошибки **«User is ineligible»** и **«Location not supported»** в
**Google Antigravity**, **Gemini**, **Antigravity IDE** и расширениях для
**VS Code / Cursor / Windsurf**.

Работает без VPN: всё настраивается одной кнопкой и так же одной кнопкой
убирается. Бесплатно, с открытым кодом.

<br/>

<div align="center">
  <img src="assets/preview.png" width="720" alt="Интерфейс утилиты Antigravity Bypass Russia" />
</div>

---

<a id="account-errors"></a>

## ⚠️ 3 ошибки, которые НЕ относятся к обходу

Если в Antigravity или расширении появляется одно из этих сообщений, **сетевой обход уже сработал** — ограничение выставил сам Google на стороне аккаунта. Переустановка утилиты и создание Issue здесь не помогут:

| Ошибка в клиенте | Причина | Что сделать |
|---|---|---|
| **`#3501`**, `You do not have a valid license`, `SUBSCRIPTION_REQUIRED` | У аккаунта нет активной лицензии или доступа к продукту в Google | Проверьте подписку/права аккаунта или войдите под другим Google-аккаунтом |
| **`Verification Required`**, `Verify your account` (а также `not eligible for Gemini Code Assist`) | Google требует подтвердить аккаунт или ограничил доступ именно этому аккаунту | Пройдите верификацию аккаунта Google или используйте другой аккаунт |
| **`Quota exceeded`**, `Rate limit exceeded` | Исчерпан лимит запросов (квота) выбранной модели | Подождите сброса лимита или выберите другую модель |

> [!NOTE]
> **Про Gemini Desktop (`Gemini.exe`):** отдельное настольное приложение **Gemini Desktop** не поддерживается и находится вне рамок этой утилиты. Для работы с Gemini используйте веб-версию [**gemini.google.com**](https://gemini.google.com) в браузере (если сайт не открывается, отключите «Безопасный DNS» / DoH в настройках браузера).

---

## 🚀 Быстрый старт

### 🪟 Windows 10 / 11

1. Скачайте [**`antigravity-bypass-windows.exe`**](https://github.com/vezlin1/antigravity-bypass-russia/releases/latest).
2. Запустите его двойным кликом и разрешите запуск от имени администратора.
3. Нажмите **`1`** (**Включить обход**) и **Enter**.
4. Когда появится «Готово», откроется Antigravity. Войдите в свой Google-аккаунт.

Утилита сама находит Antigravity. Если он установлен в необычную папку, укажите её
в пункте **[4] Пути к Antigravity**.

> [!TIP]
> **Windows пишет «Система Windows защитила ваш компьютер»?**  
> Так Windows встречает новые программы без платного сертификата Microsoft. Нажмите
> *«Подробнее» → «Выполнить в любом случае»*. Исходный код открыт для проверки.

### 🍏 macOS (Apple Silicon и Intel)

1. Откройте **Терминал** и выполните:
   ```bash
   curl -fsSL https://github.com/vezlin1/antigravity-bypass-russia/releases/latest/download/antigravity-bypass-macos.sh -o antigravity-bypass-macos.sh && chmod +x antigravity-bypass-macos.sh && ./antigravity-bypass-macos.sh
   ```
2. Нажмите **`1`** (**Включить обход**) и **Enter**. При необходимости утилита
   спросит пароль администратора.
3. Перезапустите Antigravity, если он был открыт.

<details>
<summary>Скачать скрипт вручную</summary>

Скачайте [**`antigravity-bypass-macos.sh`**](https://github.com/vezlin1/antigravity-bypass-russia/releases/latest)
и запустите его в Терминале:
```bash
chmod +x antigravity-bypass-macos.sh && ./antigravity-bypass-macos.sh
```
</details>

### 🐧 Linux

Подходят Ubuntu 22.04+, Debian 12+ и другие системы того же поколения (x86_64 и ARM64).

1. Выполните в терминале:
   ```bash
   curl -fsSL https://raw.githubusercontent.com/vezlin1/antigravity-bypass-russia/main/scripts/install.sh | bash
   ```
2. Запустите утилиту командой `ag-bypass`.
3. Нажмите **`1`** (**Включить обход**) и **Enter**.

<details>
<summary>Пакет .deb или отдельный файл</summary>

**Пакет `.deb` (Ubuntu, Debian, Linux Mint).** Скачайте
[**`antigravity-bypass-linux-x64.deb`**](https://github.com/vezlin1/antigravity-bypass-russia/releases/latest)
и установите:
```bash
sudo dpkg -i antigravity-bypass-linux-x64.deb
```

**Отдельный файл:**
```bash
# Обычный компьютер (x86_64)
curl -fsSL https://github.com/vezlin1/antigravity-bypass-russia/releases/latest/download/antigravity-bypass-linux-x64 -o antigravity-bypass-russia && chmod +x antigravity-bypass-russia && ./antigravity-bypass-russia

# ARM64 (Raspberry Pi, Asahi Linux, ARM-серверы)
curl -fsSL https://github.com/vezlin1/antigravity-bypass-russia/releases/latest/download/antigravity-bypass-linux-arm64 -o antigravity-bypass-russia && chmod +x antigravity-bypass-russia && ./antigravity-bypass-russia
```
</details>

<details>
<summary>Системные требования Linux</summary>

Готовые сборки требуют glibc 2.35+ и OpenSSL 3. Нужны `iproute2`, `procps`, `psmisc`,
`lsof` и `sudo` или PolicyKit. Перед изменением файлов закройте Antigravity.

Как утилита работает с systemd-resolved и `/etc/resolv.conf`, описано в
[Подробностях](docs/details.md#linux).
</details>

---

## 📋 Пункты меню

| Пункт | Что делает |
|:---:|---|
| **1** | **Включить обход.** Настраивает всё сразу. Начните с него. |
| **2** | Настроить только файлы Antigravity, например после его обновления. |
| **3** | Настроить только подключение, например после смены сети или провайдера. |
| **4** | Указать, где установлен Antigravity, если утилита не нашла его сама. |
| **5** | Проверить, есть ли связь с серверами Google. |
| **6** | **Отключить обход** и вернуть всё как было. |
| **7** | Сохранить файл диагностики для обращения в поддержку. |
| **0** | Выход. |

---

## 🆘 Если не работает

1. Убедитесь, что у вас установлена [последняя версия утилиты](https://github.com/vezlin1/antigravity-bypass-russia/releases/latest) и ошибка не относится к [ограничениям аккаунта Google (`#3501`, `Verification Required`, `Quota`)](#account-errors).
2. Выберите **[5] Проверить подключение**. Утилита проверит связь с серверами Antigravity, Gemini/AI Studio, локальный DNS-релей, VPN и журнал ошибок модели.
3. Закройте Antigravity и выберите **[1] Включить обход** ещё раз.
4. Не помогло? Выберите **[7] Сохранить диагностику** и
   [создайте обращение](https://github.com/vezlin1/antigravity-bypass-russia/issues/new/choose),
   приложив этот файл. В нём нет паролей, токенов и текстов переписок.

Если утилита показала ошибку, в ней уже написано, что случилось и что сделать.
Расшифровка технических причин есть в [Подробностях](docs/details.md).

---

## ❓ Частые вопросы

<details>
<summary><b>Нужен ли VPN?</b></summary>
<p>
Нет. Утилита рассчитана на домашнюю или мобильную сеть. Доступность зависит от
провайдера и прав Google-аккаунта.
</p>
</details>

<details>
<summary><b>Безопасно ли это для Google-аккаунта и системы?</b></summary>
<p>
<b>Абсолютно безопасно.</b> Проект полностью Open Source. Программа не крадёт токены,
не подменяет SSL-сертификаты и не отправляет личные данные. Исходный код доступен для
независимого аудита в этом репозитории.
</p>
</details>

<details>
<summary><b>Замедлится ли интернет или онлайн-игры?</b></summary>
<p>
Нет. Утилита меняет путь только для сервисов Google AI, остальной трафик идёт как
раньше. Скорость самого Antigravity зависит от нагрузки на сервис и модели.
</p>
</details>

<details>
<summary><b>Antigravity обновился и снова пишет про регион</b></summary>
<p>
Запустите утилиту и выберите пункт <b>1</b> ещё раз.
</p>
</details>

<details>
<summary><b>При входе бесконечная загрузка</b></summary>
<p>
Закройте Antigravity и выберите пункт <b>1</b> ещё раз: утилита сбросит устаревший
кэш сессий. Если не помогло, проверьте связь пунктом <b>5</b>.
</p>
</details>

<details>
<summary><b>Работают ли веб-версии Gemini и AI Studio при включённом VPN?</b></summary>
<p>
Пока VPN включён, они открываются через него. Когда вы отключите VPN, утилита на
Windows сама включит для них обход, перезапускать её не нужно. На сам Antigravity
VPN не влияет.
</p>
</details>

<details>
<summary><b>Как всё удалить?</b></summary>
<p>
Выберите пункт <b>[6] Отключить обход</b>. Утилита вернёт исходные файлы Antigravity
и прежние сетевые настройки. Настройки, которые вы меняли сами, она не трогает.
Что именно восстанавливается, написано в <a href="docs/details.md#что-делает-откат">Подробностях</a>.
</p>
</details>

---

## 🛠️ Для продвинутых

<details>
<summary><b>Как это работает и технические подробности</b></summary>

Через локальный DNS-релей идут только запросы к серверам Google AI, а проверка
страны в Antigravity снимается локальным патчем. Всё работает на вашем компьютере.

Подробности есть в [docs/details.md](docs/details.md): поддерживаемые клиенты, работа с VPN,
резервный сервер daily, расшифровка ошибок маршрута, состав отката, Linux.
DNS-провайдеры и `network.json` описаны в [docs/network-providers.md](docs/network-providers.md).
</details>

<details>
<summary><b>Windows: запуск через PowerShell без .exe</b></summary>

1. Скачайте [архив проекта](https://github.com/vezlin1/antigravity-bypass-russia/archive/refs/heads/main.zip)
   и распакуйте его.
2. Запустите **PowerShell от имени администратора**, перейдите в папку проекта и выполните:
   ```powershell
   Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
   .\scripts\unlock_and_restore.ps1
   ```
3. В меню выберите пункт **`1`**.
</details>

<details>
<summary><b>macOS и Linux: запуск из исходников</b></summary>

Нужен **Rust** (`cargo`). На Linux сначала установите зависимости:
```bash
# Ubuntu / Debian
sudo apt install build-essential pkg-config libssl-dev lsof iproute2 procps psmisc

# Fedora
sudo dnf install gcc pkgconf-pkg-config openssl-devel lsof iproute procps-ng psmisc

# Arch Linux
sudo pacman -S base-devel openssl lsof iproute2 procps-ng psmisc
```

Затем:
```bash
git clone https://github.com/vezlin1/antigravity-bypass-russia.git
cd antigravity-bypass-russia
chmod +x scripts/unlock_and_restore.sh
./scripts/unlock_and_restore.sh
```
Запускайте без `sudo`: скрипт сам соберёт утилиту и запросит права администратора
только там, где они нужны.

Для Arch Linux и Manjaro есть [`packages/arch/PKGBUILD`](packages/arch/PKGBUILD)
(`makepkg -si`).
</details>

<details>
<summary><b>Сборка из исходников</b></summary>

```bash
git clone https://github.com/vezlin1/antigravity-bypass-russia.git
cd antigravity-bypass-russia
cargo build --release
```
Готовый файл появится в `target/release/`.
</details>

<details>
<summary><b>Команды для терминала</b></summary>

`antigravity-bypass-russia --help` покажет все команды. Основные: `unlock`
(включить обход), `rollback` (отключить), `status`, `diagnostics` (проверить связь)
и `report` (сохранить диагностику).
</details>

---

## 🙏 Благодарности

Проект вдохновлён наработками и идеями [confeden/Antigravity](https://github.com/confeden/Antigravity).

---

## ⚖️ Лицензия и отказ от ответственности

- Проект распространяется под свободной лицензией **[MIT License](LICENSE)**.
- Все товарные знаки, названия и логотипы (*Google, Antigravity, Gemini, VS Code, Cursor, Windsurf*) принадлежат их законным правообладателям.
- Проект создан исключительно в исследовательских и образовательных целях для обеспечения совместимости инструментов разработки.
