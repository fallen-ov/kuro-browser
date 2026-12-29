# Kuro Browser

Быстрый монохромный десктопный браузер для Windows x64 на базе **Rust + Tauri v2 + WebView2** с эстетикой тёмного стекла (`#050507`), ультранизким потреблением RAM, встроенным AdBlock, VirusTotal Guard, AI-ассистентом и прозрачными desktop-интро анимациями.

## Стек технологий
- **Core / Backend:** Rust, Tauri v2, WebView2 COM API (`webview2-com`, `windows`), SQLite (`rusqlite`)
- **Security & Crypto:** `ring` (AES-256-GCM + PBKDF2-HMAC-SHA256), Windows DPAPI, `sha2`, `adblock` (Brave engine)
- **Frontend:** Vanilla HTML5 / CSS3 / JS, HTML5 Canvas (прозрачный splash-движок)

## Ключевые возможности
- **Zero White Flash & Monochrome Google:** нативный тёмный WebView2 + CSS-инъекция под тёмно-монохромную тему Kuro
- **5-уровневая оптимизация памяти:** мягкий сон неактивных вкладок (`TrySuspend`), лимит renderer-процессов, очистка Working Set и живая телеметрия RAM в UI
- **Группы вкладок и Spotlight (`Ctrl+K`):** быстрый нечёткий поиск по вкладкам, закладкам, истории и командам
- **Kuro Shield:** встроенный блокировщик рекламы (вкл. YouTube), эвристика фишинга, SHA-256 + VirusTotal v3 проверка загрузок и URL
- **Режим чтения и скриншоты (`Ctrl+Shift+S`):** монохромный Reader Mode и нативные PNG-снимки страницы
- **Встроенный AI-чат:** поддержка Gemini и OpenAI-совместимых API с локальным шифрованием ключей (DPAPI + AES-256-GCM)
- **7 прозрачных интро-анимаций на рабочем столе** с точной multi-monitor привязкой (Инь-Ян, Затмение, Врата Kuro, Диафрагма, Волна, Катана, Чёрная дыра)
- **Автообновление через GitHub Releases** с проверкой `SHA256SUMS.txt`

## Требования для сборки (Windows x64)
- Rust toolchain (`rustup`, MSVC x64)
- Tauri CLI (`cargo install tauri-cli`)
- Microsoft Edge WebView2 Runtime (предустановлен в Windows 10/11)
- Windows SDK (`rc.exe` в `PATH`)

## Быстрый старт

1. Скопируйте `.env.example` в `.env` (опционально — админ-панель отключена по умолчанию в публичных сборках):
   ```bash
   cp .env.example .env
   ```

2. Запустите тесты Rust-ядра:
   ```bash
   cd src-tauri
   cargo test
   ```

3. Запустите в режиме разработки или соберите релиз (`.exe` + `.msi`):
   ```bash
   cargo tauri dev
   # или релизная сборка:
   cargo tauri build --bundles msi
   ```

> API-ключи VirusTotal и Gemini/OpenAI вводятся пользователем внутри настроек браузера («Защита») и шифруются локально через Windows DPAPI + AES-256-GCM — они никогда не хранятся в исходном коде.
