# Компоненты PSVPN 2.0.0

Собственный код PSVPN распространяется по GNU GPL v3 (`GPL-3.0-only`, файл `LICENSE`). В дистрибутиве `PSVPN-source.zip` содержит исходники и скрипты сборки. Исходные лицензии и уведомления сторонних авторов сохраняются.

## Движок шлюза

Основа — [pcap2socks 0.6.2](https://github.com/zhxie/pcap2socks/tree/v0.6.2), Copyright (c) 2020 Xie Zhihao, MIT. Оригинальная лицензия: `engine/LICENSE`, в сборке `vendor/psvpn-engine/LICENSE`. Изменения PSVPN (2026): захват и передача Ethernet через отдельные дескрипторы, фильтр для одной консоли, диагностика ARP, виртуальный DNS и восстановление UDP-сессий SOCKS5. Исходники в `engine/`. Версии зависимостей закреплены в `engine/Cargo.lock`.

В сборку входят `licenses/Rust.txt` (лицензии зависимостей), `licenses/Rust-stdlib.html` (стандартная библиотека Rust), исходные архивы `.crate` и снимок netifs-rs из Git в каталоге `third-party/` архива исходников. Для `windows_x86_64_msvc` используются лицензии проекта windows-rs из `windows-sys` той же версии.

## Xray

[Xray-core v26.12.22](https://github.com/XTLS/Xray-core/tree/v26.12.22) запускается как отдельный процесс. Используется неизменённый `xray.exe` из [официального релиза](https://github.com/XTLS/Xray-core/releases/tag/v26.12.22), MPL 2.0. Лицензия — `vendor/xray/LICENSE`. Исходники соответствующей версии включены в `third-party/Xray-core-v26.12.22.zip` и [доступны у разработчика](https://github.com/XTLS/Xray-core/archive/refs/tags/v26.12.22.zip).

`licenses/Xray.txt` содержит уведомления Go и модулей Xray со ссылками на исходники. Включены оригинальные архивы `xtls/reality` и `gopher-luar` (MPL 2.0), `juju/ratelimit` (LGPLv3 с исключением для линковки). Для `juju/ratelimit` применяются условия и исключение в приложенном LICENSE этого модуля; текст GPLv3 находится в корне сборки. [Исходники Go 1.27.5](https://github.com/golang/go/tree/go1.27.5).

## Установка

- [NSIS 3.13](https://nsis.sourceforge.io/), Copyright 1999–2026 Contributors. Сжатие zlib, лицензия zlib/libpng. Уведомления: `licenses/NSIS.txt`.
- Клиент Rust/Win32: зависимости закреплены в `client/Cargo.lock`. Уведомления для клиента и движка собраны в `licenses/Rust.txt`.
- [Npcap](https://npcap.com/#download) — отдельный продукт Nmap Software LLC. Драйвер, его установщик, DLL и SDK в дистрибутив не включены. Вы самостоятельно загружаете и устанавливаете Npcap по [условиям разработчика](https://github.com/nmap/npcap/blob/master/LICENSE). Для бесплатной версии действуют ограничения, в частности по числу компьютеров и пользователей. Для распространения драйвера требуется разрешение Nmap. Сборка использует импортные библиотеки Npcap SDK. Уведомления для libpcap, WinPcap и radiotap: `licenses/Npcap-Third-Party.pdf` и [документ Nmap](https://github.com/nmap/npcap/blob/master/docs/Npcap-Third-Party-Open-Source.pdf).
