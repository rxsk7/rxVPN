# zapret-flowseal.zip

Стратегии и списки из [Flowseal/zapret-discord-youtube](https://github.com/Flowseal/zapret-discord-youtube)
версии 1.10.4 (MIT, © bol-van, © Flowseal — LICENSE.txt внутри архива): `general*.bat`, `lists/*.txt`,
`bin/*.bin`. **Без исполняемых файлов**: winws.exe / cygwin1.dll / WinDivert.dll / WinDivert64.sys сюда
не входят — rxvpn качает официальный движок bol-van/zapret с GitHub и сверяет SHA-256.

Пересобрать из распакованного релиза Flowseal: взять те же файлы, остальное не нужно.

## wintun-amd64

`wintun.bin` — неизменённый x64 `wintun.dll` из комплекта rxVPN 0.20.0. При установке ядра Xray на Windows x64 клиент записывает библиотеку под именем `wintun.dll` вместе с `LICENSE-Wintun`. Это работает и при обновлении одним EXE. SHA-256 закреплён в `protect::KNOWN` и проверяется тестом `core_zip_only_known_files`.
