# Сборка PII Shield Windows x64

Core 0.1.0rc6: https://github.com/Herurg123/pii-shield-core/tree/059be7888be755a6efe42e78688aa67af7457da0d86f32ef3da947e0645dc45f

Desktop 0.20.015: https://github.com/Herurg123/pii-shield-desktop/tree/454f7efc50c6cfdcc3ea9256f00a03a42aa62f4db342fdfbe8b5af108690b9d0

Python 3.12.16 x64 из python-build-standalone 20261201, SHA-256 67d952ecde2c1e0b8d1ccc2912944e44399a7b6d67e5d23184d63c8ae6e8f4fa. Точный набор wheel и исходных материалов в LICENSES/wheel-inventory.json. Сборка из чистых публичных исходников, PyInstaller 6.22.3 onedir, без UPX и посторонних каталогов PATH. Инвентарь фактического результата в LICENSES/runtime-inventory.json.

Сценарии сборки и пересборки доступны в точном коммите публичного репозитория Releases, указанном в конце файла. Для получения соответствующих исходников используйте точные ссылки, ревизии и SHA-256 из LICENSES/native-catalog/source-catalog/material-index.json, включая исходные архивы и рецепт CPython, MuPDF, Qt/PySide6, OpenSSL, Rust и libiconv.

Qt/PySide6/Shiboken6 располагаются в заменяемых отдельных DLL/PYD. Изменённые библиотеки должны иметь совместимый ABI и ожидаемые имена. Не ограничиваются права, предоставленные LGPL/GPL. Проверка замены на совместимой библиотеке прошла; платформенные исходники и уведомления поставщика приведены в лицензионном комплекте.

lxml Windows: точный upstream build https://github.com/lxml/lxml/actions/runs/46260964995/job/141366687176 ; рецепт нативных библиотек https://github.com/lxml/libxml2-win-binaries/tree/09829d8af2e63fff6891c7b9e1627fa53cb921b7 . Техническая возможность пересборки с изменённой libiconv подтверждена: https://github.com/Herurg123/pii-shield-releases/actions/runs/47745036843 . Рецепт: release/windows-020015/relink_lxml.py; исходники всех четырёх библиотек закреплены в нём. Проверка не заменяет окончательный комплект соответствующих исходников и лицензионных уведомлений.

Использованы неизменённые официальные wheel. Сведения о происхождении PyMuPDF 1.28.2 из _build.py подтверждают указанный официальный архив MuPDF. Не требуется побайтовое воспроизведение сборки поставщика. Ограничения состава указаны в итоговом компонентном реестре и THIRD_PARTY_NOTICES.md. Отчёты проверки и приёмки доступны в точной ревизии сценариев сборки, указанной в конце файла; промежуточные отчёты в пользовательский архив не включаются. Ссылки на соответствующие исходники доступны бесплатно отдельно от ZIP.

Дополнительный wheel pytest-timeout 2.4.0 (MIT) используется только в испытательных окружениях: 14382 байта, SHA-256 c42667e5cdadb151aeb5b26d114aff6bdf5a907f176a007a30b940d3d865b5c2. Он не включается в окружение сборки EXE. Точный рецепт содержит 39 stage-файлов, отдельный legacy, установленный Core/Stage32 и полные проверки Desktop.
