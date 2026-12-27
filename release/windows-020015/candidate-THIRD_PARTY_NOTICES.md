# Сторонние компоненты PII Shield

Лицензионный комплект предварительного выпуска; не независимое юридическое заключение. Собственный комбинированный код под AGPL-3.0-only; MIT-уведомление docs_masked сохранено.

- Python 3.12.16 и OpenSSL 3.5.10: точный архив Python.
- PyMuPDF/MuPDF 1.28.2: вариант AGPLv3. Коммерческая лицензия не используется.
- Qt 6.12.1, PySide6/Shiboken6: LGPLv3/GPLv3, оригинальные платформенные реестры, исходники и уведомления прилагаются; совместимая замена проверена.
- lxml 6.2.1: BSD; libxml2, libxslt, libexslt, zlib и LGPL libiconv. Рецепт пересборки указан в BUILD.md.
- cryptography 51.0.1: Apache-2.0 или BSD-3-Clause; встроенные OpenSSL 4.1.1 и Rust-компоненты указаны в официальных реестрах производителя.
- PyInstaller 6.22.3: GPL с исключением для распространения собранных приложений; исходные уведомления приложены.
- MSVC Runtime: право распространения и выполнение применимых требований Microsoft подтверждены владельцем проекта; отдельное уведомление `LICENSES/MICROSOFT-RUNTIME.md`. Mesa/LLVM: оригинальные материалы версий 11.2.2 и 3.6.2 прилагаются.

LICENSES/evidence содержит точные материалы сборочного окружения. Наличие материала не означает включения всего пакета в приложение. Файловый SBOM и компонентный реестр дополняют друг друга. Потенциальные зависимости и неизвестные точные идентификаторы не выдаются за установленный состав.

LICENSES/native-catalog содержит проверенные материалы точных исходных архивов и ревизий, включая отдельные реестры производителей. `SBOM.components.spdx.json` и `LICENSES/native-catalog/components/component-inventory.json` описывают фактический состав комплекта и отдельно отмечают неподтверждённые встроенные компоненты. Каталог источников не равен составу runtime. Право распространения Microsoft DLL подтверждено владельцем; подробные доказательства доступны в точной ревизии сценариев сборки. Потенциальные зависимости не являются доказанной картой статической линковки.

## Где получить соответствующие исходники

Исходный код можно скачивать отдельно от программы, бесплатно. Для данной версии используйте именно указанные снимки и архивы, а не текущую ветку main стороннего проекта.

- [Core 0.1.0rc6](https://github.com/Herurg123/pii-shield-core/tree/2bca5ccdce805af6e074cd5bb8219a2bfac47f110d3e5a0c68ed2eb6ce2e3d68).
- [Desktop 0.20.015](https://github.com/Herurg123/pii-shield-desktop/tree/314003134a26214eec4a631063a324d5bd3eeae3e8da190863bd69a32fd4d4f4).
- [MuPDF 1.28.2: исходный архив](https://mupdf.com/downloads/archive/mupdf-1.28.2-source.tar.gz); [PyMuPDF 1.28.2: исходный пакет](https://files.pythonhosted.org/packages/a3/fb/b6761fa2d5266f2cdb24c3b91f4023070ab7848381417678e7a289a1d52a/pymupdf-1.28.2.tar.gz).
- [Qt 6.12.1: исходники модулей](https://download.qt.io/official_releases/qt/6.12/6.12.1/submodules/); [PySide6 6.12.1: исходный архив](https://download.qt.io/official_releases/QtForPython/pyside6/PySide6-6.12.1-src/pyside-setup-everywhere-src-6.12.1.tar.xz). Точные файлы и SHA-256 в реестре ниже. DLL и PYD остаются отдельными; пользователь вправе заменять их совместимыми модифицированными библиотеками. См. BUILD.md.
- [lxml 6.2.1: исходный пакет](https://files.pythonhosted.org/packages/7c/b6/bf9f4746ced527642368ca56a9afe7f8c640fbf672c0f3d64d90f3d4a11f/lxml-6.2.1.tar.gz); [рецепт нативной сборки и libiconv](https://github.com/lxml/libxml2-win-binaries/tree/09829d8af2e63fff6891c7b9e1627fa53cb921b7); [libiconv](https://github.com/winlibs/libiconv/tree/accac417318a3eef7402685a268cab8037e62ba1). Рецепт проверки модифицированной библиотеки в BUILD.md.
- [CPython 3.12.16](https://www.python.org/ftp/python/3.12.16/Python-3.12.16.tar.xz); [рецепт сборки Python](https://github.com/astral-sh/python-build-standalone/tree/f629dd15aab2fc16cfaf0ac089b620702e08d379).

В репозитории Releases точные входы находятся в файлах [source-inputs.json](source-inputs.json), [native-source-inputs.json](native-source-inputs.json), [evidence.json](evidence.json), [source-catalog-result.json](source-catalog-result.json). В собранном ZIP полные адреса, ревизии, SHA-256 и соответствующие оригинальные уведомления находятся в `LICENSES/native-catalog/source-catalog/material-index.json` и `LICENSES/wheel-inventory.json`. Реестр включает также бинарные доказательства и сборочные инструменты; они не заменяют соответствующие исходники. При недоступности источника до выпуска необходимо обеспечить эквивалентное бесплатное скачивание точной копии. Оригинальные обязательные тексты лицензий остаются в ZIP, а не заменяются ссылками.

pytest-timeout 2.4.0 (MIT) — только тестовая зависимость; не часть распространяемого EXE. [Исходники проекта](https://github.com/pytest-dev/pytest-timeout), [точные метаданные выпуска](https://pypi.org/project/pytest-timeout/2.4.0/#files).
