"""Сверка оригинальных SPDX без сборки и публикации."""
import tempfile
from pathlib import Path
from collect_source_catalog import Catalog
from verify_native_notices import verify_qt_platform_originals
with tempfile.TemporaryDirectory() as td:
    c=Catalog(Path(td)/"out");c.qt_platform_originals(Path(td))
    doc={"archives":c.archives,"materials":c.materials}
    assert verify_qt_platform_originals(doc)==3
    doc["materials"][0]["sha256"]="0"*64
    try:verify_qt_platform_originals(doc)
    except ValueError:pass
    else:raise AssertionError("Принят неверный хеш SPDX")
    print("QT_PLATFORM_ORIGINALS_SELFTEST_PASS",3,flush=True)
