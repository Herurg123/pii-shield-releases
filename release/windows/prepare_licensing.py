"""Проверка комплекта материалов до упаковки. Не публикует бинарники."""
import hashlib, json, os, re, tempfile
from pathlib import Path, PurePosixPath
import collect_source_catalog as source
import build_component_inventory as inventory
from verify_native_notices import verify_bytes,verify_qt_mupdf_notices,verify_qt_platform_originals,verify_mupdf_group_materials

def need(ok,msg):
    if not ok: raise ValueError(msg)
def verify_catalog(root):
    doc=json.loads((root/"material-index.json").read_text(encoding="utf-8"))
    seen=set();files=set()
    for x in doc["materials"]:
        rel=x["file"];p=PurePosixPath(rel)
        need(p.parts[0]=="materials" and len(p.parts)==3 and all(re.fullmatch(r"[a-zA-Z0-9._-]+",i) and i not in (".","..") and i==i.rstrip(". ") for i in p.parts),"Небезопасный путь материала")
        f=root.joinpath(*p.parts)
        need(f.is_file() and not f.is_symlink(),"Нет материала")
        data=f.read_bytes()
        need(len(data)==x["bytes"] and hashlib.sha256(data).hexdigest()==x["sha256"],"Изменились байты материала")
        key=(x["owner"],x["member"]);need(key not in seen,"Повтор материала");seen.add(key);files.add(rel)
    actual={p.relative_to(root).as_posix() for p in (root/"materials").rglob("*") if p.is_file()}
    need(actual==files,"Лишние файлы материалов")
    owners={x["owner"] for x in doc["materials"]}
    required={"native-openssl-4.1.1.tar.gz","native-openssl-3.5.10.tar.gz","native-mupdf-1.28.2-source.tar.gz","source-libiconv","source-libxml2","source-libxslt","source-zlib","python-full","qtbase","pyside","recipe-cpython","native-cpython-3.12.16.tar.xz","native-bzip2-1.0.8.tar.gz","native-libffi-3.8.2.tar.gz","native-xz-5.8.4.tar.gz","native-zlib-1.4.tar.gz"}
    need(required<=owners,"Отсутствует обязательный источник")
    need(len(doc["archives"])==92 and len(seen)>=970,"Неполный каталог")
    need(verify_qt_platform_originals(doc)==3,"Не хватает платформенных SPDX Qt")
    groups=verify_mupdf_group_materials(doc,json.loads((Path(__file__).resolve().parent/"mupdf-source-scope-result.json").read_text(encoding="utf-8")))
    print("MUPDF_GROUP_MATERIALS_PASS",json.dumps(groups,sort_keys=True),flush=True)
    verify_bytes(root,doc,json.loads((Path(__file__).resolve().parent/"native-provenance-result.json").read_text(encoding="utf-8")))
    notices=verify_qt_mupdf_notices(doc,json.loads((root/"qt-attribution-index.json").read_text(encoding="utf-8")))
    print("QT_MUPDF_NOTICES_PASS",json.dumps(notices,ensure_ascii=True,sort_keys=True),flush=True)
    print("LICENSE_CATALOG_BYTES_PASS",json.dumps({"archives":len(doc["archives"]),"materials":len(seen),"unique_files":len(files),"release_approved":False}),flush=True)
    return doc
def prepare(out,observed=None,actual_native=None):
    out.mkdir(parents=True,exist_ok=False)
    source.main(out/"source-catalog")
    verify_catalog(out/"source-catalog")
    result=inventory.main(out/"components",observed,actual_native)
    need(result["release_approved"] is False and result["pending"],"Кандидат не может сам себе выдать допуск")
    print("LICENSE_PACKAGING_INPUTS_PASS",flush=True)
    return result
if __name__=="__main__":
    with tempfile.TemporaryDirectory(prefix="pii-license-test-") as td: prepare(Path(td)/"licensing")
