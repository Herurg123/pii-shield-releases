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
    # Официальный wheel уже загружен и проверен. Не пересобираем PyMuPDF,
    # а читаем только буквальные сведения производителя, не исполняя _build.py.
    import ast
    build_rows=[x for x in doc["materials"] if x["owner"].startswith("native-pymupdf-") and x["member"].endswith("/_build.py")]
    if len(build_rows)==1:
        tree=ast.parse((root/build_rows[0]["file"]).read_text(encoding="utf-8"))
        values={}
        for node in tree.body:
            if isinstance(node,ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name) and node.targets[0].id in ("mupdf_location","pymupdf_version","swig_version","pymupdf_git_id"):
                try: values[node.targets[0].id]=ast.literal_eval(node.value)
                except (ValueError,TypeError,SyntaxError): pass
        expected=next(x["url"] for x in source.read(source.ROOT/"native-source-inputs.json") if x["name"]=="mupdf-1.28.2-source.tar.gz")
        location=values.get("mupdf_location")
        # Не выводим абсолютные пути чужого сборочного компьютера.
        result={"pymupdf_version":values.get("pymupdf_version"),"swig_version":values.get("swig_version"),"source_url_matches":location==expected,"official_source_url":expected,"metadata_sha256":build_rows[0]["sha256"],"release_approved":False}
        if isinstance(location,str) and location.startswith(("https://mupdf.com/","https://www.mupdf.com/","https://github.com/ArtifexSoftware/")):result["declared_source_url"]=location
        print("PYMUPDF_OFFICIAL_BUILD_METADATA",json.dumps(result,ensure_ascii=True,sort_keys=True),flush=True)
    else:
        print("PYMUPDF_OFFICIAL_BUILD_METADATA_UNAVAILABLE",len(build_rows),flush=True)
    from release_review import load,provider_metadata
    plan,review=load(source.ROOT)
    need(not notices["qt_missing"],"Отсутствуют обязательные уведомления Qt")
    expected=json.loads((source.ROOT/"mupdf-expected.json").read_text(encoding="utf-8"))
    if review is not None: need(review["mupdf"]==expected,"Изменилось доказательство поставщика")
    provider_metadata(doc,lambda name:(root/name).read_bytes(),{"mupdf":expected})
    print("LICENSE_CATALOG_BYTES_PASS",json.dumps({"archives":len(doc["archives"]),"materials":len(seen),"unique_files":len(files),"release_approved":False}),flush=True)
    return doc
def prepare(out,observed=None,actual_native=None):
    out.mkdir(parents=True,exist_ok=False)
    source.main(out/"source-catalog")
    verify_catalog(out/"source-catalog")
    result=inventory.main(out/"components",observed,actual_native)
    from release_review import load
    plan,review=load(source.ROOT)
    need(result["release_approved"] is False and bool(result["pending"])==(review is None),"Некорректное состояние реестра")
    print("LICENSE_PACKAGING_INPUTS_PASS",flush=True)
    return result
if __name__=="__main__":
    with tempfile.TemporaryDirectory(prefix="pii-license-test-") as td: prepare(Path(td)/"licensing")
