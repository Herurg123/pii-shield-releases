"""Компонентный реестр точного кандидата: фактические внешние файлы и вложенные модули.
Не превращает список исходных архивов в утверждение о составе runtime.
"""
import ast, hashlib, json, os, re, sys, tempfile
from pathlib import Path, PurePosixPath
ROOT=Path(__file__).resolve().parent
def need(ok,msg):
    if not ok: raise ValueError(msg)
def read(path): return json.loads(path.read_text(encoding="utf-8"))
def literal(path,name):
    tree=ast.parse(path.read_text(encoding="utf-8"),filename=str(path))
    hits=[n.value for n in tree.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id==name for t in n.targets)]
    need(len(hits)==1,"Нет однозначной константы "+name)
    return ast.literal_eval(hits[0])
def emit(k,v): print(k,json.dumps(v,ensure_ascii=True,sort_keys=True),flush=True)
MODULES={"PySide6":"pyside6-essentials","shiboken6":"shiboken6","bs4":"beautifulsoup4","charset_normalizer":"charset-normalizer","cryptography":"cryptography","docx":"python-docx","et_xmlfile":"et-xmlfile","fitz":"pymupdf","pymupdf":"pymupdf","lxml":"lxml","markdownify":"markdownify","openpyxl":"openpyxl","six":"six","soupsieve":"soupsieve","typing_extensions":"typing-extensions","pii_shield":"pii-shield-core","pii_shield_windows":"pii-shield-desktop","_pyi_rth_utils":"pyinstaller"}
STDLIB=set("""__future__ _aix_support _compat_pickle _compression _markupbase _py_abc _pydatetime _pydecimal _strptime _threading_local argparse ast asyncio base64 bdb bisect bz2 calendar cgi cmd code codeop concurrent contextlib contextvars copy csv ctypes dataclasses datetime decimal difflib dis doctest email encodings fnmatch fractions ftplib getopt getpass gettext glob gzip hashlib hmac html http importlib inspect ipaddress json logging lzma mimetypes multiprocessing netrc nturl2path numbers opcode optparse pathlib pdb pickle pkgutil platform pprint py_compile pydoc pydoc_data queue quopri random runpy secrets selectors shlex shutil signal socket socketserver ssl statistics string stringprep struct subprocess sysconfig tarfile tempfile textwrap threading token tokenize tracemalloc tty typing unittest urllib uuid webbrowser xml xmlrpc zipfile zipimport""".split())
DROP={"_internal/PySide6/"+x+".dll" for x in ("Qt6Qml","Qt6QmlMeta","Qt6QmlModels","Qt6QmlWorkerScript","Qt6Quick")}
def owner_module(name,section):
    top=name.split(".")[0]
    if section=="carchive":
        if name=="launch_demo": return "pii-shield-desktop"
        if name=="PYZ.pyz": return "pyinstaller"
        if name.startswith(("pyimod","pyi_rth_","pyiboot")): return "pyinstaller"
    if top in MODULES: return MODULES[top]
    if top in STDLIB: return "cpython"
    raise ValueError("Не сопоставлен модуль "+name)
def owner_file(row,native):
    p=row["path"];name=PurePosixPath(p).name
    if row["native"]:
        x=native[p];need(x["source_equals_payload"],"Нативный источник не совпал")
        if re.fullmatch(r"(?i)(?:msvcp140(?:_[12])?|vcruntime140(?:_1)?)\.dll",name): return "msvc-runtime"
        if p=="_internal/PySide6/opengl32sw.dll": return "mesa"
        if p.startswith("_internal/PySide6/"):
            if name in ("Qt6Svg.dll","qsvg.dll","qsvgicon.dll"): return "qtsvg"
            if name in ("qicns.dll","qtga.dll","qtiff.dll","qwbmp.dll","qwebp.dll"): return "qtimageformats"
            if name.startswith("Qt6") or "/plugins/" in p: return "qtbase"
        if p=="_internal/pymupdf/mupdfcpp64.dll": return "mupdf"
        if x["origin"]=="python-installation":
            if name in ("libcrypto-3-x64.dll","libssl-3-x64.dll"): return "openssl-python"
            if name=="libffi-8.dll": return "libffi-python"
            return "cpython"
        if x["origin"]=="generated-pyinstaller-executable": return "pii-shield-desktop"
        matches={w["package"] for w in x["wheel_matches"]};need(len(matches)==1,"Неоднозначный wheel "+p)
        return next(iter(matches))
    if p=="_internal/base_library.zip": return "cpython"
    for prefix,owner in [("_internal/cryptography-","cryptography"),("_internal/docx/","python-docx"),("_internal/lxml/","lxml"),("_internal/pii_shield_windows/","pii-shield-desktop"),("_internal/PySide6/translations/","qttranslations")]:
        if p.startswith(prefix): return owner
    raise ValueError("Не сопоставлен внешний файл "+p)
def main(out, observed=None, actual_native=None):
    evidence=read(ROOT/"evidence.json");plan=read(ROOT/"plan.json");catalog=read(ROOT/"source-catalog-result.json")
    need(catalog["run"]==47746065030,"Неверное доказательство каталога")
    from distribution_inventory import dependency_baseline
    historical_runtime=dependency_baseline(evidence["runtime"],plan["version"])
    historical_native=dependency_baseline(evidence["native"],plan["version"])
    native={x["path"]:x for x in historical_native}
    outer=[x for x in historical_runtime if x["path"] not in DROP]
    if observed is None: print("HISTORICAL_BASELINE_ONLY_NOT_NEW_BINARY",flush=True)
    need(len(outer)==225 and sum(x["native"] for x in outer)==81,"Неверный внешний состав")
    need(set(native)=={x["path"] for x in historical_runtime if x["native"]},"Нативный реестр отличается")
    need(DROP<={x["path"] for x in evidence["runtime"]},"Не найдено точное исключение")
    if observed is not None:
        need(actual_native is not None and len(observed)==225 and len(actual_native)==81,"Неполный фактический состав")
        expected={x["path"]:x for x in outer};actual={x["path"]:x for x in observed}
        need(len(actual)==225 and set(actual)==set(expected),"Изменился внешний состав")
        mutable={"PII-Shield-v"+plan["version"]+".exe","_internal/base_library.zip"}
        need(all((actual[p]["bytes"],actual[p]["sha256"],actual[p]["native"])==(expected[p]["bytes"],expected[p]["sha256"],expected[p]["native"]) for p in actual if p not in mutable),"Изменился хеш зависимости")
        native={x["path"]:x for x in actual_native}
        need(len(native)==81 and set(native)=={x["path"] for x in observed if x["native"]},"Изменился нативный состав")
        outer=observed
    archive=literal(ROOT/"build_candidate_runtime.py","EXPECTED_ARCHIVE")
    files=[{"path":x["path"],"bytes":x["bytes"],"sha256":x["sha256"],"owner":owner_file(x,native),"native":x["native"]} for x in outer]
    rights=read(ROOT/"msvc-rights.json");proof=read(ROOT/"msvc-provenance-result.json")
    need(rights["status"]=="owner-confirmed" and rights["version"]=="0.20.011" and plan["version"] in ("0.20.011","0.20.012","0.20.013","0.20.014","0.20.015") and rights["release_approved"] is False,"Нет подтверждения прав для точной версии")
    need(proof["run"]==rights["provenance_run"]==47749366639,"Неверное доказательство происхождения")
    approved={x["path"]:x["sha256"] for x in rights["files"]}
    actual_msvc={x["path"]:x["sha256"] for x in files if x["owner"]=="msvc-runtime"}
    provenance=[x["data"] for x in proof["records"] if x["event"]=="MSVC_DLL_PROVENANCE"]
    need(len(rights["files"])==len(approved)==len(provenance)==10 and approved==actual_msvc=={x["path"]:x["sha256"] for x in provenance},"Изменился подтверждённый состав Microsoft DLL")
    need(all(x["signature"]["Status"]=="Valid" and any(y["normalized_equal"] and y["sections_equal"] and y["signature"]["Status"]=="Valid" for y in x["redist_comparisons"]) for x in provenance),"Не подтверждено происхождение Microsoft DLL")
    emit("MSVC_OWNER_RIGHTS_SCOPE_PASS",{"files":10,"status":"owner-confirmed","release_approved":False})
    modules=[{"section":section,"name":name,"owner":owner_module(name,section)} for section,names in archive.items() for name in names]
    need(len(modules)==709 and len({(x["section"],x["name"]) for x in modules})==len(modules),"Неверный состав вложенных модулей")
    wheels={x["name"]:x for x in evidence["wheels"]}
    sources={x["data"]["owner"]:x["data"] for x in catalog["records"] if x["kind"] in ("SOURCE_CATALOG_INPUT","SOURCE_CATALOG_GIT")}
    owners={x["owner"] for x in files+modules}
    meta={
      "pii-shield-core":("PII Shield Core","0.1.0rc6","AGPL-3.0-only",plan["sources"]["core"]["commit"]),
      "pii-shield-desktop":("PII Shield Desktop",plan["version"],"AGPL-3.0-only",plan["sources"]["desktop"]["commit"]),
      "cpython":("CPython","3.12.16","PSF-2.0","python-full"),
      "openssl-python":("OpenSSL (CPython)","3.5.10","Apache-2.0","python-full"),
      "libffi-python":("libffi (CPython)","3.8.2","MIT","python-build-standalone 20261201: exact downloads.json; PYTHON.json _ctypes"),
      "msvc-runtime":("Microsoft Visual C++ Runtime","14.44.35211.0","NOASSERTION","Точные бинарники Python/PySide6/Shiboken6; право подтверждено владельцем, отдельные условия Microsoft: LICENSES/MICROSOFT-RUNTIME.md; msvc-rights.json"),
      "mesa":("Mesa software OpenGL","11.2.2","NOASSERTION","native-mesa-11.2.2.tar.xz"),
      "mupdf":("MuPDF","1.28.2","AGPL-3.0-or-later","native-mupdf-1.28.2-source.tar.gz")}
    for owner in ("qtbase","qtimageformats","qtsvg","qttranslations"):
        meta[owner]=(owner,"6.12.1","LGPL-3.0-only OR GPL-3.0-only",owner)
    normalized={"beautifulsoup4":"MIT","markdownify":"MIT","pymupdf":"AGPL-3.0-or-later","pyinstaller":"NOASSERTION","pyside6-essentials":"LGPL-3.0-only OR GPL-3.0-only","shiboken6":"LGPL-3.0-only OR GPL-3.0-only"}
    direct=[]
    for owner in sorted(owners):
        if owner in meta:
            name,version,license,origin=meta[owner]
        else:
            need(owner in wheels,"Нет точного пакета "+owner)
            w=wheels[owner];name=owner;version=w["version"];license=normalized.get(owner,w["license_expression"] or w["license_field"] or "NOASSERTION")
            origin={"wheel":w["filename"],"sha256":w["sha256"],"license_metadata":w["license_expression"] or w["license_field"] or w["license_classifiers"]}
        direct.append({"id":owner,"name":name,"version":version,"license_declared":license,"source_evidence":origin,"outer_files":sum(x["owner"]==owner for x in files),"frozen_members":sum(x["owner"]==owner for x in modules),"scope":"confirmed-direct"})
    embedded=[]
    def add(id,parent,name,version,license,source,status):
        need(id not in {x["id"] for x in direct+embedded},"Повтор компонента "+id)
        embedded.append({"id":id,"parent":parent,"name":name,"version":version,"license_declared":license,"source_evidence":source,"scope":status})
    for name,version,lic,source in [("libiconv","1.19","LGPL-2.1-or-later","source-libiconv"),("libxml2","2.11.9","MIT","source-libxml2"),("libxslt","1.1.45","MIT","source-libxslt"),("libexslt","1.1.45","MIT","source-libxslt"),("zlib","1.4","Zlib","source-zlib")]:
        need(source in sources,"Нет точной исходной ревизии")
        add("lxml-"+name,"lxml",name,version,lic,source,"confirmed-native-link")
    add("mesa-llvm","mesa","LLVM","3.6.2","NOASSERTION","native-llvm-3.6.2.src.tar.xz","confirmed-native-version")
    add("cryptography-openssl-native","cryptography","OpenSSL","4.1.1","Apache-2.0","официальный sbom.json точного wheel","provider-declared")
    rust=[x["data"] for x in catalog["records"] if x["kind"]=="PROVIDER_COMPONENTS" and x["data"]["member"].endswith("cryptography-rust.cyclonedx.json")]
    need(len(rust)==1,"Нет точного реестра Rust")
    for x in rust[0]["components"]:
        if x["scope"]!="required": continue
        name=x["name"];version=x["version"];licenses=[s for s in x["licenses"] if s]
        source="cryptography" if name.startswith("cryptography-") else "crate-"+name.lower()+"-"+version.lower()
        need(source in sources,"Нет точного исходника Rust "+source)
        add("rust-"+name+"-"+version,"cryptography",name,version," OR ".join(licenses) or "NOASSERTION",source,"provider-declared-required")
    need(sum(x["scope"]=="provider-declared-required" for x in embedded)==33,"Не совпал реестр Rust")
    # Версии установлены по точному рецепту Windows CPython 3.12.16 и его исходникам.
    # Объектные файлы и связи подтверждены PYTHON.json, см. native-provenance-result.json.
    add("cpython-bzip2","cpython","bzip2","1.0.8","bzip2-1.0.6","PYTHON.json _bz2; downloads.json 20261201","provider-build-metadata")
    add("cpython-libmpdec","cpython","mpdecimal","2.5.1","BSD-2-Clause","PYTHON.json _decimal; CPython Modules/_decimal/libmpdec/mpdecimal.h","provider-build-metadata")
    add("cpython-expat","cpython","Expat","2.9.0","MIT","PYTHON.json _elementtree/pyexpat; CPython Modules/expat/expat.h","provider-build-metadata")
    add("cpython-liblzma","cpython","liblzma","5.8.4","0BSD","PYTHON.json _lzma; downloads.json 20261201","provider-build-metadata")
    add("cpython-zlib","cpython","zlib","1.4","Zlib","PYTHON.json core; Windows recipe pythoncore.vcxproj","provider-build-metadata")
    add("cpython-hacl","cpython","HACL*","bb3d0dc8d9d15a5cd51094d5b69e70aa09005ff0","NOASSERTION","PYTHON.json core Hacl_Hash objects; CPython Modules/_hacl/refresh.sh","provider-build-metadata")
    # Признаки встроенных компонентов из точных байтов, не подмена карты линковки.
    native_evidence=read(ROOT/"final-native-evidence.json")
    need(native_evidence["run"]==47773907152 and native_evidence["release_approved"] is False,"Нет доказательств нативной области")
    actual_hashes={x["path"]:x["sha256"] for x in files}
    need(len(native_evidence["binary"])==40 and all(actual_hashes.get(x["path"])==x["sha256"] for x in native_evidence["binary"]),"Изменились точные нативные бинарники")
    native_scope=native_evidence["scope"]
    need(len(native_scope["mupdf"]["thirdparty"])==16 and len(native_scope["qt"]["direct_qt_modules"])==6,"Изменилась нативная область")
    # BLAKE2 присутствует в точных объектах CPython: дополнительно фиксируем источник.
    add("cpython-blake2","cpython","BLAKE2", "CPython 3.12.16 vendored","NOASSERTION","PYTHON.json blake2b_impl/blake2s_impl; 29 дополнительных исходных уведомлений; final-native-evidence.json","provider-build-metadata")
    add("cpython-dtoa","cpython","dtoa (David M. Gay)", "CPython 3.12.16 vendored","NOASSERTION","PYTHON.json dtoa.obj; Python/dtoa.c; final-native-evidence.json","provider-build-metadata")
    add("cpython-dynamic-annotations","cpython","Dynamic Annotations", "CPython 3.12.16 vendored","NOASSERTION","PYTHON.json dynamic_annotations.obj; Python/dynamic_annotations.c; final-native-evidence.json","provider-build-metadata")
    qt=read(ROOT/"qt-platform-bom-result.json")
    need(qt["run"]==47774848191 and qt["release_approved"] is False,"Не подтверждён платформенный реестр Qt")
    need(len(qt["roots"])==26 and all(actual_hashes.get(x["path"])==x["sha256"] for x in qt["roots"]),"Изменились бинарники Qt")
    need(len(qt["attributions"])==49 and len({x["attribution"]["id"] for x in qt["attributions"]})==47,"Изменилась карта Qt")
    groups={}
    for x in qt["attributions"]:
        if x["scope"]=="build-support": continue
        a=x["attribution"]; key=(a["source"],a["id"])
        groups.setdefault(key,[]).append(x)
    for (parent,id),rows in sorted(groups.items()):
        a=rows[0]["attribution"]
        need(parent in owners and all(x["attribution"]==a for x in rows),"Неоднозначная атрибуция Qt")
        add("qt-"+parent+"-"+id,parent,a["name"],a["version"] or "NOASSERTION",a["spdx"] or "NOASSERTION",{"member":a["member"],"provider_packages":[x["package"] for x in rows],"report":"qt-platform-bom-result.json"},"provider-platform-dependency")
    mupdf_report=read(ROOT/"mupdf-source-scope-result.json")
    need(mupdf_report["run"]==47779866751 and mupdf_report["release_approved"] is False and set(mupdf_report["groups"])==set(native_scope["mupdf"]["thirdparty"]),"Нет точной области MuPDF")
    markers=next(x["markers"] for x in native_evidence["binary"] if x["path"]=="_internal/pymupdf/mupdfcpp64.dll")
    versions={"brotli":"1.2.0","cmark-gfm":"0.29.0 (базовая версия; точный суффикс не установлен)","freetype":"2.14.3","harfbuzz":"13.0.1","lcms2":"2.19","leptonica":"1.87.0","zlib":"1.3.2","zxing-cpp":"2.3.0"}
    # Лицензии, установленные по оригинальным текстам; остальные
    # остаются NOASSERTION до отдельного сопоставления.
    licenses={"brotli":"MIT","freetype":"FTL OR GPL-2.0-only","gumbo-parser":"Apache-2.0","lcms2":"MIT","tesseract":"Apache-2.0","zlib":"Zlib","zxing-cpp":"Apache-2.0"}
    for group,row in sorted(mupdf_report["groups"].items()):
        # Консервативный перечень всех 16 кандидатов; даже при отсутствии бинарной
        # сигнатуры не утверждаем, что библиотека исключена.
        add("mupdf-"+group,"mupdf",group,versions.get(group,"MuPDF 1.28.2 vendored; exact version NOASSERTION"),licenses.get(group,"NOASSERTION"),{"report":"mupdf-source-scope-result.json","source_group":group,"notice_members":[m["member"] for m in row["materials"] if m["already_selected"] or m["member"].endswith(("/FTL.TXT","/GPLv2.TXT"))],"project_counts":{k:x[group] for k,x in mupdf_report["projects"].items() if group in x},"binary_markers":markers.get(group,[])},"potential-native-link")
    # Каталог исходников Qt содержит также тесты, инструменты и код других ОС.
    # Не добавляем его целиком к фактическим компонентам, пока не доказана связь с бинарником.
    pending=[
      {"id":"qt-vendored","reason":"26 нормализованных PE совпали; 47 атрибуций графа поставщика; остаётся проверка исходных SPDX и итоговых уведомлений"},
      {"id":"mupdf-vendored","reason":"Все 16 потенциальных зависимостей учтены с проектами и уведомлениями; исходный sdist не содержит MuPDF, требуется подтверждение происхождения точного wheel и окончательная проверка лицензий"},
      {"id":"cpython-vendored","reason":"Основные компоненты Python сопоставлены с рецептом и объектными файлами; 88 точных исходных файлов HACL*, mpdecimal, Expat и 29 дополнительных файлов с уведомлениями CPython; 210 объектов ядра и 17 расширений сопоставлены в 47773907152; остаётся итоговая проверка"},
      {"id":"openssl-native","reason":"Оригинальные LICENSE.txt и AUTHORS.md обеих версий сверены, все 58 выбранных материалов получены; проверить итоговое включение и полноту уведомлений связанных компонентов"},
      {"id":"final-review","reason":"Окончательная проверка текстов, соответствующих исходников и точных байтов выпуска"}]
    from release_review import load
    _,review=load(ROOT)
    if review is not None: pending=[]
    result={"schema":1,"version":plan["version"],"core_commit":plan["sources"]["core"]["commit"],"desktop_commit":plan["sources"]["desktop"]["commit"],"scope":"Реестр фактического кандидата; вложенные сторонние компоненты с доказательством отдельно, неподтверждённые области открыты","outer":files,"frozen":modules,"components":direct+embedded,"native_scope_evidence":{"run":native_evidence["run"],"binary_markers":native_evidence["binary"],"mupdf_project_candidates":native_scope["mupdf"],"qt_direct_modules":native_scope["qt"]["direct_qt_modules"],"qt_platform":{"run":qt["run"],"roots":qt["roots"],"attribution_count":len(qt["attributions"])},"mupdf_source_scope":{"run":mupdf_report["run"],"candidate_count":len(mupdf_report["groups"])}},"pending":pending,"reviewed_for_draft":review is not None,"scope_notes":review["scope_notes"] if review is not None else [],"release_approved":False}
    out.mkdir(parents=True,exist_ok=False)
    (out/"component-inventory.json").write_text(json.dumps(result,ensure_ascii=False,sort_keys=True,indent=2)+"\n",encoding="utf-8")
    def spdxid(id): return "SPDXRef-"+re.sub(r"[^a-zA-Z0-9.-]","-",id)
    packages=[];relations=[]
    for x in direct+embedded:
        id=spdxid(x["id"])
        packages.append({"name":x["name"],"SPDXID":id,"versionInfo":x["version"],"downloadLocation":"NOASSERTION","filesAnalyzed":False,"licenseDeclared":x["license_declared"] if "LicenseRef-" not in x["license_declared"] else "NOASSERTION","licenseConcluded":"NOASSERTION","copyrightText":"NOASSERTION","comment":x["scope"]+"; см. component-inventory.json"})
        if "parent" in x: relations.append({"spdxElementId":spdxid(x["parent"]),"relationshipType":"DEPENDS_ON" if x["scope"] in ("provider-platform-dependency","potential-native-link") else "CONTAINS","relatedSpdxElement":id})
        elif x["id"]!="pii-shield-desktop": relations.append({"spdxElementId":"SPDXRef-pii-shield-desktop","relationshipType":"CONTAINS","relatedSpdxElement":id})
    relations.append({"spdxElementId":"SPDXRef-DOCUMENT","relationshipType":"DESCRIBES","relatedSpdxElement":"SPDXRef-pii-shield-desktop"})
    import datetime
    doc={"spdxVersion":"SPDX-2.3","dataLicense":"CC0-1.0","SPDXID":"SPDXRef-DOCUMENT","name":"PII Shield Windows component inventory (candidate)","documentNamespace":"https://github.com/Herurg123/pii-shield-releases/spdx/components/"+hashlib.sha256((out/"component-inventory.json").read_bytes()).hexdigest(),"creationInfo":{"created":datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),"creators":["Tool: PII Shield component inventory"]},"documentComment":"Реестр фактических файлов, компонентов поставщиков и потенциальных зависимостей. Не подтверждает все статические связи. Отдельный допуск владельца обязателен." if review is not None else "Неполный компонентный реестр: неподтверждённые встроенные компоненты перечислены отдельно. Не лицензионный допуск.","packages":packages,"relationships":relations}
    (out/"SBOM.components.spdx.json").write_text(json.dumps(doc,ensure_ascii=False,sort_keys=True,indent=2)+"\n",encoding="utf-8")
    emit("COMPONENT_INVENTORY_PASS",{"outer":len(files),"native":sum(x["native"] for x in files),"frozen":len(modules),"direct":len(direct),"embedded":len(embedded),"pending":len(pending),"release_approved":False})
    emit("COMPONENT_ROWS",direct+embedded)
    emit("COMPONENT_PENDING",pending)
    return result
if __name__=="__main__":
    with tempfile.TemporaryDirectory() as td: main(Path(td)/"inventory")
