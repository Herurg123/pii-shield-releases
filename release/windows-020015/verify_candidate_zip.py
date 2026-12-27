"""Независимая сверка готового ZIP с внешним манифестом и реестрами.
Не извлекает и не исполняет содержимое. Не выдаёт разрешение на выпуск.
"""
import hashlib, io, json, re, stat, sys, tempfile, zipfile
from pathlib import Path, PureWindowsPath
EXPECTED_BASE_LIBRARY = {"posixpath.pyc":17815,"abc.pyc":8042,"types.pyc":14903,"enum.pyc":80472,"functools.pyc":40570,"io.pyc":4109,"copyreg.pyc":7388,"_collections_abc.pyc":46170,"linecache.pyc":6529,"codecs.pyc":42585,"weakref.pyc":31287,"warnings.pyc":23799,"traceback.pyc":51502,"heapq.pyc":18092,"sre_compile.pyc":609,"reprlib.pyc":10315,"genericpath.pyc":6805,"encodings/zlib_codec.pyc":4277,"encodings/uu_codec.pyc":4626,"encodings/utf_8_sig.pyc":6764,"encodings/utf_8.pyc":2127,"encodings/utf_7.pyc":2068,"encodings/utf_32_le.pyc":2040,"encodings/utf_32_be.pyc":2040,"encodings/utf_32.pyc":7668,"encodings/utf_16_le.pyc":2147,"encodings/utf_16_be.pyc":2147,"encodings/utf_16.pyc":7775,"encodings/unicode_escape.pyc":2542,"encodings/undefined.pyc":2535,"encodings/tis_620.pyc":3201,"encodings/shift_jisx0213.pyc":1991,"encodings/shift_jis_2004.pyc":1991,"encodings/shift_jis.pyc":1980,"encodings/rot_13.pyc":4400,"encodings/raw_unicode_escape.pyc":2562,"encodings/quopri_codec.pyc":3177,"encodings/punycode.pyc":9420,"encodings/ptcp154.pyc":3233,"encodings/palmos.pyc":3139,"encodings/oem.pyc":1884,"encodings/mbcs.pyc":2071,"encodings/mac_turkish.pyc":3152,"encodings/mac_romanian.pyc":3159,"encodings/mac_roman.pyc":3149,"encodings/mac_latin2.pyc":3292,"encodings/mac_iceland.pyc":3151,"encodings/mac_greek.pyc":3132,"encodings/mac_farsi.pyc":3092,"encodings/mac_cyrillic.pyc":3148,"encodings/mac_croatian.pyc":3158,"encodings/mac_arabic.pyc":13175,"encodings/latin_1.pyc":2522,"encodings/kz1048.pyc":3126,"encodings/koi8_u.pyc":3149,"encodings/koi8_t.pyc":3074,"encodings/koi8_r.pyc":3163,"encodings/johab.pyc":1972,"encodings/iso8859_9.pyc":3111,"encodings/iso8859_8.pyc":3150,"encodings/iso8859_7.pyc":3119,"encodings/iso8859_6.pyc":3156,"encodings/iso8859_5.pyc":3112,"encodings/iso8859_4.pyc":3111,"encodings/iso8859_3.pyc":3118,"encodings/iso8859_2.pyc":3111,"encodings/iso8859_16.pyc":3118,"encodings/iso8859_15.pyc":3116,"encodings/iso8859_14.pyc":3137,"encodings/iso8859_13.pyc":3119,"encodings/iso8859_11.pyc":3210,"encodings/iso8859_10.pyc":3116,"encodings/iso8859_1.pyc":3111,"encodings/iso2022_kr.pyc":1987,"encodings/iso2022_jp_ext.pyc":1996,"encodings/iso2022_jp_3.pyc":1991,"encodings/iso2022_jp_2004.pyc":1998,"encodings/iso2022_jp_2.pyc":1991,"encodings/iso2022_jp_1.pyc":1991,"encodings/iso2022_jp.pyc":1987,"encodings/idna.pyc":9903,"encodings/hz.pyc":1966,"encodings/hp_roman8.pyc":3313,"encodings/hex_codec.pyc":2988,"encodings/gbk.pyc":1968,"encodings/gb2312.pyc":1974,"encodings/gb18030.pyc":1976,"encodings/euc_kr.pyc":1974,"encodings/euc_jp.pyc":1974,"encodings/euc_jisx0213.pyc":1986,"encodings/euc_jis_2004.pyc":1986,"encodings/cp950.pyc":1972,"encodings/cp949.pyc":1972,"encodings/cp932.pyc":1972,"encodings/cp875.pyc":3109,"encodings/cp874.pyc":3240,"encodings/cp869.pyc":13228,"encodings/cp866.pyc":13698,"encodings/cp865.pyc":13285,"encodings/cp864.pyc":13326,"encodings/cp863.pyc":13281,"encodings/cp862.pyc":13518,"encodings/cp861.pyc":13285,"encodings/cp860.pyc":13260,"encodings/cp858.pyc":12840,"encodings/cp857.pyc":12671,"encodings/cp856.pyc":3174,"encodings/cp855.pyc":13658,"encodings/cp852.pyc":13345,"encodings/cp850.pyc":12870,"encodings/cp775.pyc":13329,"encodings/cp737.pyc":13691,"encodings/cp720.pyc":3209,"encodings/cp500.pyc":3112,"encodings/cp437.pyc":13289,"encodings/cp424.pyc":3142,"encodings/cp273.pyc":3098,"encodings/cp1258.pyc":3144,"encodings/cp1257.pyc":3146,"encodings/cp1256.pyc":3138,"encodings/cp1255.pyc":3160,"encodings/cp1254.pyc":3141,"encodings/cp1253.pyc":3152,"encodings/cp1252.pyc":3139,"encodings/cp1251.pyc":3136,"encodings/cp1250.pyc":3139,"encodings/cp1140.pyc":3102,"encodings/cp1125.pyc":13656,"encodings/cp1026.pyc":3116,"encodings/cp1006.pyc":3188,"encodings/cp037.pyc":3112,"encodings/charmap.pyc":3885,"encodings/bz2_codec.pyc":4346,"encodings/big5hkscs.pyc":1980,"encodings/big5.pyc":1970,"encodings/base64_codec.pyc":3001,"encodings/ascii.pyc":2510,"encodings/aliases.pyc":12388,"encodings/__init__.pyc":5755,"sre_parse.pyc":605,"os.pyc":44839,"collections/abc.pyc":229,"collections/__init__.pyc":73430,"keyword.pyc":1021,"re/_parser.pyc":41941,"re/_constants.pyc":5281,"re/_compiler.pyc":26473,"re/_casefix.pyc":1796,"re/__init__.pyc":17978,"sre_constants.pyc":612,"ntpath.pyc":26096,"locale.pyc":59466,"operator.pyc":17630,"_weakrefset.pyc":11832,"stat.pyc":5223}
def need(ok,msg):
    if not ok: raise ValueError(msg)
def sha(b): return hashlib.sha256(b).hexdigest()
def decode(raw):
    def pairs(xs):
        result={}
        for k,v in xs:
            need(k not in result,"Повтор ключа JSON");result[k]=v
        return result
    return json.loads(raw,object_pairs_hook=pairs)
def path_key(name):
    parts=name.split("/")
    need(name and len(name)<=512 and all(p not in ("",".","..") and p==p.rstrip(". ") and not PureWindowsPath(p).is_reserved() and not any(ord(c)<32 or c in '\\:<>|?*"' for c in p) for p in parts),"Небезопасный путь")
    key=name.casefold()
    need(not any(p in (".git",".env","pii-shield-data","writer.lock") or p.startswith(".env.") or p.endswith(".pii") for p in key.split("/")),"Закрытый путь")
    return key
def zip_rows(z,limit=2*1024**3):
    result={};seen=set();total=0
    for i in z.infolist():
        key=path_key(i.filename);need(key not in seen,"Коллизия пути");seen.add(key)
        need(not i.is_dir() and not i.flag_bits&1 and stat.S_IFMT(i.external_attr>>16) in (0,stat.S_IFREG) and not (i.create_system==0 and i.external_attr&0x400),"Недопустимый тип ZIP")
        total+=i.file_size;need(total<=limit and len(seen)<=20000,"Слишком большой ZIP")
        with z.open(i) as f:
            h=hashlib.sha256();n=0
            while chunk:=f.read(1024*1024):
                h.update(chunk);n+=len(chunk);need(n<=i.file_size,"Лишние байты")
        need(n==i.file_size,"Размер записи отличается");result[i.filename]=(n,h.hexdigest())
    need(result,"Пустой ZIP")
    return result
def rows(items):
    result={}
    for x in items:
        p=x["path"];path_key(p)
        need(p not in result and isinstance(x["bytes"],int) and x["bytes"]>=0 and re.fullmatch(r"[a-f0-9]{64}",x["sha256"]),"Неверная запись манифеста")
        result[p]=(x["bytes"],x["sha256"])
    return result
def verify(archive,manifest):
    m=decode(manifest.read_bytes())
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    from release_review import load,provider_metadata
    root=Path(__file__).resolve().parent
    plan,review=load(root,verify_pins=True)
    from distribution_inventory import check_public_component,check_layout,no_control,SPDX_NAME,SCOPE,evidence_root,dependency_baseline
    with archive.open("rb") as f: digest=hashlib.file_digest(f,"sha256").hexdigest()
    need(m["archive_sha256"]==digest,"Хеш ZIP отличается")
    need(m["version"]==plan["version"]=="0.20.015" and m["core_commit"]==plan["sources"]["core"]["commit"] and m["desktop_commit"]==plan["sources"]["desktop"]["commit"] and all(re.fullmatch(r"[a-f0-9]{64}",m[k]) for k in ("core_commit","desktop_commit")),"Неверные исходники")
    need(re.fullmatch(r"[0-9a-f]{64}",m["orchestrator_commit"]),"Нет точного сценария")
    with zipfile.ZipFile(archive) as z:
        actual=zip_rows(z)
        need(actual==rows(m["files"]),"Содержимое не совпадает с манифестом")
        def obj(name):
            need(name in actual and actual[name][0]<=16*1024**2,"Отсутствует реестр или превышен лимит")
            return decode(z.read(name))
        exe="PII-Shield-v"+m["version"]+".exe"
        runtime={p:v for p,v in actual.items() if p==exe or p.startswith("_internal/")}
        need(len(runtime)==225 and exe in runtime,"Неверный внешний состав")
        base="LICENSES/native-catalog/"
        component=obj(base+"components/component-inventory.json")
        check_public_component(component,plan,m["orchestrator_commit"])
        need(rows(component["outer"])==runtime and len(component["frozen"])==709 and len(component["components"])>=138,"Реестр компонентов не соответствует ZIP")
        from build_component_inventory import literal,owner_module
        expected_archive=literal(root/"build_candidate_runtime.py","EXPECTED_ARCHIVE")
        expected_frozen={(section,name,owner_module(name,section)) for section,names in expected_archive.items() for name in names}
        need(len(expected_frozen)==709 and {(x["section"],x["name"],x["owner"]) for x in component["frozen"]}==expected_frozen,"Неверный точный состав вложенных модулей")
        if review is not None:
            need("Не предназначен для распространения до окончательного допуска".encode() not in z.read("README.md"),"В комплекте осталось описание кандидата")
        # Доказательства приёмки читаются из точного закреплённого сценария,
        # а не из пользовательского архива. Проверки не исключаются.
        def report(name):
            need("/" not in name and "\\" not in name,"Неверный путь доказательства")
            return decode((root/name).read_bytes())
        need(component["core_commit"]==m["core_commit"] and component["desktop_commit"]==m["desktop_commit"],"Неверный снимок реестра")
        rights=report("msvc-rights.json");proof=report("msvc-provenance-result.json")
        need(rights["status"]=="owner-confirmed" and rights["version"]=="0.20.011" and m["version"] in ("0.20.011","0.20.012","0.20.013","0.20.014","0.20.015") and rights["release_approved"] is False and proof["run"]==rights["provenance_run"]==47749366639,"Нет подтверждения прав Microsoft")
        approved={x["path"]:x["sha256"] for x in rights["files"]}
        msvc={x["path"]:x["sha256"] for x in component["outer"] if x["owner"]=="msvc-runtime"}
        provenance=[x["data"] for x in proof["records"] if x["event"]=="MSVC_DLL_PROVENANCE"]
        need(len(rights["files"])==len(approved)==len(provenance)==10 and approved==msvc=={x["path"]:x["sha256"] for x in provenance} and all(runtime[p][1]==h for p,h in approved.items()),"Неверный комплект Microsoft DLL")
        need(all(x["signature"]["Status"]=="Valid" and any(y["normalized_equal"] and y["sections_equal"] and y["signature"]["Status"]=="Valid" for y in x["redist_comparisons"]) for x in provenance),"Не подтверждено происхождение")
        need("LICENSES/MICROSOFT-RUNTIME.md" in actual and all(url.encode() in z.read("LICENSES/MICROSOFT-RUNTIME.md") for url in rights["terms"]),"Нет уведомления Microsoft")
        catalog=obj(base+"source-catalog/material-index.json")
        no_control(catalog)
        baseline={x["path"]:(x["bytes"],x["sha256"]) for x in dependency_baseline(report("evidence.json")["runtime"],m["version"])}
        drop={"_internal/PySide6/"+n+".dll" for n in ("Qt6Qml","Qt6QmlMeta","Qt6QmlModels","Qt6QmlWorkerScript","Qt6Quick")}
        need(set(runtime)==set(baseline)-drop and all(runtime[p]==baseline[p] for p in runtime if p not in {exe,"_internal/base_library.zip"}),"Изменились байты или состав закреплённых зависимостей")
        check_layout(actual,runtime,catalog,report("evidence.json"))
        for name in ("LICENSES/runtime-inventory.json","LICENSES/wheel-inventory.json"):
            no_control(obj(name))
        need(rows(obj("LICENSES/runtime-inventory.json")["files"])==runtime,"Фактический файловый реестр отличается")
        native_report=report("final-native-evidence.json")
        need(native_report["run"]==47773907152 and native_report["release_approved"] is False and len(native_report["binary"])==40 and all(runtime[x["path"]][1]==x["sha256"] for x in native_report["binary"]),"Изменились точные нативные бинарники")
        need(len(catalog["archives"])==92 and len(catalog["materials"])>=1147,"Неполный каталог")
        links=z.read("THIRD_PARTY_NOTICES.md").decode("utf-8")
        need(m["orchestrator_commit"] in links and m["core_commit"] in links and m["desktop_commit"] in links,"Нет ссылок на точные исходники")
        for row in catalog["archives"]:
            if "repository" in row:
                url="https://github.com/"+row["repository"]+"/tree/"+row["commit"]
                need(url in links,"Нет ссылки на точную ревизию "+row["owner"])
            else:
                need(row["url"] in links and row["sha256"] in links,"Нет ссылки и хеша источника "+row["owner"])
        print("SOURCE_LINKS_IN_ZIP_PASS",len(catalog["archives"]),flush=True)
        # Режим Python -I исключает каталог сценария из sys.path.
        import importlib.util
        spec=importlib.util.spec_from_file_location("verify_native_notices",Path(__file__).resolve().with_name("verify_native_notices.py"))
        need(spec is not None and spec.loader is not None,"Нет сценария проверки уведомлений")
        notices=importlib.util.module_from_spec(spec);spec.loader.exec_module(notices)
        need(notices.verify_qt_platform_originals(catalog)==3,"Не хватает платформенных SPDX Qt")
        qt_report=report("qt-platform-bom-result.json")
        need(qt_report["run"]==47774848191 and len(qt_report["roots"])==26 and all(runtime[x["path"]][1]==x["sha256"] for x in qt_report["roots"]),"Платформенная карта Qt не совпала с ZIP")
        mupdf_groups=notices.verify_mupdf_group_materials(catalog,report("mupdf-source-scope-result.json"))
        print("INDEPENDENT_MUPDF_GROUP_MATERIALS_PASS",json.dumps(mupdf_groups,sort_keys=True),flush=True)
        native_notice_status=notices.verify_native_notices(catalog,report("native-provenance-result.json"))
        qt_mupdf_status=notices.verify_qt_mupdf_notices(catalog,obj(base+"source-catalog/qt-attribution-index.json"))
        need(not qt_mupdf_status["qt_missing"],"Отсутствуют обязательные уведомления Qt")
        expected=report("mupdf-expected.json")
        if review is not None: need(review["mupdf"]==expected,"Изменилось доказательство поставщика")
        provider_metadata(catalog,lambda name:z.read(base+"source-catalog/"+name),{"mupdf":expected})
        print("INDEPENDENT_QT_MUPDF_NOTICES_PASS",json.dumps(qt_mupdf_status,sort_keys=True),flush=True)
        print("INDEPENDENT_NATIVE_NOTICES_PASS",json.dumps(native_notice_status,sort_keys=True),flush=True)
        materials={}
        for x in catalog["materials"]:
            p=base+"source-catalog/"+x["file"];path_key(p)
            v=(x["bytes"],x["sha256"])
            need(actual.get(p)==v and (p not in materials or materials[p]==v),"Не совпал материал")
            materials[p]=v
        need(set(materials)=={p for p in actual if p.startswith(base+"source-catalog/materials/")},"Лишний материал")
        sbom=obj("SBOM.components.spdx.json")
        need(z.read("SBOM.components.spdx.json")==z.read(base+"components/SBOM.components.spdx.json") and len(sbom["packages"])==len(component["components"]),"Компонентный SPDX отличается")
        need(sbom["name"]==SPDX_NAME and sbom["documentComment"]==SCOPE and sbom["documentNamespace"].endswith("/"+sha(z.read(base+"components/component-inventory.json"))),"Неверный итоговый компонентный SPDX")
        no_control(sbom)
        spdx=obj("SBOM.spdx.json")
        no_control(spdx)
        need(spdx["name"]=="PII Shield Windows file inventory","Неверный итоговый файловый SPDX")
        files={}
        for x in spdx["files"]:
            p=x["fileName"];need(p.startswith("./"),"Неверный путь SPDX");p=p[2:]
            h=[v["checksumValue"] for v in x["checksums"] if v["algorithm"]=="SHA256"]
            need(len(h)==1 and p not in files,"Неоднозначный файл SPDX");files[p]=h[0]
        need(files=={p:v[1] for p,v in actual.items() if p!="SBOM.spdx.json"},"Файловый SPDX не покрывает ZIP")
        need(z.read("README.pdf").startswith(b"%PDF-") and m["orchestrator_commit"].encode() in z.read("BUILD.md"),"Нет руководства или точного рецепта")
        with zipfile.ZipFile(io.BytesIO(z.read("_internal/base_library.zip"))) as nested:
            nested_rows=zip_rows(nested,512*1024**2)
        need({p:v[0] for p,v in nested_rows.items()}==EXPECTED_BASE_LIBRARY,"Изменился состав стандартной библиотеки")
        print("INDEPENDENT_ZIP_VERIFY_PASS",json.dumps({"sha256":digest,"bytes":archive.stat().st_size,"files":len(actual),"runtime":len(runtime),"base_library_members":len(nested_rows),"license_materials":len(materials),"components":len(component["components"]),"release_approved":False},sort_keys=True),flush=True)
def selftest():
    bad=["../x","a/../x","a\\b","C:/x","a//b","a/NUL.txt","a/hi. ",".git/x","a/.env","a/\x00x"]
    for p in bad:
        try:path_key(p)
        except ValueError:continue
        raise AssertionError("Принят запрещённый путь")
    for names in [("A.txt","a.TXT"),("x","x/y/../z")]:
        b=io.BytesIO()
        with zipfile.ZipFile(b,"w") as z:
            for n in names:z.writestr(n,b"x")
        try:
            with zipfile.ZipFile(b) as z:zip_rows(z)
        except ValueError:continue
        raise AssertionError("Принят неверный ZIP")
    b=io.BytesIO()
    with zipfile.ZipFile(b,"w") as z:z.writestr("a.txt",b"ok")
    with zipfile.ZipFile(b) as z:need(zip_rows(z)=={"a.txt":(2,sha(b"ok"))},"Корректный ZIP отклонён")
    print("INDEPENDENT_ZIP_SELFTEST_PASS",13,flush=True)
if __name__=="__main__":
    selftest()
    if len(sys.argv)==3:verify(Path(sys.argv[1]),Path(sys.argv[2]))
    else:need(len(sys.argv)==1,"Неверные аргументы")
