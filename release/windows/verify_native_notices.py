"""Проверка уведомлений, находящихся в точных исходниках CPython и OpenSSL."""
import hashlib,json,re
from pathlib import Path
ROOT=Path(__file__).resolve().parent
def need(ok,msg):
    if not ok: raise ValueError(msg)
def read(path):return json.loads(path.read_text(encoding="utf-8"))
def verify_native_notices(catalog,provenance):
    items=catalog["materials"]
    index={(x["owner"],x["member"]):x for x in items}
    need(len(index)==len(items),"Повтор лицензионных материалов")
    expected=[x["data"] for x in provenance["records"] if x["event"]=="OPENSSL_SOURCE_PASS"]
    need({x["version"] for x in expected}=={"4.1.1","3.5.10"} and len(expected)==2,"Нет точного доказательства OpenSSL")
    openssl_count=0
    for x in expected:
        owner="native-openssl-"+x["version"]+".tar.gz"
        names={m["member"].rsplit("/",1)[-1] for m in x["materials"]}
        need({"AUTHORS.md","LICENSE.txt"}<=names,"Нет обязательного текста OpenSSL")
        for material in x["materials"]:
            key=(owner,material["member"]);row=index.get(key)
            need(row is not None and row["sha256"]==material["sha256"] and row["bytes"]==material["bytes"],"Отличается оригинальное уведомление "+material["member"])
            openssl_count+=1
    owner="native-cpython-3.12.16.tar.xz";root="Python-3.12.16/"
    required=["LICENSE","Modules/_hacl/README.md","Modules/_hacl/refresh.sh","Modules/_hacl/Hacl_Hash_SHA2.c","Modules/_decimal/libmpdec/mpdecimal.h","Modules/expat/COPYING","Modules/expat/expat.h"]
    for path in required:
        need((owner,root+path) in index,"Отсутствует исходное уведомление "+path)
    groups={}
    for folder in ("Modules/_hacl/","Modules/_decimal/libmpdec/","Modules/expat/"):
        matches=[x for x in items if x["owner"]==owner and x["member"].startswith(root+folder) and x["member"].lower().endswith((".c",".h",".asm"))]
        need(matches,"Нет исходных файлов "+folder);groups[folder]=len(matches)
    for member,digest in CPYTHON_EXTRA_NOTICE_HASHES.items():
        row=index.get((owner,member))
        need(row is not None and row["sha256"]==digest,"Отсутствует дополнительное уведомление CPython "+member)
    return {"openssl_original_materials":openssl_count,"cpython_required":len(required),"cpython_source_files":groups,"cpython_extra_notices":len(CPYTHON_EXTRA_NOTICE_HASHES),"release_approved":False}
def verify_bytes(root,catalog,provenance):
    result=verify_native_notices(catalog,provenance)
    index={(x["owner"],x["member"]):x for x in catalog["materials"]}
    owner="native-cpython-3.12.16.tar.xz"
    checks={
        "Modules/_hacl/Hacl_Hash_SHA2.c":(b"MIT License",b"HACL* Contributors",b"Permission is hereby granted"),
        "Modules/_decimal/libmpdec/mpdecimal.h":(b"Copyright",b"Redistribution and use"),
        "Modules/expat/COPYING":(b"Permission is hereby granted",),
    }
    for path,markers in checks.items():
        row=index[owner,"Python-3.12.16/"+path];data=(root/row["file"]).read_bytes()
        need(hashlib.sha256(data).hexdigest()==row["sha256"] and all(m in data for m in markers),"Не подтверждено исходное уведомление "+path)
    print("NATIVE_NOTICES_PASS",json.dumps(result,ensure_ascii=True,sort_keys=True),flush=True)
    return result

# Оригинальные уведомления точного архива MuPDF 1.28.2.
MUPDF_OWNER = "native-mupdf-1.28.2-source.tar.gz"
MUPDF_NOTICE_HASHES = {
    "mupdf-1.28.2-source/thirdparty/leptonica/leptonica-license.txt": "87829abb5bbb00b55a107365da89e9a33f86c4250169e5a1e5588505be7d5806",
    "mupdf-1.28.2-source/thirdparty/leptonica/src/leptonica-license.txt": "87829abb5bbb00b55a107365da89e9a33f86c4250169e5a1e5588505be7d5806",
    "mupdf-1.28.2-source/thirdparty/libjpeg/README": "913af09f785683accdf660b85dcf27fdd567d4ad649daa95cb8771b040db79d1",
    "mupdf-1.28.2-source/thirdparty/freetype/docs/FTL.TXT": "5a5ee54c5001bbad1cdc1a57cc3dd4c42199b2da09d39c7ee41fab002d02967f",
    "mupdf-1.28.2-source/thirdparty/freetype/docs/GPLv2.TXT": "c4120c6752c910c299e3bd9cb3a46ff262c268303ca2069b61f92f10a5656c18",
}
QT_SOURCE_OWNERS = {"qtbase", "qtimageformats", "qttools", "qtsvg", "qttranslations", "pyside"}

def qt_reference_path(member, declared):
    import posixpath
    need(isinstance(declared, str) and declared and not declared.startswith("/") and
         not any(ch in declared for ch in ("\\", ":", "\x00")), "Небезопасная ссылка Qt")
    parts = member.split("/")
    need(len(parts) >= 2 and all(x not in ("", ".", "..") for x in parts), "Неверный путь атрибуции")
    result = posixpath.normpath(posixpath.join(posixpath.dirname(member), declared))
    normalized = result.split("/")
    need(len(normalized) >= 2 and normalized[0] == parts[0] and
         all(x not in ("", ".", "..") for x in normalized), "Ссылка Qt за пределами исходного архива")
    return result

def qt_reference_rows(attributions, owner):
    rows = set()
    for x in attributions:
        if x["source"] != owner: continue
        a = x["attribution"]; refs = []
        if a.get("LicenseFile"): refs.append(a["LicenseFile"])
        if a.get("LicenseFiles"):
            need(isinstance(a["LicenseFiles"], list), "Неизвестный формат LicenseFiles")
            refs.extend(a["LicenseFiles"])
        for declared in refs:
            rows.add((owner, x["member"], declared, qt_reference_path(x["member"], declared)))
    return sorted(rows)

def verify_qt_mupdf_notices(catalog, attributions):
    items = catalog["materials"]
    index = {(x["owner"], x["member"]): x for x in items}
    need(len(index) == len(items), "Повтор лицензионного материала")
    for member, digest in MUPDF_NOTICE_HASHES.items():
        row = index.get((MUPDF_OWNER, member))
        need(row is not None and row["sha256"] == digest, "Не совпало оригинальное уведомление MuPDF: " + member)
    expected = {key for owner in QT_SOURCE_OWNERS for key in qt_reference_rows(attributions, owner)}
    need(expected, "Нет ссылок на оригинальные уведомления Qt")
    actual = {}; missing = []
    for row in catalog["qt_notice_references"]:
        key = (row["owner"], row["attribution"], row["declared"], row["member"])
        need(key not in actual, "Повтор ссылки Qt")
        material = index.get((row["owner"], row["member"]))
        if material is None:
            need(row["status"] == "missing" and row["sha256"] is None, "Неподтверждённая ссылка Qt")
            missing.append(key)
        else:
            need(row["status"] == "included" and row["sha256"] == material["sha256"],
                 "Хеш ссылки Qt не соответствует материалу")
        actual[key] = row
    need(set(actual) == expected, "Не покрыты объявленные ссылки Qt")
    return {"mupdf_original_notices": len(MUPDF_NOTICE_HASHES), "qt_references": len(expected),
            "qt_missing": sorted(missing), "qt_included": len(expected) - len(missing), "release_approved": False}

# Точные файлы с дополнительными уведомлениями CPython, run 47773907152.
CPYTHON_EXTRA_NOTICE_HASHES = {
    "Python-3.12.16/Include/dynamic_annotations.h": "3e4366f7d082835049730358d277a5ad7a60e16d1601f5622f0a045a37c152ac",
    "Python-3.12.16/Include/unicodeobject.h": "5cc1350da2b00f5187065004a1f5d66764e86a0f20f8faba7d0eadf913297d93",
    "Python-3.12.16/Modules/_blake2/blake2b_impl.c": "50702ee5dfd2ea8010a6c0cb0fdda261765b7c424e9059c1cfe05714eda49076",
    "Python-3.12.16/Modules/_blake2/blake2module.c": "a4e055a699b4fd003aec2df2977cfeab73974ca8abda7aaf88c914dc12b38e9b",
    "Python-3.12.16/Modules/_blake2/blake2s_impl.c": "fcae66606dfa183bfcc61adb986898806b70c9a4f381b3235118b95d6f309b41",
    "Python-3.12.16/Modules/_blake2/impl/blake2-config.h": "1eb919e885244e43cdf7b2104ad30dc9271513478c0026f6bfb4bad6e2f0ab42",
    "Python-3.12.16/Modules/_blake2/impl/blake2-impl.h": "4277092643b289f1d36d32cf0fd2efc30ead8bdd99342e5da3b3609dd8ea7d86",
    "Python-3.12.16/Modules/_blake2/impl/blake2.h": "2f6c9d0ecf70be474f2853b52394993625a32960e0a64eae147ef97a3a5c1460",
    "Python-3.12.16/Modules/_blake2/impl/blake2b-load-sse2.h": "b392a6e7b43813a05609e994db5fc3552c5912bd482efc781daa0778eb56ab4e",
    "Python-3.12.16/Modules/_blake2/impl/blake2b-load-sse41.h": "cc3072c92164142bf2f9dda4e6c08db61be68ec15a95442415e861090d08f6a2",
    "Python-3.12.16/Modules/_blake2/impl/blake2b-ref.c": "07b257d44e9cc2d95d4911629c92138feafd16d63fef0a5fa7b38914dfd82349",
    "Python-3.12.16/Modules/_blake2/impl/blake2b-round.h": "fa34a60c2d198a0585033f43fd4003f4ba279c9ebcabdf5d6650def0e6d1e914",
    "Python-3.12.16/Modules/_blake2/impl/blake2b.c": "b932aa273b2504606a48895a50ff08c883f7a68a7e4aced5daa909c43348605a",
    "Python-3.12.16/Modules/_blake2/impl/blake2s-load-sse2.h": "57f1ac6c09f4a50d95811529062220eab4f29cec3805bc6081dec00426c6df62",
    "Python-3.12.16/Modules/_blake2/impl/blake2s-load-sse41.h": "ecc9e09adcbe098629eafd305596bed8d7004be1d83f326995def42bbde93b23",
    "Python-3.12.16/Modules/_blake2/impl/blake2s-load-xop.h": "8bc95595cec4c50f5d70f2b330d3798de07cc784e8890791b3328890e602d5c5",
    "Python-3.12.16/Modules/_blake2/impl/blake2s-ref.c": "9715c00d0f11587a139b07fa26678e6d26e44d3d4910b96158d158da2b022bfb",
    "Python-3.12.16/Modules/_blake2/impl/blake2s-round.h": "65d90111c89c43bb18a9e1d1a4fdbd9f85bebd1ff00129335b85995d0f30ee8b",
    "Python-3.12.16/Modules/_blake2/impl/blake2s.c": "25ec5dd5c79f916307358059fe9f633781f27df1c0e0962c4fcccdda1feb93a7",
    "Python-3.12.16/Modules/_decimal/_decimal.c": "f4109ee5d84baf7dc35de51fdb59170a25c969aec566e262f905d523977ef872",
    "Python-3.12.16/Modules/_localemodule.c": "6eae328f3f2d8f33bf0f41ece308b6196cf0f712cb0922a2c5b4fbaf29344df2",
    "Python-3.12.16/Modules/_randommodule.c": "ee5359339fe002582315d4c65e7c8e442903c4295d608d17aec0ad27f2224b83",
    "Python-3.12.16/Modules/_winapi.c": "9f231ff4d286683f3df9ec925cdfc375ae951609d9ea39ddb6529f4649ebfd78",
    "Python-3.12.16/Objects/unicodeobject.c": "dd21107aaed90e06b85cae80de86f43f09e6c0bcb35b00037344cf96960bd431",
    "Python-3.12.16/Python/dtoa.c": "5f1eddc3c7c8a754dbc8fc96e40b08998bb2c96387df6aa396a0d67ffde1a4a2",
    "Python-3.12.16/Python/dynamic_annotations.c": "a738cbdcc475ad3edf8e1d9dea2b0d81b57c5c923104c0b1fdb3048e0d8c0663",
    "Python-3.12.16/Python/getopt.c": "6b2c5eef0f250643096afe08efdbea813e87bafd4308686e4a9a57c3641c3fc5",
    "Python-3.12.16/Python/hashtable.c": "7fa6457b5a314727a5a3fad3b958c874fdbd10a71c51f932376391efc266dcc4",
    "Python-3.12.16/Python/pyhash.c": "7f18429290df0726669cbd6d8b5a8b48b843efff648fe8863d48da5db4745628"
}


# Точные оригиналы платформенных SPDX из архивов поставщика, проверенных в 47774848191.
QT_PLATFORM_PINS = [
    {
        "owner": "qt-platform-qtbase",
        "bytes": 40457937,
        "sha1": "45309adb3dc34a62dba891b620e4076233bb7f0c",
        "sha256": "7e96dac9569f350c4e328be9f4a53ed18175ebfeec3e997cdd16832582ceb71e",
        "url": "https://download.qt.io/online/qtsdkrepository/windows_x86/desktop/qt6_6121/qt6_6121_msvc2022_64/qt.qt6.6121.win64_msvc2022_64/6.12.1-0-202611180427qtbase-Windows-Windows_11_24H2-MSVC2022-Windows-Windows_11_24H2-X86_64.7z",
        "member": "sbom/qtbase-6.12.1.spdx.json",
        "bom_sha256": "f97cf63f69016dab95a9a2d09d624b2cbf81e2ed341181439651995d6ddcbd44"
    },
    {
        "owner": "qt-platform-qtimageformats",
        "bytes": 1055282,
        "sha1": "069dcf21b424a4c3d21e79c77d7c21f3bcf71ec3",
        "sha256": "5f757033000aba6f7e60b0886333c2baf8fd81b94be0f4d7bd48e4732b094612",
        "url": "https://download.qt.io/online/qtsdkrepository/windows_x86/desktop/qt6_6121/qt6_6121_msvc2022_64/qt.qt6.6121.addons.qtimageformats.win64_msvc2022_64/6.12.1-0-202611180427qtimageformats-Windows-Windows_11_24H2-MSVC2022-Windows-Windows_11_24H2-X86_64.7z",
        "member": "sbom/qtimageformats-6.12.1.spdx.json",
        "bom_sha256": "368d1119d7d5020d76bedd33abd16798d1fb6bd8e4210c8361c23ffecab6be60"
    },
    {
        "owner": "qt-platform-qtsvg",
        "bytes": 690396,
        "sha1": "20e1dfde74c5b4dd0e72052ede6df94ae640621d",
        "sha256": "a45551f4e5876ad1b2cd8d969967f78f5040f3c31cf9991892a3da130b8ee739",
        "url": "https://download.qt.io/online/qtsdkrepository/windows_x86/desktop/qt6_6121/qt6_6121_msvc2022_64/qt.qt6.6121.win64_msvc2022_64/6.12.1-0-202611180427qtsvg-Windows-Windows_11_24H2-MSVC2022-Windows-Windows_11_24H2-X86_64.7z",
        "member": "sbom/qtsvg-6.12.1.spdx.json",
        "bom_sha256": "0e67b5ba2ea935d07f27173710ac9b268e7907dbdb3f3253cc74d6ab8de6311f"
    }
]
def verify_qt_platform_originals(catalog):
    archives={x["owner"]:x for x in catalog["archives"]}
    materials={(x["owner"],x["member"]):x for x in catalog["materials"]}
    for p in QT_PLATFORM_PINS:
        a=archives.get(p["owner"],{});m=materials.get((p["owner"],p["member"]),{})
        need(all(a.get(k)==p[k] for k in ("url","bytes","sha256")),"Не совпал архив платформенного SPDX Qt")
        need(m.get("sha256")==p["bom_sha256"],"Не совпал оригинал платформенного SPDX Qt")
    return len(QT_PLATFORM_PINS)


def verify_mupdf_group_materials(catalog, report):
    need(report["run"]==47779866751 and report["release_approved"] is False, "Не подтверждён исходный аудит MuPDF")
    groups=report["groups"]
    need(len(groups)==16, "Не совпала область Windows MuPDF")
    index={(x["owner"],x["member"]):x for x in catalog["materials"]}
    checked=0
    for group, row in groups.items():
        required=[m for m in row["materials"] if m["already_selected"] or m["member"] in MUPDF_NOTICE_HASHES]
        need(required, "Нет материалов для потенциальной зависимости "+group)
        for m in required:
            actual=index.get((MUPDF_OWNER,m["member"]))
            need(actual is not None and actual["sha256"]==m["sha256"] and actual["bytes"]==m["bytes"], "Не совпали материалы MuPDF: "+m["member"])
            checked+=1
    return {"potential_groups":len(groups),"checked_records":checked,"release_approved":False}
