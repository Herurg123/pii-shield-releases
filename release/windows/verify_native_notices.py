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
    return {"openssl_original_materials":openssl_count,"cpython_required":len(required),"cpython_source_files":groups,"release_approved":False}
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

