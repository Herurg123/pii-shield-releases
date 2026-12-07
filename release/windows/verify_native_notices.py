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
