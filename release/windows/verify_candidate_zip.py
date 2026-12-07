"""Независимая сверка готового ZIP с внешним манифестом и реестрами.
Не извлекает и не исполняет содержимое. Не выдаёт разрешение на выпуск.
"""
import hashlib, io, json, re, stat, sys, tempfile, zipfile
from pathlib import Path, PureWindowsPath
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
    with archive.open("rb") as f: digest=hashlib.file_digest(f,"sha256").hexdigest()
    need(m["archive_sha256"]==digest,"Хеш ZIP отличается")
    need(m["version"]=="0.20.011" and m["core_commit"]=="c527aef91bb4a379fdd01f3e903f5d198826ae514dfef49fedfddce658f8e4b9" and m["desktop_commit"]=="fd50ecf839897ea52db1bd12b2e590589fd3c4034affab3000181c25e12713f5","Неверные исходники")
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
        need(rows(component["outer"])==runtime and component["release_approved"] is False and len(component["frozen"])==708 and len(component["components"])>=74 and component["pending"],"Реестр компонентов не соответствует ZIP")
        need(component["core_commit"]==m["core_commit"] and component["desktop_commit"]==m["desktop_commit"],"Неверный снимок реестра")
        catalog=obj(base+"source-catalog/material-index.json")
        need(len(catalog["archives"])==89 and len(catalog["materials"])>=1147,"Неполный каталог")
        materials={}
        for x in catalog["materials"]:
            p=base+"source-catalog/"+x["file"];path_key(p)
            v=(x["bytes"],x["sha256"])
            need(actual.get(p)==v and (p not in materials or materials[p]==v),"Не совпал материал")
            materials[p]=v
        need(set(materials)=={p for p in actual if p.startswith(base+"source-catalog/materials/")},"Лишний материал")
        sbom=obj("SBOM.components.spdx.json")
        need(z.read("SBOM.components.spdx.json")==z.read(base+"components/SBOM.components.spdx.json") and len(sbom["packages"])==len(component["components"]),"Компонентный SPDX отличается")
        spdx=obj("SBOM.spdx.json")
        files={}
        for x in spdx["files"]:
            p=x["fileName"];need(p.startswith("./"),"Неверный путь SPDX");p=p[2:]
            h=[v["checksumValue"] for v in x["checksums"] if v["algorithm"]=="SHA256"]
            need(len(h)==1 and p not in files,"Неоднозначный файл SPDX");files[p]=h[0]
        need(files=={p:v[1] for p,v in actual.items() if p!="SBOM.spdx.json"},"Файловый SPDX не покрывает ZIP")
        need(z.read("README.pdf").startswith(b"%PDF-") and m["orchestrator_commit"].encode() in z.read("BUILD.md"),"Нет руководства или точного рецепта")
        with zipfile.ZipFile(io.BytesIO(z.read("_internal/base_library.zip"))) as nested:
            nested_rows=zip_rows(nested,512*1024**2)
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
