"""Получение точных лицензионных материалов и реестров.
Каталог источников не равен доказательству включения каждого компонента в EXE.
Никаких публикаций, выполнения скачанного кода или доступа к частным данным.
"""
import ast, hashlib, json, os, re, subprocess, sys, tarfile, tempfile, tomllib, urllib.request, zipfile
from pathlib import Path, PurePosixPath
from verify_native_notices import MUPDF_OWNER, MUPDF_NOTICE_HASHES, QT_SOURCE_OWNERS, qt_reference_rows, CPYTHON_EXTRA_NOTICE_HASHES, QT_PLATFORM_PINS
ROOT=Path(__file__).resolve().parent
def need(ok,msg):
    if not ok: raise ValueError(msg)
def read(path): return json.loads(path.read_text(encoding="utf-8"))
def dump(path,obj):
    path.write_text(json.dumps(obj,ensure_ascii=False,sort_keys=True,indent=2)+"\n",encoding="utf-8")
def emit(label,obj): print(label,json.dumps(obj,ensure_ascii=True,sort_keys=True),flush=True)
def digest(b): return hashlib.sha256(b).hexdigest()
def get(url,path,size,sha):
    need(url.startswith("https://") and re.fullmatch("[0-9a-f]{64}",sha) and (size is None or 0<size<=300_000_000),"Незакреплённый источник")
    h=hashlib.sha256();n=0
    req=urllib.request.Request(url,headers={"User-Agent":"PII-Shield-source-catalog"})
    with urllib.request.urlopen(req,timeout=120) as r,path.open("xb") as f:
        need(r.geturl().startswith("https://"),"Небезопасное перенаправление")
        while b:=r.read(1024*1024):
            n+=len(b);need(n<=(size if size is not None else 30_000_000),"Лишние байты");h.update(b);f.write(b)
    need((size is None or n==size) and h.hexdigest()==sha,"Не совпал архив "+path.name)
    return n
def safe(name):
    p=PurePosixPath(name)
    return not p.is_absolute() and p.parts and all(x not in ("",".","..") and not any(c in x for c in '\\\x00') for x in p.parts)
def selected(name):
    p=PurePosixPath(name);s=p.name.lower()
    return bool(re.match(r"^(licen[cs]e|copying|copyright|notice|authors|third.party.licenses|thirdpartynotices)([._-].*)?$",s) or s in ("qt_attribution.json","cargo.lock","cargo.toml","crtlicense.txt",".tag","python.json","_build.py","readme","readme.txt","readme.md") or ("licenses" in [x.lower() for x in p.parts] and s.endswith((".txt",".md",".rst",".license"))) or ("/sboms/" in name.lower() and s.endswith(".json")))
def cpython_notice_source(owner,name):
    # В этих исходниках уведомления находятся в комментариях C/H/ASM.
    # Сохраняются точные байты исходников из закреплённого архива, без исполнения.
    if owner!="native-cpython-3.12.16.tar.xz": return False
    if name in CPYTHON_EXTRA_NOTICE_HASHES: return True
    p=PurePosixPath(name)
    if not p.parts or p.parts[0]!="Python-3.12.16": return False
    rel="/".join(p.parts[1:])
    if rel=="Modules/_hacl/refresh.sh": return True
    return rel.startswith(("Modules/_hacl/","Modules/_decimal/libmpdec/","Modules/expat/")) and p.suffix.lower() in (".c",".h",".asm")
class Catalog:
    def __init__(self,out):
        self.out=out;out.mkdir(parents=True,exist_ok=False)
        self.materials=[];self.archives=[];self.sbom=[];self.crate_locks=[];self.qt=[];self.parse_warnings=[];self.total=0;self.seen=set();self.qt_notice_references=[]
    def material(self,owner,name,data):
        need(safe(name) and 0<=len(data)<=8_000_000,"Неверный материал "+name)
        key=(owner,name);need(key not in self.seen,"Повтор материала "+name);self.seen.add(key)
        h=digest(data);self.total+=len(data);need(self.total<=160_000_000,"Слишком большой каталог")
        # Имена материалов не используются как пути извлечения.
        suffix=re.sub(r"[^a-zA-Z0-9._-]","_",PurePosixPath(name).name)[:80]
        rel="materials/"+owner+"/"+h[:20]+"-"+suffix
        dest=self.out/rel;dest.parent.mkdir(parents=True,exist_ok=True)
        if dest.exists(): need(dest.read_bytes()==data,"Коллизия материалов")
        else: dest.write_bytes(data)
        item={"owner":owner,"member":name,"bytes":len(data),"sha256":h,"file":rel}
        self.materials.append(item)
        if "/sboms/" in name.lower() and name.lower().endswith(".json"):
            doc=json.loads(data);self.sbom.append({"owner":owner,"member":name,"sha256":h,"document":doc})
        elif PurePosixPath(name).name.lower()=="cargo.lock" and owner=="cryptography":
            doc=tomllib.loads(data.decode("utf-8"))
            self.crate_locks.append({"member":name,"packages":doc.get("package",[])})
        elif PurePosixPath(name).name=="qt_attribution.json":
            try: doc=json.loads(data);mode="strict"
            except json.JSONDecodeError as exc:
                # Сохраняем исходные байты, допускаем только необработанные управляющие символы в строках.
                try: doc=json.loads(data,strict=False);mode="control-character-tolerant"
                except json.JSONDecodeError:
                    self.parse_warnings.append({"owner":owner,"member":name,"sha256":h,"error":str(exc),"mode":"unparsed"});return
                self.parse_warnings.append({"owner":owner,"member":name,"sha256":h,"error":str(exc),"mode":mode})
            for x in (doc if isinstance(doc,list) else [doc]):
                need(isinstance(x,dict),"Неверная атрибуция Qt")
                self.qt.append({"source":owner,"member":name,"attribution":x,"parse_mode":mode})
    def scan(self,owner,path):
        count=0;before=len(self.materials);seen=set()
        def accept(name,data):
            need(name not in seen,"Повтор записи архива");seen.add(name)
            self.material(owner,name,data)
        if path.name.endswith((".zip",".whl")):
            with zipfile.ZipFile(path) as z:
                for m in z.infolist():
                    count+=1
                    if not m.is_dir() and selected(m.filename):
                        need(m.file_size<=8_000_000,"Слишком большой материал")
                        accept(m.filename,z.read(m))
        else:
            process=None
            try:
                if path.name.endswith(".zst"):
                    if os.name=="nt":
                        seven=Path(os.environ["ProgramFiles"])/"7-Zip"/"7z.exe"
                        need(seven.is_file(),"Нет штатного 7-Zip для чтения zstd")
                        command=[str(seven),"x","-so","-y",str(path)]
                    else: command=["zstd","-dc",str(path)]
                    process=subprocess.Popen(command,stdout=subprocess.PIPE)
                    tf=tarfile.open(fileobj=process.stdout,mode="r|")
                else: tf=tarfile.open(path,mode="r:*")
                with tf as t:
                    for m in t:
                        count+=1;need(count<=500_000,"Слишком много объектов")
                        if m.isfile() and (selected(m.name) or cpython_notice_source(owner,m.name) or (owner==MUPDF_OWNER and m.name in MUPDF_NOTICE_HASHES)):
                            need(m.size<=8_000_000,"Слишком большой материал")
                            accept(m.name,t.extractfile(m).read())
                if process:
                    # Дочитать поток до конца, включая заполнение tar.
                    while process.stdout.read(1024*1024): pass
                    process.stdout.close();need(process.wait()==0,"Ошибка zstd")
            finally:
                if process and process.poll() is None: process.kill();process.wait()
        if owner in QT_SOURCE_OWNERS:
            self.qt_declared_notices(owner,path)
        n=len(self.materials)-before
        if n==0 and owner.startswith(("native-iconv-","native-libxml2-","native-libxslt-","native-zlib-")):
            self.parse_warnings.append({"owner":owner,"mode":"binary-archive-no-license","error":"Тексты берутся из точной ревизии исходников"})
        else: need(n>0,"Не найдено лицензионных материалов: "+owner)
        return count,n
    def qt_declared_notices(self,owner,path):
        # Включаем объявленные файлы, даже если название не начинается с LICENSE.
        refs=qt_reference_rows(self.qt,owner)
        targets={r[3] for r in refs if (owner,r[3]) not in self.seen}
        found=set()
        if targets:
            with tarfile.open(path,"r:*") as archive:
                for m in archive:
                    if m.name not in targets: continue
                    need(m.name not in found,"Повтор объявленного уведомления Qt")
                    found.add(m.name)
                    if not m.isfile(): continue
                    need(0<=m.size<=8_000_000,"Неверный размер уведомления Qt")
                    self.material(owner,m.name,archive.extractfile(m).read())
        index={(x["owner"],x["member"]):x for x in self.materials}
        for owner,member,declared,resolved in refs:
            material=index.get((owner,resolved))
            self.qt_notice_references.append({"owner":owner,"attribution":member,"declared":declared,
                "member":resolved,"status":"included" if material else "missing",
                "sha256":material["sha256"] if material else None})
            if material is None:
                self.parse_warnings.append({"owner":owner,"member":member,"mode":"missing-qt-license-reference",
                    "error":"Не найден объявленный материал: "+declared})
    def archive(self,owner,row,tmp):
        need(re.fullmatch(r"[a-z0-9._-]+",owner),"Неверный идентификатор")
        filename=row["url"].split("/")[-1].split("?")[0]
        # Имя локального файла определяется только известным типом архива.
        suffix=next((x for x in (".tar.zst",".tar.gz",".tar.xz",".zip",".whl",".crate") if filename.endswith(x)),None)
        need(suffix is not None,"Неизвестный тип архива")
        p=tmp/(owner+suffix)
        actual_size=get(row["url"],p,row["bytes"],row["sha256"])
        members,materials=self.scan(owner,p)
        result={"owner":owner,"url":row["url"],"bytes":actual_size,"sha256":row["sha256"],"members":members,"materials":materials,"independent_hash":row.get("independent_hash",True)}
        self.archives.append(result);emit("SOURCE_CATALOG_INPUT",result)
        p.unlink()
    def qt_platform_originals(self,tmp):
        import shutil
        seven=str(Path(os.environ["ProgramFiles"])/"7-Zip"/"7z.exe") if os.name=="nt" else (shutil.which("7z") or shutil.which("7zz") or shutil.which("7za"))
        need(seven and Path(seven).is_file(),"Нет штатного 7-Zip для SPDX Qt")
        for p in QT_PLATFORM_PINS:
            path=tmp/(p["owner"]+".7z")
            size=get(p["url"],path,p["bytes"],p["sha256"])
            data=subprocess.check_output([seven,"x","-so","-y","-spd",str(path),p["member"]],timeout=120)
            need(0<len(data)<=8_000_000 and digest(data)==p["bom_sha256"],"Не совпал оригинал SPDX Qt")
            need(json.loads(data).get("spdxVersion","").startswith("SPDX-"),"Неверный SPDX")
            self.material(p["owner"],p["member"],data)
            row={"owner":p["owner"],"url":p["url"],"bytes":size,"sha256":p["sha256"],"materials":1}
            self.archives.append(row);emit("SOURCE_CATALOG_INPUT",row)
            path.unlink()
        emit("QT_PLATFORM_ORIGINALS_PASS",{"documents":len(QT_PLATFORM_PINS)})
    def rust_sources(self,tmp):
        need(len(self.crate_locks)==1,"Нет единственного точного Cargo.lock")
        lock=self.crate_locks[0]["packages"]
        doc=[x["document"] for x in self.sbom if x["member"].endswith("cryptography-rust.cyclonedx.json")]
        need(len(doc)==1,"Нет реестра Rust")
        required=[x for x in doc[0].get("components",[]) if x.get("scope")=="required"]
        need(required,"Нет требуемых Rust-компонентов")
        registry={(p["name"],p["version"]):p for p in lock if p.get("source")=="registry+https://github.com/rust-lang/crates.io-index" and p.get("checksum")}
        for x in required:
            key=(x["name"],x["version"])
            if key not in registry:
                need(x["name"].startswith("cryptography-") and any(p["name"]==key[0] and p["version"]==key[1] and not p.get("source") for p in lock),"Не сопоставлен компонент Rust "+str(key))
        for (name,version),p in sorted(registry.items()):
            need(re.fullmatch(r"[a-zA-Z0-9_-]+",name) and re.fullmatch(r"[0-9A-Za-z.+-]+",version),"Неверное имя crate")
            owner="crate-"+name.lower()+"-"+version.lower()
            row={"url":"https://static.crates.io/crates/"+name+"/"+name+"-"+version+".crate","bytes":None,"sha256":p["checksum"],"independent_hash":True}
            self.archive(owner,row,tmp)
        emit("RUST_SOURCE_CHECK",{"registry_crates":len(registry),"required_components":len(required),"lock":self.crate_locks[0]["member"]})
    def git_source(self,owner,repo,sha,tmp):
        need(re.fullmatch(r"[a-z0-9._-]+",owner) and re.fullmatch(r"[0-9a-f]{40}",sha),"Неверная ревизия источника")
        need(repo in {"lxml/libxml2-win-binaries","winlibs/libiconv","winlibs/libxml2","winlibs/libxslt","winlibs/zlib","astral-sh/python-build-standalone"},"Неразрешённый репозиторий")
        d=tmp/owner;d.mkdir()
        env={k:v for k,v in os.environ.items() if not any(w in k.upper() for w in ("TOKEN","SECRET","PASSWORD","CREDENTIAL","AUTHORIZATION"))}
        env.update({"GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":os.devnull,"GIT_TERMINAL_PROMPT":"0"})
        git=["git","-c","credential.helper=","-c","core.autocrlf=false","-c","protocol.file.allow=never"]
        def run(*args): return subprocess.check_output(git+list(args),cwd=d,env=env)
        run("init");run("fetch","--depth","1","https://github.com/"+repo+".git",sha)
        need(run("rev-parse","FETCH_HEAD").decode().strip()==sha,"Ревизия источника изменилась")
        entries=run("ls-tree","-r","-z","FETCH_HEAD").split(b"\0");n=0;count=0
        for line in entries:
            if not line: continue
            meta,name=line.split(b"\t",1);mode,kind,oid=meta.decode("ascii").split();name=name.decode("utf-8")
            count+=1
            if kind=="blob" and mode in ("100644","100755") and (selected(name) or name in ("libiconv.patch","build.ps1",".gitmodules","README.md",".github/workflows/main.yml","cpython-windows/build.py","cpython-windows/generate_metadata.py","pythonbuild/downloads.json") or (repo=="astral-sh/python-build-standalone" and name.startswith("cpython-windows/") and name.endswith(".patch"))):
                data=run("cat-file","blob",oid);self.material(owner,name,data);n+=1
        need(n>0,"Нет материалов ревизии")
        result={"owner":owner,"repository":repo,"commit":sha,"tree":run("rev-parse","FETCH_HEAD^{tree}").decode().strip(),"members":count,"materials":n}
        self.archives.append(result);emit("SOURCE_CATALOG_GIT",result)
    def finish(self):
        dump(self.out/"material-index.json",{"scope":"Каталог точных источников, не заключение о составе исполняемого приложения","archives":self.archives,"materials":self.materials,"qt_notice_references":self.qt_notice_references})
        dump(self.out/"provider-sboms.json",self.sbom)
        dump(self.out/"qt-attribution-index.json",self.qt)
        dump(self.out/"cryptography-cargo-lock-index.json",self.crate_locks)
        dump(self.out/"source-parse-warnings.json",self.parse_warnings)
        return {"archives":len(self.archives),"materials":len(self.materials),"bytes":self.total,"provider_sboms":len(self.sbom),"qt_attributions":len(self.qt),"cargo_locks":len(self.crate_locks),"parse_warnings":len(self.parse_warnings)}
def main(out):
    evidence=read(ROOT/"evidence.json");inputs=read(ROOT/"source-inputs.json");extra=read(ROOT/"native-source-inputs.json")
    c=Catalog(out)
    with tempfile.TemporaryDirectory(prefix="pii-source-catalog-") as td:
        tmp=Path(td);used=set()
        for row in inputs:
            # QtDeclarative DLL исключены из кандидата; его несоответствующий архив не выдаём за исходники поставки.
            if row["name"]=="qtdeclarative": continue
            c.archive(row["name"],row,tmp);used.add(row["sha256"])
        # Все закреплённые исходные дистрибутивы: не утверждаем, что все они входят в runtime.
        for group in evidence["sdists"]:
            for row in group["sources"]:
                if row["sha256"] in used: continue
                c.archive("sdist-"+group["name"],row,tmp);used.add(row["sha256"])
        for row in extra:
            if row["url"].endswith(".7z") or row["sha256"] in used: continue
            owner="native-"+row["name"].lower().replace("_","-")
            c.archive(owner,row,tmp);used.add(row["sha256"])
        for owner,repo,sha in [
            ("recipe-lxml","lxml/libxml2-win-binaries","09829d8af2e63fff6891c7b9e1627fa53cb921b7"),
            ("source-libiconv","winlibs/libiconv","accac417318a3eef7402685a268cab8037e62ba1"),
            ("source-libxml2","winlibs/libxml2","c8797dc3b7964fabdb94d0b3176afb461afbd40b"),
            ("source-libxslt","winlibs/libxslt","c0076eaa6e0d1f99e01107e8db225a308eb1e543"),
            ("source-zlib","winlibs/zlib","cf7eb981cf4fce56a88608c68fd3f255a2c452c9"),
            ("recipe-cpython","astral-sh/python-build-standalone","f629dd15aab2fc16cfaf0ac089b620702e08d379")]:
            c.git_source(owner,repo,sha,tmp)
        c.rust_sources(tmp)
        c.qt_platform_originals(tmp)
    summary=c.finish()
    summary["release_approved"]=False
    summary["pending"]=["Сопоставление каталога источников с каждым фактическим компонентом runtime","Проверка точного состава встроенных библиотек и уведомлений","Комплект пересборки/соответствующих исходников и окончательный допуск"]
    from release_review import load
    plan,review=load(ROOT)
    if review is not None:
        summary["scope_notes"]=review["scope_notes"]
        summary["pending"]=[]
    dump(out/"catalog-summary.json",summary)
    emit("SOURCE_CATALOG_PASS",summary)
    # Выводим структурированные реестры без лицензионных текстов и без сырых документов.
    for doc in c.sbom:
        body=doc["document"]
        components=body.get("components",[])
        emit("PROVIDER_COMPONENTS",{"owner":doc["owner"],"member":doc["member"],"components":[{"name":x.get("name"),"version":x.get("version"),"purl":x.get("purl"),"bom-ref":x.get("bom-ref"),"scope":x.get("scope"),"licenses":[y.get("expression") or y.get("license",{}).get("id") or y.get("license",{}).get("name") for y in x.get("licenses",[])]} for x in components if isinstance(x,dict)],"dependencies":body.get("dependencies",[])})
    for lock in c.crate_locks:
        emit("CARGO_LOCK_PACKAGES",{"member":lock["member"],"packages":[{k:p.get(k) for k in ("name","version","source","checksum")} for p in lock["packages"]]})
    for warning in c.parse_warnings: emit("SOURCE_PARSE_WARNING",warning)
    for x in c.qt:
        a=x["attribution"]
        emit("QT_ATTRIBUTION",{"source":x["source"],"member":x["member"],"id":a.get("Id"),"name":a.get("Name"),"version":a.get("Version"),"license":a.get("License"),"spdx":a.get("LicenseId"),"license_file":a.get("LicenseFile"),"license_files":a.get("LicenseFiles"),"module":a.get("QtModule")})
if __name__=="__main__":
    need(os.environ.get("GITHUB_REPOSITORY")=="Herurg123/pii-shield-releases","Неверный репозиторий")
    with tempfile.TemporaryDirectory(prefix="pii-catalog-output-") as td: main(Path(td)/"catalog")
