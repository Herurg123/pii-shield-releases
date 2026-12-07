"""Получение точных лицензионных материалов и реестров.
Каталог источников не равен доказательству включения каждого компонента в EXE.
Никаких публикаций, выполнения скачанного кода или доступа к частным данным.
"""
import ast, hashlib, json, os, re, subprocess, sys, tarfile, tempfile, tomllib, urllib.request, zipfile
from pathlib import Path, PurePosixPath
ROOT=Path(__file__).resolve().parent
def need(ok,msg):
    if not ok: raise ValueError(msg)
def read(path): return json.loads(path.read_text(encoding="utf-8"))
def dump(path,obj):
    path.write_text(json.dumps(obj,ensure_ascii=False,sort_keys=True,indent=2)+"\n",encoding="utf-8")
def emit(label,obj): print(label,json.dumps(obj,ensure_ascii=True,sort_keys=True),flush=True)
def digest(b): return hashlib.sha256(b).hexdigest()
def get(url,path,size,sha):
    need(url.startswith("https://") and re.fullmatch("[0-9a-f]{64}",sha) and 0<size<=300_000_000,"Незакреплённый источник")
    h=hashlib.sha256();n=0
    req=urllib.request.Request(url,headers={"User-Agent":"PII-Shield-source-catalog"})
    with urllib.request.urlopen(req,timeout=120) as r,path.open("xb") as f:
        need(r.geturl().startswith("https://"),"Небезопасное перенаправление")
        while b:=r.read(1024*1024):
            n+=len(b);need(n<=size,"Лишние байты");h.update(b);f.write(b)
    need(n==size and h.hexdigest()==sha,"Не совпал архив "+path.name)
def safe(name):
    p=PurePosixPath(name)
    return not p.is_absolute() and p.parts and all(x not in ("",".","..") and not any(c in x for c in '\\\x00') for x in p.parts)
def selected(name):
    p=PurePosixPath(name);s=p.name.lower()
    return bool(re.match(r"^(licen[cs]e|copying|copyright|notice|authors|third.party.licenses|thirdpartynotices)([._-].*)?$",s) or s in ("qt_attribution.json","cargo.lock",".tag","python.json","_build.py") or ("licenses" in [x.lower() for x in p.parts] and s.endswith((".txt",".md",".rst",".license"))) or ("/sboms/" in name.lower() and s.endswith(".json")))
class Catalog:
    def __init__(self,out):
        self.out=out;out.mkdir(parents=True,exist_ok=False)
        self.materials=[];self.archives=[];self.sbom=[];self.crate_locks=[];self.qt=[];self.parse_warnings=[];self.total=0;self.seen=set()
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
                    process=subprocess.Popen(["zstd","-dc",str(path)],stdout=subprocess.PIPE)
                    tf=tarfile.open(fileobj=process.stdout,mode="r|")
                else: tf=tarfile.open(path,mode="r:*")
                with tf as t:
                    for m in t:
                        count+=1;need(count<=500_000,"Слишком много объектов")
                        if m.isfile() and selected(m.name):
                            need(m.size<=8_000_000,"Слишком большой материал")
                            accept(m.name,t.extractfile(m).read())
                if process:
                    # Дочитать поток до конца, включая заполнение tar.
                    while process.stdout.read(1024*1024): pass
                    process.stdout.close();need(process.wait()==0,"Ошибка zstd")
            finally:
                if process and process.poll() is None: process.kill();process.wait()
        n=len(self.materials)-before
        need(n>0,"Не найдено лицензионных материалов: "+owner)
        return count,n
    def archive(self,owner,row,tmp):
        need(re.fullmatch(r"[a-z0-9._-]+",owner),"Неверный идентификатор")
        filename=row["url"].split("/")[-1].split("?")[0]
        # Имя локального файла определяется только известным типом архива.
        suffix=next((x for x in (".tar.zst",".tar.gz",".tar.xz",".zip",".whl",".crate") if filename.endswith(x)),None)
        need(suffix is not None,"Неизвестный тип архива")
        p=tmp/(owner+suffix)
        get(row["url"],p,row["bytes"],row["sha256"])
        members,materials=self.scan(owner,p)
        result={"owner":owner,"url":row["url"],"bytes":row["bytes"],"sha256":row["sha256"],"members":members,"materials":materials,"independent_hash":row.get("independent_hash",True)}
        self.archives.append(result);emit("SOURCE_CATALOG_INPUT",result)
        p.unlink()
    def finish(self):
        dump(self.out/"material-index.json",{"scope":"Каталог точных источников, не заключение о составе исполняемого приложения","archives":self.archives,"materials":self.materials})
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
    summary=c.finish()
    summary["release_approved"]=False
    summary["pending"]=["Сопоставление каталога источников с каждым фактическим компонентом runtime","Проверка точного состава встроенных библиотек и уведомлений","Комплект пересборки/соответствующих исходников и окончательный допуск"]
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
