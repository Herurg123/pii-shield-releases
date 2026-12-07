"""Изолированная сборка PyMuPDF из точных публичных исходников.
Не изменяет wheel рабочего профиля, не сохраняет публичный артефакт.
"""
import hashlib,json,os,re,subprocess,sys,tarfile,tempfile,urllib.parse,urllib.request,zipfile
from pathlib import Path,PurePosixPath,PureWindowsPath
import collect_source_catalog as source
ROOT=Path(__file__).resolve().parent
PY={"url":"https://github.com/astral-sh/python-build-standalone/releases/download/20261201/cpython-3.12.16%2B20261201-x86_64-pc-windows-msvc-install_only.tar.gz","bytes":47528372,"sha256":"67d952ecde2c1e0b8d1ccc2912944e44399a7b6d67e5d23184d63c8ae6e8f4fa"}
TOOLS=[("pipcl","13","pipcl-13-py3-none-any.whl"),("libclang","18.1.1","libclang-18.1.1-py2.py3-none-win_amd64.whl"),("swig","4.4.1","swig-4.4.1-py3-none-win_amd64.whl")]
def need(ok,msg):
    if not ok:raise ValueError(msg)
def read(name):return json.loads((ROOT/name).read_text(encoding="utf-8"))
def emit(key,obj):print(key,json.dumps(obj,ensure_ascii=True,sort_keys=True),flush=True)
def pin(row,path):source.get(row["url"],path,row["bytes"],row["sha256"]);return path
def extract(path,dest,root):
    dest.mkdir()
    with tarfile.open(path,"r:*") as t:
        members=t.getmembers();seen=set();total=0
        for m in members:
            p=PurePosixPath(m.name)
            need(p.parts and p.parts[0]==root and source.safe(m.name) and all(not PureWindowsPath(x).is_reserved() and x==x.rstrip(". ") and not any(c in x for c in ':<>|?*"') for x in p.parts),"Небезопасный путь исходника")
            if m.isdir():continue
            k=str(p).casefold();need(k not in seen and m.isfile(),"Повтор файла или ссылка исходника")
            seen.add(k);total+=m.size;need(total<=2*1024**3,"Слишком большой исходник")
        t.extractall(dest,members=members,filter="data")
    return dest/root
def tool_wheel(pkg,version,name,folder):
    url="https://pypi.org/pypi/"+pkg+"/"+version+"/json"
    with urllib.request.urlopen(urllib.request.Request(url,headers={"User-Agent":"PII-Shield-source-rebuild"}),timeout=60) as r:
        need(r.geturl()==url,"Неожиданный адрес метаданных");doc=json.load(r)
    hits=[x for x in doc["urls"] if x["filename"]==name and x["packagetype"]=="bdist_wheel" and not x["yanked"]]
    need(len(hits)==1,"Нет выбранного инструмента "+name);x=hits[0]
    u=urllib.parse.urlsplit(x["url"]);need(u.scheme=="https" and u.netloc=="files.pythonhosted.org","Неверный адрес wheel")
    row={"name":name,"version":version,"url":x["url"],"bytes":x["size"],"sha256":x["digests"]["sha256"]}
    pin(row,folder/name);emit("PYMUPDF_REBUILD_TOOL_PIN",row)
    return folder/name
def main():
    need(sys.platform=="win32" and os.environ.get("GITHUB_REPOSITORY")=="Herurg123/pii-shield-releases" and os.environ.get("RUNNER_ARCH")=="X64","Неверный исполнитель")
    e=read("evidence.json");sr=next(x for x in e["sdists"] if x["name"]=="pymupdf")["sources"][0]
    mr=next(x for x in read("native-source-inputs.json") if x["name"]=="mupdf-1.28.2-source.tar.gz")
    with tempfile.TemporaryDirectory(prefix="pii-pymupdf-source-") as td:
        tmp=Path(td)
        python=extract(pin(PY,tmp/"python.tar.gz"),tmp/"python-base","python")/"python.exe"
        src=extract(pin(sr,tmp/"pymupdf.tar.gz"),tmp/"pymupdf","pymupdf-1.28.2")
        mupdf=extract(pin(mr,tmp/"mupdf.tar.gz"),tmp/"mupdf","mupdf-1.28.2-source")
        emit("PYMUPDF_REBUILD_SOURCE_PINS",{"python":PY["sha256"],"pymupdf":sr["sha256"],"mupdf":mr["sha256"]})
        env={k:v for k,v in os.environ.items() if k.upper() in {"SYSTEMROOT","WINDIR","COMSPEC","SYSTEMDRIVE","NUMBER_OF_PROCESSORS","PROCESSOR_ARCHITECTURE","OS","PATHEXT","PROGRAMFILES","PROGRAMFILES(X86)","PROGRAMDATA","COMMONPROGRAMFILES","COMMONPROGRAMFILES(X86)"}}
        system=Path(env["SYSTEMROOT"])
        for n in ("home","tmp","appdata","localappdata","wheels","out"):(tmp/n).mkdir()
        env.update({"PATH":os.pathsep.join(map(str,[python.parent,python.parent/"DLLs",system/"System32",system])),"HOME":str(tmp/"home"),"USERPROFILE":str(tmp/"home"),"APPDATA":str(tmp/"appdata"),"LOCALAPPDATA":str(tmp/"localappdata"),"TEMP":str(tmp/"tmp"),"TMP":str(tmp/"tmp"),"PYTHONUTF8":"1","PYTHONIOENCODING":"utf-8","PIP_CONFIG_FILE":os.devnull,"PIP_NO_INDEX":"1","PIP_DISABLE_PIP_VERSION_CHECK":"1","GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":os.devnull,"GIT_TERMINAL_PROMPT":"0"})
        def run(*args,timeout=3600,cwd=tmp):
            subprocess.run([str(x) for x in args],cwd=cwd,env=env,check=True,timeout=timeout)
        run(python,"-I","-m","venv",tmp/"venv",timeout=120)
        py=tmp/"venv"/"Scripts"/"python.exe";env["PATH"]=str(py.parent)+os.pathsep+env["PATH"]
        wheels=[tool_wheel(*x,tmp/"wheels") for x in TOOLS]
        run(py,"-I","-m","pip","install","--no-index","--no-deps",*wheels,timeout=120)
        run(py,"-I","-c","import sys,pipcl,clang.cindex; assert sys.version_info[:3]==(3,12,16); print('PYMUPDF_REBUILD_ENV_PASS',sys.version)",timeout=120)
        env.update({"PYMUPDF_SETUP_MUPDF_BUILD":str(mupdf),"PYMUPDF_SETUP_MUPDF_BUILD_TYPE":"release","PYMUPDF_SETUP_MUPDF_TESSERACT":"1","PYMUPDF_SETUP_PY_LIMITED_API":"1","PYMUPDF_SETUP_MUPDF_REBUILD":"1"})
        # Explicit local source directory; pip cannot resolve new dependencies.
        run(py,"-I","-m","pip","wheel","--no-index","--no-deps","--no-build-isolation","--wheel-dir",tmp/"out",src,timeout=3300)
        files=list((tmp/"out").glob("*.whl"));need(len(files)==1 and files[0].name.startswith("pymupdf-1.28.2-") and files[0].name.endswith("win_amd64.whl"),"Неверный результат сборки")
        wheel=files[0];native=[]
        with zipfile.ZipFile(wheel) as z:
            for n in z.namelist():
                if n.lower().endswith((".dll",".pyd")):
                    data=z.read(n);need(data[:2]==b"MZ","Неверный PE")
                    native.append({"member":n,"bytes":len(data),"sha256":hashlib.sha256(data).hexdigest()})
        need(any(x["member"].endswith("mupdfcpp64.dll") for x in native),"Нет MuPDF DLL")
        run(py,"-I","-m","pip","install","--no-index","--no-deps",wheel,timeout=120)
        run(py,"-I","-c","import pymupdf; assert pymupdf.VersionBind=='1.28.2' and pymupdf.VersionFitz=='1.28.2'; d=pymupdf.open(); p=d.new_page(); p.insert_text((40,40),'SYNTHETIC PDF CHECK'); raw=d.tobytes(); d.close(); r=pymupdf.open(stream=raw,filetype='pdf'); assert 'SYNTHETIC PDF CHECK' in r[0].get_text(); print('PYMUPDF_SOURCE_PDF_SMOKE_PASS')",timeout=120)
        with wheel.open("rb") as f:digest=hashlib.file_digest(f,"sha256").hexdigest()
        emit("PYMUPDF_SOURCE_REBUILD_RESULT",{"filename":wheel.name,"bytes":wheel.stat().st_size,"sha256":digest,"native":native,"original_wheel_unchanged":True,"release_approved":False})
        print("PYMUPDF_SOURCE_REBUILD_PASS_NOT_RELEASE_APPROVAL",flush=True)
if __name__=="__main__":main()
