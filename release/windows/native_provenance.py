"""Сверка точных метаданных нативных сборок и официальных архивов OpenSSL."""
import hashlib,json,os,re,subprocess,tarfile,tempfile,urllib.request,zipfile,xml.etree.ElementTree as ET
from pathlib import Path,PurePosixPath
ROOT=Path(__file__).resolve().parent
def need(ok,msg):
    if not ok: raise ValueError(msg)
def emit(k,v): print(k,json.dumps(v,ensure_ascii=True,sort_keys=True),flush=True)
def get(url,path,size,sha):
    h=hashlib.sha256();n=0
    with urllib.request.urlopen(urllib.request.Request(url,headers={"User-Agent":"PII-Shield-native-provenance"}),timeout=120) as r,path.open("xb") as f:
        need(r.geturl().startswith("https://"),"Небезопасное перенаправление")
        while chunk:=r.read(1048576):
            n+=len(chunk);need(n<=size,"Лишние байты");h.update(chunk);f.write(chunk)
    need(n==size and h.hexdigest()==sha,"Не совпал архив")
    emit("PROVENANCE_INPUT",{"url":url,"bytes":n,"sha256":sha})
def main():
    need(os.environ.get("GITHUB_REPOSITORY")=="Herurg123/pii-shield-releases","Неверный репозиторий")
    with tempfile.TemporaryDirectory() as td:
        root=Path(td)
        for version,size,sha,checksize,checksha in [
            ("4.1.1",55863916,"cb6a1080edd2f71fd0cf785d57df479fe67998aa166151f407cb50e50db8fc62",87,"e92299a525f1174ed54d7ad7045b133dbb0384149e05a8269945ecc9a0bf4579"),
            ("3.5.10",53337293,"809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03",88,"1532f0d480492cb3b0ba11e1df47a156c67a574ea8d30cb48a33503bb6afedc3")]:
            name="openssl-"+version+".tar.gz";url="https://github.com/openssl/openssl/releases/download/openssl-"+version+"/"+name
            check=root/(name+".sha256");get(url+".sha256",check,checksize,checksha)
            need(re.search(r"\b"+sha+r"\b",check.read_text(encoding="ascii")),"Официальный SHA отличается")
            f=root/name;get(url,f,size,sha)
            materials=[]
            with tarfile.open(f) as t:
                for m in t:
                    if m.isfile() and m.size<1_000_000 and len(PurePosixPath(m.name).parts)<=2 and re.match(r"(?i)^(license|copying|notice|copyright|authors)([._-].*)?$",PurePosixPath(m.name).name):
                        data=t.extractfile(m).read();materials.append({"member":m.name,"bytes":len(data),"sha256":hashlib.sha256(data).hexdigest()})
            need(materials,"Нет лицензионных материалов OpenSSL")
            emit("OPENSSL_SOURCE_PASS",{"version":version,"sha256":sha,"materials":materials})
            f.unlink()
        py=root/"python.tar.zst"
        get("https://github.com/astral-sh/python-build-standalone/releases/download/20261201/cpython-3.12.16%2B20261201-x86_64-pc-windows-msvc-pgo-full.tar.zst",py,44085912,"15398ece48353ca3f2486cbddc5d35c761a0cde4f9c33e425a517a31f0b483e9")
        proc=subprocess.Popen(["zstd","-dc",str(py)],stdout=subprocess.PIPE)
        docs=[]
        with tarfile.open(fileobj=proc.stdout,mode="r|") as t:
            for m in t:
                if m.isfile() and PurePosixPath(m.name).name=="PYTHON.json" and m.size<8_000_000:
                    data=t.extractfile(m).read();docs.append((m.name,json.loads(data),hashlib.sha256(data).hexdigest()))
        while proc.stdout.read(1048576): pass
        proc.stdout.close();need(proc.wait()==0 and len(docs)==1,"Нет единственного PYTHON.json")
        member,doc,sha=docs[0];info=doc.get("build_info",{})
        names={"_asyncio","_bz2","_ctypes","_decimal","_elementtree","_hashlib","_lzma","_multiprocessing","_overlapped","_queue","_socket","_ssl","_uuid","_wmi","pyexpat","select","unicodedata","zlib"}
        extensions=info.get("extensions",{})
        emit("PYTHON_BUILD_METADATA",{"member":member,"sha256":sha,"keys":sorted(doc),"licenses":doc.get("licenses"),"license_path":doc.get("license_path"),"python_version":doc.get("python_version"),"core":info.get("core"),"extensions":{k:v for k,v in extensions.items() if k in names}})
        qt=root/"qt.whl"
        get("https://files.pythonhosted.org/packages/6f/f0/8db372b4730d9a847edd7c1007f23a468e5ee529a322a2e7d26fc788186f/pyside6_essentials-6.12.1-cp310-abi3-win_amd64.whl",qt,81906382,"b5b31abbf2d5c64e8b756d81b198744ef62b0a3c47f0e33ca87523fdd369a9ea")
        with zipfile.ZipFile(qt) as z:
            name="pyside6_essentials-6.12.1.dist-info/sboms/pyside6-essentials-6.12.1.cdx.json";doc=json.loads(z.read(name))
            selected=[]
            for x in doc.get("components",[]):
                if x.get("name") in {"Core","Gui","Network","OpenGL","Widgets","Svg","QtCore","QtGui","QtNetwork","QtOpenGL","QtWidgets","QtSvg","Qml","Quick"}:
                    selected.append({k:x.get(k) for k in ("name","version","bom-ref","purl","externalReferences","properties","evidence")})
            emit("QT_BUILD_SOURCE_REFERENCES",{"components":selected,"metadata_component":doc.get("metadata",{}).get("component",{})})
        mu=root/"mupdf.tar.gz";get("https://mupdf.com/downloads/archive/mupdf-1.28.2-source.tar.gz",mu,68898646,"44075a84e329db55b9bef5f342a70fd26d69e48ad1d33cb89d9664581c641156")
        projects=[]
        with tarfile.open(mu) as t:
            for m in t:
                if not m.isfile() or m.size>4_000_000: continue
                if "/platform/win32/" in m.name and m.name.endswith(".vcxproj"):
                    raw=t.extractfile(m).read()
                    doc=ET.fromstring(raw);refs=[];third=set();defs=[]
                    for x in doc.iter():
                        tag=x.tag.split("}")[-1];inc=x.attrib.get("Include","")
                        if tag=="ProjectReference": refs.append(inc)
                        if "thirdparty" in inc.lower():
                            parts=inc.replace("\\","/").split("/")
                            for i,v in enumerate(parts):
                                if v.lower()=="thirdparty" and i+1<len(parts): third.add(parts[i+1])
                        if tag=="PreprocessorDefinitions" and x.text: defs.append(x.text)
                    projects.append({"name":m.name,"references":sorted(set(refs)),"thirdparty":sorted(third),"definitions":sorted(set(defs))})
        need(projects,"Нет проектов Windows MuPDF")
        emit("MUPDF_WINDOWS_PROJECTS",projects)
        emit("NATIVE_PROVENANCE_PASS",{"openssl":2,"python_metadata":True,"qt_refs":len(selected),"mupdf_projects":len(projects),"release_approved":False})
if __name__=="__main__":main()
