"""Сверка публичного платформенного SBOM Qt с точными DLL поставки.
Никакой установки, исполнения или выдачи разрешения на выпуск.
"""
import hashlib,json,re,shutil,struct,subprocess,tempfile,urllib.request,urllib.error,xml.etree.ElementTree as ET,zipfile
from pathlib import Path,PurePosixPath
import collect_source_catalog as source
from probe_qt_installer_metadata import get,emit
ROOT=Path(__file__).resolve().parent
BASE="https://download.qt.io/online/qtsdkrepository/windows_x86/desktop/qt6_6121/qt6_6121_msvc2022_64"
def need(ok,msg):
    if not ok: raise ValueError(msg)
def read(name):return json.loads((ROOT/name).read_text(encoding="utf-8"))
def download(url,path,limit=300_000_000):
    expected=get(url+".sha1",2048).decode("ascii").strip().split()[0].lower()
    need(re.fullmatch(r"[a-f0-9]{40}",expected) is not None,"Нет официальной суммы Qt")
    h1=hashlib.sha1();h256=hashlib.sha256();total=0
    req=urllib.request.Request(url,headers={"User-Agent":"PII-Shield-Qt-build-audit"})
    with urllib.request.urlopen(req,timeout=120) as r,path.open("xb") as f:
        need(r.geturl().startswith("https://"),"Небезопасный адрес")
        while chunk:=r.read(1024*1024):
            total+=len(chunk);need(total<=limit,"Архив Qt слишком велик");h1.update(chunk);h256.update(chunk);f.write(chunk)
    need(h1.hexdigest()==expected,"SHA1 архива Qt не совпал")
    return {"url":url,"sha1":expected,"sha256":h256.hexdigest(),"bytes":total}

def select_archives(raw):
    need(b"<!DOCTYPE" not in raw.upper() and b"<!ENTITY" not in raw.upper(),"Небезопасный XML")
    root=ET.fromstring(raw); result={}
    for x in root.iter("PackageUpdate"):
        name=x.findtext("Name","");version=x.findtext("Version","")
        if "6121" not in name or "msvc2022" not in name or "64" not in name: continue
        if not version.startswith("6.12.1"): continue
        for a in x.findtext("DownloadableArchives","").split(","):
            a=a.strip()
            match=re.match(r"(?i)^(qtbase|qtimageformats|qtsvg)[-.]",a)
            if not match or not a.endswith(".7z") or any(t in a.lower() for t in ("debug","source","doc","examples")):continue
            if not all(re.fullmatch(r"[a-zA-Z0-9._+-]+",v) for v in (name,version,a)):continue
            module=match[1].lower();url=BASE+"/"+name+"/"+version+a
            result.setdefault(module,set()).add(url)
    return {k:sorted(v) for k,v in sorted(result.items())}

def list_members(seven,path):
    raw=subprocess.check_output([seven,"l","-slt","-ba",str(path)],timeout=120).decode("utf-8",errors="strict")
    result={}
    for block in raw.replace("\r\n","\n").split("\n\n"):
        row=dict(line.split(" = ",1) for line in block.splitlines() if " = " in line)
        name=row.get("Path");size=row.get("Size")
        if not name or not size or not size.isdecimal() or row.get("Folder")=="+":continue
        need(source.safe(name) and name not in result,"Неверный путь в архиве Qt")
        result[name]=int(size)
    need(result and len(result)<100000,"Неверный список архива Qt")
    return result
def member(seven,path,name,size):
    need(0<size<=64*1024**2,"Неверный размер члена Qt")
    raw=subprocess.check_output([seven,"x","-so","-y","-spd",str(path),name],timeout=120)
    need(len(raw)==size,"Размер члена Qt не совпал")
    return raw

def normalized_pe(raw):
    try:
        if raw[:2]!=b"MZ":return None
        pe=struct.unpack_from("<I",raw,0x3c)[0]
        if raw[pe:pe+4]!=b"PE\0\0":return None
        opt=pe+24;magic=struct.unpack_from("<H",raw,opt)[0]
        if magic not in (0x10b,0x20b):return None
        dd=opt+(96 if magic==0x10b else 112)
        sec=dd+32;off,size=struct.unpack_from("<II",raw,sec)
        if bool(off)!=bool(size):return None
        if off and (off<sec+8 or off+size!=len(raw)):return None
        out=bytearray(raw[:off] if off else raw)
        out[opt+64:opt+68]=b"\0"*4;out[sec:sec+8]=b"\0"*8
        return hashlib.sha256(out).hexdigest()
    except (struct.error,IndexError):return None

def main():
    try: raw=get(BASE+"/Updates.xml",32*1024**2)
    except (urllib.error.URLError,TimeoutError) as e:
        emit("QT_PLATFORM_BOM_UNAVAILABLE",{"status":getattr(e,"code",None),"reason":type(e).__name__});return
    archives=select_archives(raw)
    emit("QT_PLATFORM_ARCHIVES",{"metadata_sha256":hashlib.sha256(raw).hexdigest(),"archives":archives})
    if not archives or any(len(v)!=1 for v in archives.values()):
        emit("QT_PLATFORM_BOM_UNAVAILABLE",{"reason":"неоднозначный список архивов"});return
    seven=shutil.which("7z") or shutil.which("7zz") or shutil.which("7za")
    need(seven,"Нет штатного 7-Zip")
    evidence=read("evidence.json")
    target={x["path"].removeprefix("_internal/PySide6/"):x for x in evidence["native"]
            if x["path"].startswith("_internal/PySide6/") and
            ("/plugins/" in x["path"] or re.search(r"/Qt6(?:Core|Gui|Network|OpenGL|Svg|Widgets)\.dll$",x["path"]))}
    results=[]
    with tempfile.TemporaryDirectory() as td:
        tmp=Path(td)
        row=next(x for x in read("native-source-inputs.json") if x["name"].startswith("pyside6_essentials-"))
        wheel=tmp/"qt.whl";source.get(row["url"],wheel,row["bytes"],row["sha256"])
        with zipfile.ZipFile(wheel) as wz:
            for mod,urls in archives.items():
                url=urls[0];p=tmp/(mod+".7z")
                try: info=download(url,p)
                except (urllib.error.URLError,TimeoutError,ValueError) as e:
                    emit("QT_PLATFORM_ARCHIVE_UNAVAILABLE",{"module":mod,"reason":str(e),"status":getattr(e,"code",None)});continue
                names=list_members(seven,p)
                matches=[]
                for name,x in target.items():
                    suffix=("/"+name if name.startswith("plugins/") else "/bin/"+name)
                    hits=[n for n in names if ("/"+n).endswith(suffix)]
                    if len(hits)!=1:continue
                    data=member(seven,p,hits[0],names[hits[0]])
                    wheel_data=wz.read("PySide6/"+name)
                    want=hashlib.sha256(wheel_data).hexdigest()
                    need(want==x["sha256"],"Wheel не совпал с кандидатом")
                    h=hashlib.sha256(data).hexdigest()
                    n1=normalized_pe(data);n2=normalized_pe(wheel_data)
                    matches.append({"path":name,"archive_member":hits[0],"provider_sha256":h,
                        "provider_sha1":hashlib.sha1(data).hexdigest(),"candidate_sha256":want,"exact_equal":h==want,
                        "normalized_equal":n1 is not None and n1==n2})
                boms=[]
                for n,size in names.items():
                    if not re.search(r"(?i)(?:^|/)sbom/[^/]+\.spdx\.json$",n) or not 0<size<=16*1024**2:continue
                    data=member(seven,p,n,size);doc=json.loads(data)
                    files=[]
                    for f in doc.get("files",[]):
                        path=f.get("fileName","")
                        for m in matches:
                            if path.lstrip("./").endswith(m["archive_member"].split("/msvc2022_64/")[-1]) or path.lstrip("./").endswith("bin/"+m["path"]) or path.lstrip("./").endswith(m["path"]):
                                hashes={x["algorithm"]:x["checksumValue"].lower() for x in f.get("checksums",[])}
                                if hashes.get("SHA256")==m["provider_sha256"] or hashes.get("SHA1")==m["provider_sha1"]:
                                    files.append({"file":path,"id":f["SPDXID"],"path":m["path"],"hash_verified":True})
                    packages=[{"name":x.get("name"),"version":x.get("versionInfo"),"id":x.get("SPDXID"),"license":x.get("licenseDeclared"),"concluded":x.get("licenseConcluded")} for x in doc.get("packages",[])]
                    rels=[x for x in doc.get("relationships",[]) if x.get("relationshipType") in ("CONTAINS","DEPENDS_ON","STATIC_LINK","DYNAMIC_LINK","HAS_PREREQUISITE","OTHER","BUILD_DEPENDENCY_OF")]
                    boms.append({"member":n,"sha256":hashlib.sha256(data).hexdigest(),"namespace":doc.get("documentNamespace"),"files":files,"packages":packages,"relationships":rels})
                result={"module":mod,"archive":info,"matches":matches,"boms":boms}
                results.append(result)
                emit("QT_PLATFORM_MODULE",result)
                p.unlink()
    emit("QT_PLATFORM_SUMMARY",{"modules":len(results),"exact_matches":sum(m["exact_equal"] for x in results for m in x["matches"]),"normalized_matches":sum(m["normalized_equal"] for x in results for m in x["matches"]),"boms":sum(len(x["boms"]) for x in results),"covered":sum(len(b["files"]) for x in results for b in x["boms"]),"release_approved":False})
if __name__=="__main__":main()
