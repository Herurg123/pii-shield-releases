"""Сверка происхождения Microsoft Runtime. Не является разрешением на распространение."""
import hashlib,json,os,re,struct,subprocess,tarfile,tempfile,urllib.request,zipfile
from pathlib import Path
ROOT=Path(__file__).resolve().parent
def need(ok,msg):
    if not ok: raise ValueError(msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def emit(k,v):print(k,json.dumps(v,ensure_ascii=True,sort_keys=True),flush=True)
def get(url,path,size,digest):
    h=hashlib.sha256();n=0
    with urllib.request.urlopen(urllib.request.Request(url,headers={"User-Agent":"PII-Shield-msvc-provenance"}),timeout=120) as r,path.open("xb") as f:
        need(r.geturl().startswith("https://"),"Небезопасный адрес")
        while chunk:=r.read(1048576):
            n+=len(chunk);need(n<=size,"Лишние байты");h.update(chunk);f.write(chunk)
    need(n==size and h.hexdigest()==digest,"Неверный архив")
def pe(data):
    need(data[:2]==b"MZ","Не PE")
    off=struct.unpack_from("<I",data,60)[0];need(data[off:off+4]==b"PE\0\0","Не PE")
    count=struct.unpack_from("<H",data,off+6)[0];opt=off+24;size=struct.unpack_from("<H",data,off+20)[0]
    magic=struct.unpack_from("<H",data,opt)[0];need(magic==0x20b and 0<count<100,"Не x64 PE")
    cert=opt+112+8*4;pos,n=struct.unpack_from("<II",data,cert)
    buf=bytearray(data);buf[opt+64:opt+68]=b"\0"*4;buf[cert:cert+8]=b"\0"*8
    if n:need(pos+n==len(data),"Неожиданное положение подписи");del buf[pos:]
    sections=[]
    for i in range(count):
        j=opt+size+i*40;name=data[j:j+8].rstrip(b"\0").decode("ascii");n,ptr=struct.unpack_from("<II",data,j+16)
        need(ptr+n<=len(data),"Неверная секция");sections.append((name,n,sha(data[ptr:ptr+n])))
    return {"normalized":sha(buf),"sections":sections}
def signature(path):
    script="$s=Get-AuthenticodeSignature -LiteralPath $args[0]; [pscustomobject]@{Status=$s.Status.ToString();Subject=$s.SignerCertificate.Subject;Issuer=$s.SignerCertificate.Issuer}|ConvertTo-Json -Compress"
    # Аргумент пути передаётся через переменную среды, а не вставляется в PowerShell.
    env=dict(os.environ);env["PII_SIG_FILE"]=str(path)
    cmd=script.replace("$args[0]","$env:PII_SIG_FILE")
    raw=subprocess.check_output([str(Path(os.environ["SystemRoot"])/"System32/WindowsPowerShell/v1.0/powershell.exe"),"-NoProfile","-NonInteractive","-Command",cmd],env=env,timeout=60)
    return json.loads(raw.decode("utf-8-sig"))
def main():
    e=json.loads((ROOT/"evidence.json").read_text(encoding="utf-8"));want=[x for x in e["native"] if re.fullmatch(r"(?i)(?:msvcp140(?:_[12])?|vcruntime140(?:_1)?)\.dll",Path(x["path"]).name)]
    need(len(want)==10,"Неверный состав Microsoft Runtime")
    with tempfile.TemporaryDirectory() as td:
        t=Path(td);blobs={}
        for owner in ("pyside6-essentials","shiboken6"):
            w=next(x for x in e["wheels"] if x["name"]==owner)
            with urllib.request.urlopen("https://pypi.org/pypi/"+owner+"/"+w["version"]+"/json",timeout=60) as r: metadata=json.load(r)
            matches=[x for x in metadata["urls"] if x["filename"]==w["filename"] and x["digests"]["sha256"]==w["sha256"] and x["size"]==w["bytes"]]
            need(len(matches)==1 and matches[0]["url"].startswith("https://files.pythonhosted.org/"),"Не найден точный wheel")
            path=t/w["filename"];get(matches[0]["url"],path,w["bytes"],w["sha256"])
            with zipfile.ZipFile(path) as z:
                for x in want:
                    for m in x["wheel_matches"]:
                        if m["package"]==owner:blobs[x["path"]]=z.read(m["member"])
        path=t/"python.tar.gz";get("https://github.com/astral-sh/python-build-standalone/releases/download/20261201/cpython-3.12.16%2B20261201-x86_64-pc-windows-msvc-install_only.tar.gz",path,47528372,"67d952ecde2c1e0b8d1ccc2912944e44399a7b6d67e5d23184d63c8ae6e8f4fa")
        with tarfile.open(path) as z:
            for x in want:
                if x["origin"]=="python-installation":blobs[x["path"]]=z.extractfile("python/"+x["source_relative"]).read()
        need(set(blobs)=={x["path"] for x in want},"Не получены все DLL")
        vswhere=Path(os.environ["ProgramFiles(x86)"])/"Microsoft Visual Studio/Installer/vswhere.exe"
        instances=json.loads(subprocess.check_output([str(vswhere),"-all","-products","*","-format","json","-utf8"],timeout=60).decode("utf-8-sig"))
        official={}
        for inst in instances:
            root=Path(inst["installationPath"])/"VC/Redist/MSVC"
            for f in root.glob("*/x64/Microsoft.VC*.CRT/*.dll"):
                if re.fullmatch(r"(?i)(?:msvcp140(?:_[12])?|vcruntime140(?:_1)?)\.dll",f.name):
                    data=f.read_bytes();official.setdefault(f.name.lower(),[]).append({"redist":f.parent.parent.parent.name,"sha256":sha(data),**pe(data),"signature":signature(f)})
        need(official,"Нет официального каталога REDIST")
        matched=0;valid=0
        for i,x in enumerate(want):
            data=blobs[x["path"]];need(sha(data)==x["sha256"],"Изменились DLL")
            f=t/(str(i)+".dll");f.write_bytes(data);sig=signature(f);identity=pe(data)
            candidates=official.get(Path(x["path"]).name.lower(),[])
            match=[{"redist":c["redist"],"raw_equal":c["sha256"]==sha(data),"normalized_equal":c["normalized"]==identity["normalized"],"sections_equal":c["sections"]==identity["sections"],"signature":c["signature"]} for c in candidates]
            matched+=any(y["normalized_equal"] and y["sections_equal"] for y in match)
            valid+=sig["Status"]=="Valid" and "Microsoft" in (sig.get("Subject") or "")
            emit("MSVC_DLL_PROVENANCE",{"path":x["path"],"sha256":sha(data),"version":x["file_version"],"signature":sig,"redist_comparisons":match})
        emit("MSVC_PROVENANCE_RESULT",{"files":len(want),"valid_microsoft_signatures":valid,"matched_normalized_redist":matched,"redistribution_rights_confirmed":False})
if __name__=="__main__":main()
