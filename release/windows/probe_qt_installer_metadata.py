"""Поиск официального реестра Qt для точной сборки Windows.
Не устанавливает Qt, не запускает скачанный код, не считает иной билд эквивалентным.
"""
import hashlib,json,re,urllib.request,urllib.error,xml.etree.ElementTree as ET
from pathlib import Path
BASE="https://download.qt.io/online/qtsdkrepository/windows_x86/desktop/"
VERSION="6.12.1"
def emit(k,v): print(k,json.dumps(v,ensure_ascii=True,sort_keys=True),flush=True)
def get(url,limit):
    req=urllib.request.Request(url,headers={"User-Agent":"PII-Shield-Qt-SBOM-audit"})
    with urllib.request.urlopen(req,timeout=40) as r:
        if not r.geturl().startswith("https://"): raise ValueError("Небезопасный адрес")
        data=r.read(limit+1)
        if len(data)>limit: raise ValueError("Слишком большой ответ")
        return data
def main():
    checked=[]
    for suffix in ("qt6_6121/qt6_6121_msvc2022_64/Updates.xml","qt6_6121/Updates.xml","qt6_6121_x86_64/Updates.xml"):
        url=BASE+suffix
        try:
            raw=get(url,32*1024*1024)
        except (urllib.error.URLError,TimeoutError) as e:
            checked.append({"url":url,"status":getattr(e,"code",None),"error":type(e).__name__})
            continue
        if b"<!DOCTYPE" in raw.upper() or b"<!ENTITY" in raw.upper():
            raise ValueError("Небезопасный XML")
        root=ET.fromstring(raw); rows=[]
        for item in root.iter("PackageUpdate"):
            name=item.findtext("Name","");version=item.findtext("Version","")
            if "6121" not in name or "msvc2022" not in name or "64" not in name: continue
            archives=[a.strip() for a in item.findtext("DownloadableArchives","").split(",") if a.strip()]
            if any(not re.fullmatch(r"[a-zA-Z0-9._+-]+",x) for x in archives+[name,version]):
                raise ValueError("Неверное имя архива")
            if not archives: continue
            selected=[x for x in archives if re.search(r"(?i)(qtbase|qtimageformats|qtsvg|sbom)",x)]
            if selected:
                rows.append({"package":name,"version":version,"archives":selected,
                    "archive_urls":[url.rsplit("/",1)[0]+"/"+name+"/"+version+x for x in selected],
                    "metadata_sha256":hashlib.sha256(raw).hexdigest()})
        checked.append({"url":url,"status":200,"packages":rows})
        if rows: break
    emit("QT_INSTALLER_METADATA",checked)
    print("QT_INSTALLER_METADATA_PROBE_COMPLETE",flush=True)
if __name__=="__main__":main()
