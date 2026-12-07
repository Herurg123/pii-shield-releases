"""Проверка соответствующего архива MuPDF внутри точного sdist PyMuPDF.
Не выполняет сторонний код; исходники и оригинальные уведомления сверяются по байтам.
"""
import hashlib,json,re,tarfile,tempfile,xml.etree.ElementTree as ET
from pathlib import Path,PurePosixPath
import collect_source_catalog as source
from audit_native_scope import project_scope
ROOT=Path(__file__).resolve().parent
def need(ok,msg):
    if not ok: raise ValueError(msg)
def read(name):return json.loads((ROOT/name).read_text(encoding="utf-8"))
def emit(key,obj):print(key,json.dumps(obj,ensure_ascii=True,sort_keys=True),flush=True)
def digest(b):return hashlib.sha256(b).hexdigest()
def pin(row,tmp):
    p=tmp/(row.get("filename") or row["name"])
    source.get(row["url"],p,row["bytes"],row["sha256"])
    return p
def tar_rows(path):
    rows={};dirs=set()
    with tarfile.open(path,"r:*") as t:
        for m in t:
            need(source.safe(m.name) and m.name not in rows,"Повтор файла или небезопасный путь: "+repr(m.name))
            if m.isdir():dirs.add(m.name);continue
            need(m.name not in dirs,"Коллизия файла и каталога: "+repr(m.name))
            if not m.isfile():
                # Ссылки не извлекаются; их метаданные также сравниваются.
                rows[m.name]={"kind":str(m.type),"target":m.linkname};continue
            need(0<=m.size<=150_000_000,"Неверный размер члена архива")
            f=t.extractfile(m);need(f is not None,"Нет данных")
            h=hashlib.sha256();n=0
            while b:=f.read(1024*1024):h.update(b);n+=len(b)
            need(n==m.size,"Не совпал размер")
            rows[m.name]={"kind":"file","bytes":n,"sha256":h.hexdigest()}
    return rows
def notice(name):
    p=PurePosixPath(name);s=p.name.casefold()
    return source.selected(name) or bool(re.search(r"licen[cs]e|copying|copyright|notice|legal|^ftl\.|^gplv?[23]\.",s))
def audit(path,candidates):
    groups={n:{"materials":[],"metadata":[],"files":0} for n in candidates}
    projects={};seen=set()
    with tarfile.open(path,"r:*") as t:
        for m in t:
            if not m.isfile():continue
            need(m.name not in seen and source.safe(m.name),"Неверный путь")
            seen.add(m.name);p=PurePosixPath(m.name)
            if len(p.parts)<3:continue
            if p.suffix.lower()==".vcxproj" and p.parts[1:3]==("platform","win32"):
                need(m.size<=8_000_000,"Слишком большой проект")
                data=t.extractfile(m).read()
                need(b"<!DOCTYPE" not in data.upper() and b"<!ENTITY" not in data.upper(),"Небезопасный XML")
                root=ET.fromstring(data);counts={}
                for el in root.iter():
                    if el.tag.split("}")[-1]!="ClCompile" or not el.get("Include"):continue
                    parts=el.get("Include").replace("\\","/").split("/")
                    if "thirdparty" not in parts:continue
                    j=parts.index("thirdparty")
                    if j+1>=len(parts):continue
                    group=parts[j+1];row=counts.setdefault(group,{"listed":0,"excluded_release_x64":0,"conditional":0})
                    row["listed"]+=1
                    if el.get("Condition"):row["conditional"]+=1
                    for ch in el:
                        if ch.tag.split("}")[-1]=="ExcludedFromBuild" and (ch.text or "").strip().lower()=="true":
                            cond=ch.get("Condition","")
                            if not cond or "Release|x64" in cond:row["excluded_release_x64"]+=1
                projects[p.name]=counts
            if len(p.parts)<4 or p.parts[1]!="thirdparty" or p.parts[2] not in groups:continue
            row=groups[p.parts[2]];row["files"]+=1
            if not 0<m.size<=8_000_000:continue
            if notice(m.name):
                data=t.extractfile(m).read()
                row["materials"].append({"member":m.name,"bytes":len(data),"sha256":digest(data),"already_selected":source.selected(m.name) or m.name in source.MUPDF_NOTICE_HASHES})
                # Только краткие идентификаторы лицензии и ссылки на файлы, без вывода текста уведомлений.
                sample=data[:120000].decode("utf-8",errors="replace")
                tags=[label for label,pat in {
                    "MIT":r"MIT License|Permission is hereby granted, free of charge",
                    "BSD":r"Redistribution and use in source and binary forms",
                    "Apache-2.0":r"Apache License[\s\S]{0,80}Version 2\.0",
                    "AGPL":r"GNU Affero General Public License",
                    "GPL":r"GNU GENERAL PUBLIC LICENSE|GNU General Public License",
                    "FTL":r"FreeType Project License",
                    "IJG":r"Independent JPEG Group",
                    "Zlib":r"This software is provided .as-is.",
                }.items() if re.search(pat,sample,re.I)]
                row["materials"][-1]["markers"]=tags
                if p.name.casefold()=="license.txt" and p.parts[2]=="freetype":
                    row["freetype_refs"]=sorted(set(re.findall(r"(?i)\b(?:FTL|GPLv2)\.TXT\b",sample)))
            elif p.name.casefold() in ("cmakelists.txt","configure.ac","meson.build","version.h","version.txt","package.json","makefile") and len(p.parts)<=6:
                data=t.extractfile(m).read().decode("utf-8",errors="replace")
                lines=[x.strip()[:200] for x in data.splitlines() if re.search(r"(?i)(?:\bVERSION\b|VERSION_(?:MAJOR|MINOR|PATCH)|(?:MAJOR|MINOR|PATCH)_VERSION)",x) and re.search(r"\d",x)]
                if lines:row["metadata"].append({"member":m.name,"version_lines":lines[:8]})
    for k,row in groups.items():
        row["materials"].sort(key=lambda x:x["member"])
        row["metadata"]=sorted(row["metadata"],key=lambda x:x["member"])[:10]
        need(row["files"] and row["materials"],"Нет материалов "+k)
    return groups,projects
def main():
    e=read("evidence.json");n=read("native-source-inputs.json")
    sr=next(x for x in e["sdists"] if x["name"]=="pymupdf")["sources"]
    need(len(sr)==1,"Нет точного исходного пакета PyMuPDF")
    mr=next(x for x in n if x["name"]=="mupdf-1.28.2-source.tar.gz")
    prov=next(x["data"] for x in read("native-provenance-result.json")["records"] if x["event"]=="MUPDF_WINDOWS_PROJECTS")
    scope=project_scope(prov,"mupdfcpp.vcxproj");need(len(scope["thirdparty"])==16,"Изменилась область MuPDF")
    with tempfile.TemporaryDirectory() as td:
        tmp=Path(td);s=pin(sr[0],tmp);m=pin(mr,tmp)
        original_rows=tar_rows(m)
        original_files={k.split("/",1)[1]:v for k,v in original_rows.items() if "/" in k}
        nested=tmp/"nested-mupdf.tgz";setup_info={};embedded=None;embedded_root=None
        with tarfile.open(s,"r:*") as t:
            members=t.getmembers()
            emit("PYMUPDF_SDIST_LAYOUT",{"top_directories":sorted({"/".join(PurePosixPath(x.name).parts[:2]) for x in members if len(PurePosixPath(x.name).parts)>=2}),"version_headers":[x.name for x in members if x.isfile() and x.name.endswith("/include/mupdf/fitz/version.h")],"members":len(members)})
            hits=[x for x in members if x.isfile() and len(PurePosixPath(x.name).parts)==2 and re.fullmatch(r"mupdf(?:-1\.28\.2(?:-source)?)?\.(?:tgz|tar\.gz)",PurePosixPath(x.name).name,re.I)]
            need(len(hits)<=1,"Неоднозначный вложенный архив")
            setup=t.extractfile("pymupdf-1.28.2/setup.py").read()
            setup_info={"sha256":digest(setup),"uses_nested_archive":b"if m is None and os.path.isfile(mupdf_tgz)" in setup,"default_archive_url":b"https://mupdf.com/downloads/archive/mupdf-" in setup}
            if hits:
                f=t.extractfile(hits[0]);h=hashlib.sha256();nbytes=0
                with nested.open("xb") as out:
                    while b:=f.read(1024*1024):nbytes+=len(b);need(nbytes<=150_000_000,"Слишком большой вложенный архив");h.update(b);out.write(b)
                need(nbytes==hits[0].size,"Не совпал размер вложенного архива")
                embedded={"sha256":h.hexdigest(),"bytes":nbytes}
            else:
                roots=[x.name.removesuffix("/include/mupdf/fitz/version.h") for x in members if x.isfile() and x.name.endswith("/include/mupdf/fitz/version.h")]
                if len(roots)==1:embedded_root=roots[0]+"/"
        exact=embedded is not None and embedded["sha256"]==mr["sha256"] and embedded["bytes"]==mr["bytes"]
        if embedded is not None:
            rows=tar_rows(nested);candidate={k.split("/",1)[1]:v for k,v in rows.items() if "/" in k}
        elif embedded_root:
            rows=tar_rows(s);candidate={k.removeprefix(embedded_root):v for k,v in rows.items() if k.startswith(embedded_root)}
        else:candidate={}
        missing=sorted(set(original_files)-set(candidate));extra=sorted(set(candidate)-set(original_files))
        changed=sorted(k for k in set(original_files)&set(candidate) if original_files[k]!=candidate[k])
        same_tree=bool(candidate) and not missing and not changed and not extra
        emit("MUPDF_SOURCE_CORRESPONDENCE",{"sdist_sha256":sr[0]["sha256"],"upstream_sha256":mr["sha256"],"nested":embedded,"embedded_root":embedded_root,"exact_archive_equal":exact,"member_tree_equal":same_tree,"members":len(original_files),"candidate_members":len(candidate),"missing":len(missing),"changed":len(changed),"extra":len(extra),"missing_sample":missing[:30],"changed_sample":changed[:30],"extra_sample":extra[:30],"setup":setup_info})
        groups,projects=audit(m,scope["thirdparty"])
    emit("MUPDF_LICENSE_GROUPS",groups)
    emit("MUPDF_PROJECT_COMPILE_ITEMS",{k:v for k,v in projects.items() if k in scope["projects"]})
    print("MUPDF_SOURCE_SCOPE_PASS_NOT_RELEASE_APPROVAL",flush=True)
    if not same_tree:print("MUPDF_SOURCE_CORRESPONDENCE_UNRESOLVED",flush=True)
if __name__=="__main__":main()
