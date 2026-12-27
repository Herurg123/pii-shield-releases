"""Сборка проверяемого ZIP-кандидата. Не публикует и не выдаёт лицензионный допуск."""
from pathlib import Path
import hashlib, json, shutil, zipfile, stat, sys, datetime

VERSION = "0.20.015"
EXE = f"PII-Shield-v{VERSION}.exe"
MUTABLE = {EXE, "_internal/base_library.zip"}
OPTIONAL_DROP = {"_internal/PySide6/"+n+".dll" for n in ("Qt6Qml","Qt6QmlMeta","Qt6QmlModels","Qt6QmlWorkerScript","Qt6Quick")}
CORE = "2bca5ccdce805af6e074cd5bb8219a2bfac47f110d3e5a0c68ed2eb6ce2e3d68"
DESKTOP = "314003134a26214eec4a631063a324d5bd3eeae3e8da190863bd69a32fd4d4f4"

def need(ok, message):
    if not ok:
        raise ValueError(message)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def dump(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, ensure_ascii=False, sort_keys=True, indent=2)+"\n", encoding="utf-8")

def read(path):
    def pairs(xs):
        d = {}
        for k,v in xs:
            need(k not in d, "Повтор ключа JSON")
            d[k] = v
        return d
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=pairs)

def scan(root, path_key, file_hash):
    rows, seen = [], set()
    for p in sorted(root.rglob("*")):
        name = p.relative_to(root).as_posix()
        key = path_key(name)
        need(key not in seen, "Коллизия пути: "+name)
        seen.add(key)
        st = p.lstat()
        need(not p.is_symlink() and not getattr(st,"st_file_attributes",0)&0x400, "Ссылка: "+name)
        if p.is_dir():
            continue
        need(stat.S_ISREG(st.st_mode), "Особый файл: "+name)
        need(not any(x in {".git","pii-shield-data","writer.lock",".env"} or x.startswith(".env.") or x.endswith(".pii") for x in key.split("/")), "Закрытый объект: "+name)
        with p.open("rb") as f:
            size, digest = file_hash(f)
        rows.append({"path":name,"bytes":size,"sha256":digest})
    need(0<len(rows)<=20000 and sum(x["bytes"] for x in rows)<=2*1024**3, "Размер комплекта")
    return rows

def by_path(rows):
    d = {x["path"]:(x["bytes"],x["sha256"]) for x in rows}
    need(len(d)==len(rows), "Повтор пути")
    return d

def assemble(payload, observed, native, archive_inventory, desktop, wheelhouse, python_root, bundle, license_bundle, orchestrator_commit, output):
    # Используются только инструменты точного, уже сверенного публичного Desktop.
    sys.path.insert(0,str(desktop/"scripts"))
    from release_evidence import path_key, inventory, file_hash
    from build_readme_pdf import build, verify_pdf
    evidence = read(bundle/"evidence.json")
    sys.path.insert(0,str(bundle))
    from distribution_inventory import dependency_baseline
    runtime = scan(payload,path_key,file_hash)
    actual, baseline = by_path(runtime), by_path(dependency_baseline(evidence["runtime"],VERSION))
    need(len(runtime)==225 and actual==by_path(observed), "Изменение после автономных проверок")
    need(set(actual)==set(baseline)-OPTIONAL_DROP, "Изменился разрешённый состав")
    need(all(actual[p]==baseline[p] for p in actual if p not in MUTABLE), "Изменились байты зависимости")
    need(len(native)==81 and all(x["source_equals_payload"] for x in native), "Нет полной нативной сверки")
    need({x["path"]:x["sha256"] for x in native}=={x["path"]:x["sha256"] for x in observed if x["native"]}, "Нативный состав отличается")
    need({x["path"]:(x["origin"],x["source_relative"],x["wheel_matches"]) for x in native}=={x["path"]:(x["origin"],x["source_relative"],x["wheel_matches"]) for x in dependency_baseline(evidence["native"],VERSION) if x["path"] not in OPTIONAL_DROP}, "Изменился источник DLL")
    for p,(size,digest) in actual.items():
        need(p==EXE or p.startswith("_internal/"),"Неожиданный файл")
        if Path(p).suffix.lower() in {".docx",".xlsx",".xlsm",".doc",".xls",".csv",".vault"}:
            need((p,size,digest)==("_internal/docx/templates/default.docx",38116,"2094b5bddffe9cf973d61fe03388413804f034160718494a65db7e98da40d35d"),"Неожиданный документ")
    output.mkdir(parents=True,exist_ok=False)
    stage=output/"stage"
    shutil.copytree(payload,stage)
    for name in ("LICENSE","LICENSES/docs-masked-MIT.txt"):
        target=stage/name
        target.parent.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(desktop/name,target)
    for name in ("README.md","BUILD.md","UPDATE_WINDOWS.txt","THIRD_PARTY_NOTICES.md"):
        shutil.copyfile(bundle/("candidate-"+name),stage/name)
    build(stage/"README.md",stage/"README.pdf",VERSION)
    wheels={w["name"]:w for w in evidence["wheels"]}
    # Сохраняем материалы проверенного профиля, включая сборочные зависимости.
    # Они не считаются автоматически частью runtime.
    for m in evidence["materials"]:
        owner,p=m["owner"],m["path"]
        rel="LICENSES/evidence/"+owner+"/"+p
        path_key(rel)
        if owner=="python-archive":
            need(p.startswith("python/"),"Неожиданный путь Python")
            raw=(python_root/p.removeprefix("python/")).read_bytes()
        else:
            w=wheels[owner]
            with zipfile.ZipFile(wheelhouse/w["filename"]) as z:
                raw=z.read(p)
        need(len(raw)==m["bytes"] and sha(raw)==m["sha256"],"Изменились исходные материалы")
        dest=stage/rel
        dest.parent.mkdir(parents=True,exist_ok=True)
        need(not dest.exists(),"Повтор материала")
        dest.write_bytes(raw)
    dump(stage/"LICENSES"/"runtime-inventory.json",{"files":runtime,"native":native,"archive_inventory":archive_inventory})
    dump(stage/"LICENSES"/"wheel-inventory.json",{"wheels":evidence["wheels"],"sdists":evidence["sdists"],"materials":evidence["materials"],"scope":"Исторический закреплённый профиль из 36 wheel; дополнительный pytest-timeout 2.4.0 проверяется отдельно и используется только в тестах, не в EXE. Не утверждение включения всех пакетов"})
    # Каталог сформирован из закреплённых публичных источников, а не из окружения приложения.
    import re
    need(re.fullmatch(r"[0-9a-f]{64}",orchestrator_commit),"Неверный снимок сценариев")
    sys.path.insert(0,str(bundle))
    from prepare_licensing import verify_catalog
    need({p.name for p in license_bundle.iterdir()}=={"source-catalog","components"},"Лишний каталог лицензий")
    catalog_dir=license_bundle/"source-catalog"
    need({p.name for p in catalog_dir.iterdir()}=={"materials","material-index.json","provider-sboms.json","qt-attribution-index.json","cryptography-cargo-lock-index.json","source-parse-warnings.json","catalog-summary.json"},"Лишний объект каталога источников")
    verify_catalog(catalog_dir)
    component_dir=license_bundle/"components"
    need({p.name for p in component_dir.iterdir()}=={"component-inventory.json","SBOM.components.spdx.json"},"Лишний объект реестра")
    component=read(component_dir/"component-inventory.json")
    from release_review import load
    plan,review=load(bundle,verify_pins=True)
    from distribution_inventory import CATALOG_FILES,public_component,public_sbom,check_layout,no_control
    public=public_component(component,plan,review is not None,orchestrator_commit)
    need(by_path(component["outer"])==actual,"Реестр не соответствует фактическим байтам")
    need(len(component["frozen"])==709 and len(component["components"])>=68,"Неполный реестр")
    need(component["core_commit"]==CORE and component["desktop_commit"]==DESKTOP,"Неверный снимок реестра")
    # Сканируем подготовленное дерево до копирования и сверяем повторно после.
    license_rows=scan(license_bundle,path_key,file_hash)
    target=stage/"LICENSES"/"native-catalog"
    final_catalog=target/"source-catalog"
    shutil.copytree(catalog_dir/"materials",final_catalog/"materials")
    for name in sorted(CATALOG_FILES):
        shutil.copyfile(catalog_dir/name,final_catalog/name)
    selected={p:v for p,v in by_path(license_rows).items()
              if p.startswith("source-catalog/materials/") or
              p in {"source-catalog/"+n for n in CATALOG_FILES}}
    need(by_path(scan(target,path_key,file_hash))==selected,"Лицензионные материалы изменились при копировании")
    component_path=target/"components"/"component-inventory.json"
    dump(component_path,public)
    dump(target/"components"/"SBOM.components.spdx.json",
         public_sbom(read(component_dir/"SBOM.components.spdx.json"),component_path.read_bytes()))
    shutil.copyfile(target/"components"/"SBOM.components.spdx.json",stage/"SBOM.components.spdx.json")
    shutil.copyfile(bundle/"MICROSOFT-RUNTIME.md",stage/"LICENSES"/"MICROSOFT-RUNTIME.md")
    for name in ("runtime-inventory.json","wheel-inventory.json"):
        no_control(read(stage/"LICENSES"/name))
    with (stage/"BUILD.md").open("a",encoding="utf-8") as f:
        f.write("\nТочный снимок сценариев сборки: https://github.com/Herurg123/pii-shield-releases/tree/"+orchestrator_commit+"/release/windows-020015\n")
        f.write("Точные ссылки, ревизии и SHA-256 исходных архивов: LICENSES/native-catalog/source-catalog/material-index.json. Лицензионные материалы сохранены без изменения байтов. Компонентный реестр привязан к фактическому составу комплекта. Отчёты проверок доступны в точной ревизии сценариев сборки.\n")
    # Один читаемый документ со ссылками; оригинальные тексты остаются в LICENSES.
    source_index=read(catalog_dir/"material-index.json")
    with (stage/"THIRD_PARTY_NOTICES.md").open("a",encoding="utf-8") as f:
        root="https://github.com/Herurg123/pii-shield-releases/tree/"+orchestrator_commit+"/release/windows-020015"
        f.write("\n## Точный снимок исходников и сценариев этой сборки\n\n"+root+"\n\n")
        f.write("Точные входы и сведения о лицензиях в репозитории:\n\n")
        for name in ("source-inputs.json","native-source-inputs.json","evidence.json","source-catalog-result.json"):
            f.write("- ["+name+"]("+root+"/"+name+")\n")
        f.write("\n## Закреплённые архивы и ревизии\n\n")
        f.write("Каталог содержит как исходные материалы, так и бинарные доказательства. Ссылка на бинарник не заменяет исходный код.\n\n")
        for row in sorted(source_index["archives"],key=lambda x:x["owner"]):
            if "repository" in row:
                url="https://github.com/"+row["repository"]+"/tree/"+row["commit"]
                f.write("- "+row["owner"]+": "+url+"\n")
            else:
                f.write("- "+row["owner"]+": "+row["url"]+"; SHA-256: "+row["sha256"]+"\n")
    # Файловый SPDX: неизвестные лицензии честно остаются NOASSERTION.
    # До выпуска требуется утверждённая привязка всех компонентов и текстов.
    files, relationships = [], []
    for i,x in enumerate(scan(stage,path_key,file_hash),1):
        p=stage/x["path"]
        with p.open("rb") as f:
            h1=hashlib.file_digest(f,"sha1").hexdigest()
        fid=f"SPDXRef-File-{i}"
        files.append({"fileName":"./"+x["path"],"SPDXID":fid,"checksums":[{"algorithm":"SHA1","checksumValue":h1},{"algorithm":"SHA256","checksumValue":x["sha256"]}],"licenseConcluded":"NOASSERTION","licenseInfoInFiles":["NOASSERTION"],"copyrightText":"NOASSERTION"})
        relationships.append({"spdxElementId":"SPDXRef-Application","relationshipType":"CONTAINS","relatedSpdxElement":fid})
    relationships.append({"spdxElementId":"SPDXRef-DOCUMENT","relationshipType":"DESCRIBES","relatedSpdxElement":"SPDXRef-Application"})
    package={"name":"PII Shield Desktop","SPDXID":"SPDXRef-Application","versionInfo":VERSION,"downloadLocation":"https://github.com/Herurg123/pii-shield-desktop/tree/"+DESKTOP,"filesAnalyzed":False,"licenseDeclared":"AGPL-3.0-only","licenseConcluded":"NOASSERTION","copyrightText":"NOASSERTION"}
    dump(stage/"SBOM.spdx.json",{"spdxVersion":"SPDX-2.3","dataLicense":"CC0-1.0","SPDXID":"SPDXRef-DOCUMENT","name":"PII Shield Windows file inventory","documentNamespace":"https://github.com/Herurg123/pii-shield-releases/spdx/"+sha(json.dumps(files,sort_keys=True).encode()),"creationInfo":{"created":datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),"creators":["Tool: PII Shield packager"]},"documentComment":"Файловый реестр комплекта; компонентный SBOM приведён отдельно. Внешний манифест включает сам файловый SBOM.","packages":[package],"files":files,"relationships":relationships})
    rows=scan(stage,path_key,file_hash)
    need({x["path"]:(x["bytes"],x["sha256"]) for x in rows if x["path"]==EXE or x["path"].startswith("_internal/")}==actual,"Упаковка изменила приложение")
    check_layout(by_path(rows),actual,source_index,evidence)
    archive=output/"PII-Shield-windows-x64.CANDIDATE.zip"
    with zipfile.ZipFile(archive,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=6,allowZip64=False) as z:
        for x in rows:
            z.write(stage/x["path"],x["path"])
    with archive.open("rb") as f:
        size,digest=file_hash(f)
    manifest={"schema":1,"scope":"windows-x64-outer-payload","version":VERSION,"core_commit":CORE,"desktop_commit":DESKTOP,"archive_sha256":digest,"orchestrator_commit":orchestrator_commit,"files":rows}
    dump(output/"manifest.json",manifest)
    with zipfile.ZipFile(archive) as z:
        need(by_path(inventory(z))==by_path(rows),"ZIP не совпал с манифестом")
        verify_pdf(z.read("README.pdf"),z.read("README.md"),VERSION)
    with archive.open("rb") as f:
        need(file_hash(f)==(size,digest),"ZIP изменился")
    print("CANDIDATE_ZIP_CHECK_PASS",json.dumps({"bytes":size,"sha256":digest,"files":len(rows),"manifest_sha256":sha((output/"manifest.json").read_bytes()),"release_approved":False}),flush=True)
    return archive,output/"manifest.json"
