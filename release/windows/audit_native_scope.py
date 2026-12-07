"""Ограничение области нативного аудита. Не подтверждает право выпуска."""
import hashlib
import json
import re
import tarfile
import tempfile
from pathlib import Path, PurePosixPath
import collect_source_catalog as source

ROOT = Path(__file__).resolve().parent
DROP = {"Qt6Qml.dll", "Qt6QmlMeta.dll", "Qt6QmlModels.dll",
        "Qt6QmlWorkerScript.dll", "Qt6Quick.dll"}
MUPDF = "mupdf-1.28.2-source.tar.gz"

def need(ok, message):
    if not ok:
        raise ValueError(message)

def read(name):
    return json.loads((ROOT / name).read_text(encoding="utf-8"))

def project_scope(projects, root):
    rows = {PurePosixPath(x["name"]).name: x for x in projects}
    need(len(rows) == len(projects), "Повтор проекта")
    pending, visited, unknown, thirdparty = [root], set(), set(), set()
    while pending:
        name = pending.pop()
        if name in visited:
            continue
        need(name in rows, "Неизвестная ссылка проекта: " + name)
        visited.add(name)
        for ref in rows[name]["references"]:
            if not ref:
                unknown.add(name)
            else:
                pending.append(ref)
        thirdparty.update(rows[name]["thirdparty"])
    need(all(re.fullmatch(r"[a-zA-Z0-9._-]+", x) and x not in (".", "..")
             for x in thirdparty), "Неверное имя каталога")
    return {"projects": sorted(visited), "thirdparty": sorted(thirdparty),
            "empty_references": sorted(unknown),
            "scope": "ссылки проектов Windows; не доказательство фактической статической линковки"}

def qt_scope(evidence, refs):
    runtime = evidence["runtime"]
    native = evidence["native"]
    excluded = {"_internal/PySide6/" + n for n in DROP}
    need(excluded <= {x["path"] for x in runtime}, "Не найдено точное исключение Qt")
    retained = [x for x in runtime if x["path"] not in excluded]
    native_retained = [x for x in native if x["path"] not in excluded]
    need({x["path"] for x in native_retained} ==
         {x["path"] for x in retained if x["native"]}, "Неполный PE-реестр")
    forbidden = {x.casefold() for x in DROP}
    incoming = [(x["path"], n) for x in native_retained
                for n in x["imports"] + x["delay_imports"]
                if n.casefold() in forbidden]
    need(not incoming, "У сохранённого PE есть ссылка на исключённую библиотеку")
    provider = {x["name"]: x for x in refs["components"]}
    need(len(provider) == len(refs["components"]), "Повтор записи поставщика Qt")
    modules = []
    for x in retained:
        match = re.fullmatch(r"_internal/PySide6/Qt6([A-Za-z0-9]+)\.dll", x["path"])
        if not match:
            continue
        name = match[1]
        need(name in provider, "Нет ссылки поставщика Qt: " + name)
        row = provider[name]
        need(row["externalReferences"], "Нет ссылки на исходный BOM Qt: " + name)
        modules.append({"name": name, "path": x["path"], "sha256": x["sha256"],
                        "provider_bom_ref": row["bom-ref"],
                        "source_bom_refs": row["externalReferences"]})
    mesa = next((x for x in retained if x["path"] == "_internal/PySide6/opengl32sw.dll"), None)
    return {"retained_files": len(retained), "excluded_files": sorted(excluded),
            "excluded_bytes": sum(x["bytes"] for x in runtime if x["path"] in excluded),
            "direct_qt_modules": sorted(modules, key=lambda x: x["name"]),
            "mesa_bytes": mesa["bytes"] if mesa else None,
            "mesa_pe_consumers": sorted(x["path"] for x in native_retained
                  if "opengl32sw.dll" in [n.casefold() for n in x["imports"] + x["delay_imports"]]),
            "scope": "прямые DLL и ссылки поставщика; динамические загрузки и встроенные компоненты не доказаны"}

def notice_name(name):
    p = PurePosixPath(name)
    return bool(re.match(r"^(licen[cs]e|copying|copyright|notice|authors)([._-].*)?$",
                         p.name, re.IGNORECASE)
                or ("licenses" in [x.casefold() for x in p.parts] and p.suffix.lower() in (".txt", ".md", ".rst", ".license")))

def mupdf_notices(path, candidates):
    groups = {name: {"selected_notices": [], "unselected_notices": [], "source_files": 0}
              for name in candidates}
    seen = set()
    with tarfile.open(path, "r:*") as archive:
        for m in archive:
            if not m.isfile():
                continue
            need(source.safe(m.name) and m.name not in seen, "Неверный или повторный путь MuPDF")
            seen.add(m.name)
            p = PurePosixPath(m.name)
            if len(p.parts) < 4 or p.parts[1] != "thirdparty" or p.parts[2] not in groups:
                continue
            row = groups[p.parts[2]]
            row["source_files"] += 1
            if notice_name(m.name):
                need(0 < m.size <= 8_000_000, "Неверный размер уведомления")
                data = archive.extractfile(m).read()
                need(len(data) == m.size, "Неполное уведомление")
                row["selected_notices" if source.selected(m.name) else "unselected_notices"].append(
                    {"member": m.name, "bytes": m.size, "sha256": hashlib.sha256(data).hexdigest()})
    for row in groups.values():
        for key in ("selected_notices", "unselected_notices"):
            row[key].sort(key=lambda x: x["member"])
    return groups


def embedded_notice_candidates(path):
    """Ищем оригинальные условия в исходниках, не выводя их текст."""
    result = {name: {"paths": [], "marker_counts": {}, "matching_sources": []}
              for name in ("leptonica", "libjpeg")}
    markers = {
        "permission-use": re.compile(rb"permission to use,?\s*copy,?\s*modify", re.I),
        "redistribution": re.compile(rb"redistribution and use", re.I),
        "permission-granted": re.compile(rb"permission is hereby granted", re.I),
        "legal-issues": re.compile(rb"legal issues", re.I),
        "ijg-conditions": re.compile(rb"permission is granted to use,?\s*copy,?\s*modify", re.I),
        "ijg-notice": re.compile(rb"independent jpeg group", re.I),
        "as-is": re.compile(rb"as is", re.I),
    }
    with tarfile.open(path, "r:*") as archive:
        for m in archive:
            if not m.isfile():
                continue
            p = PurePosixPath(m.name)
            if len(p.parts) < 4 or p.parts[1] != "thirdparty" or p.parts[2] not in result:
                continue
            row = result[p.parts[2]]
            name = p.name.casefold()
            if "readme" in name or "license" in name or "licence" in name or "copying" in name or "copyright" in name or "legal" in name:
                row["paths"].append(m.name)
            if not 0 < m.size <= 2_000_000:
                continue
            if p.suffix.lower() not in (".c", ".h", ".cpp", ".txt", ".md", ".ijg", ".html") and not ("readme" in name or "license" in name or "copying" in name):
                continue
            data = archive.extractfile(m).read()
            matched = sorted(k for k, pattern in markers.items() if pattern.search(data))
            for k in matched:
                row["marker_counts"][k] = row["marker_counts"].get(k, 0) + 1
            if any(k in matched for k in ("permission-use", "redistribution", "permission-granted", "ijg-conditions", "legal-issues")):
                row["matching_sources"].append({"member": m.name, "bytes": m.size,
                    "sha256": hashlib.sha256(data).hexdigest(), "markers": matched,
                    "already_selected": source.selected(m.name)})
    for row in result.values():
        row["paths"].sort()
        row["matching_source_count"] = len(row["matching_sources"])
        row["matching_sources"].sort(key=lambda x: (-len(x["markers"]), x["bytes"], x["member"]))
        row["matching_sources"] = row["matching_sources"][:12]
    return result

def selftest():
    fixture = [{"name": "a", "references": ["b", ""], "thirdparty": ["one"]},
               {"name": "b", "references": ["a"], "thirdparty": ["two"]}]
    result = project_scope(fixture, "a")
    need(result["projects"] == ["a", "b"] and result["thirdparty"] == ["one", "two"]
         and result["empty_references"] == ["a"], "Ошибка обхода проекта")
    try:
        project_scope(fixture[:1], "a")
    except ValueError:
        pass
    else:
        raise ValueError("Принята отсутствующая ссылка")
    need(notice_name("x/thirdparty/a/LICENSE.md") and not notice_name("x/README.md"),
         "Ошибка классификации уведомления")
    print("NATIVE_SCOPE_SELFTEST_PASS", flush=True)

def main():
    selftest()
    provenance = read("native-provenance-result.json")
    records = {x["event"]: x["data"] for x in provenance["records"]
               if x["event"] in ("MUPDF_WINDOWS_PROJECTS", "QT_BUILD_SOURCE_REFERENCES")}
    need(set(records) == {"MUPDF_WINDOWS_PROJECTS", "QT_BUILD_SOURCE_REFERENCES"}, "Нет точных доказательств")
    scope = project_scope(records["MUPDF_WINDOWS_PROJECTS"], "mupdfcpp.vcxproj")
    qt = qt_scope(read("evidence.json"), records["QT_BUILD_SOURCE_REFERENCES"])
    rows = [x for x in read("native-source-inputs.json") if x["name"] == MUPDF]
    need(len(rows) == 1, "Нет точного архива MuPDF")
    row = rows[0]
    with tempfile.TemporaryDirectory(prefix="pii-native-scope-") as tmp:
        path = Path(tmp) / MUPDF
        source.get(row["url"], path, row["bytes"], row["sha256"])
        groups = mupdf_notices(path, scope["thirdparty"])
        embedded = embedded_notice_candidates(path)
    scope["archive_sha256"] = row["sha256"]
    scope["notice_candidates"] = groups
    scope["embedded_notice_candidates"] = embedded
    scope["missing_explicit_notice"] = sorted(n for n, x in groups.items()
                                                if not x["selected_notices"] and not x["unselected_notices"])
    scope["unselected_explicit_notice"] = sorted(n for n, x in groups.items() if x["unselected_notices"])
    report = {"qt": qt, "mupdf": scope, "release_approved": False}
    print("NATIVE_SCOPE_REPORT", json.dumps(report, ensure_ascii=True, sort_keys=True), flush=True)
    print("NATIVE_SCOPE_AUDIT_COMPLETE_NOT_RELEASE_APPROVAL", flush=True)

if __name__ == "__main__":
    main()
