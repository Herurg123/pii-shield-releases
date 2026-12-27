"""Пользовательская документация состава, отделённая от внутренней приёмки.

Оригинальные материалы поставщиков не преобразуются. Никакой флаг в
пользовательском ZIP не является разрешением на его публикацию.
"""
import re
import hashlib

WEB = "https://github.com/Herurg123/pii-shield-releases"
CATALOG_FILES = {"material-index.json", "provider-sboms.json",
                 "qt-attribution-index.json", "cryptography-cargo-lock-index.json"}
PUBLIC_FIELDS = {"schema", "version", "core_commit", "desktop_commit", "scope",
                 "outer", "frozen", "components", "evidence_root"}
INTERNAL_FIELDS = {"schema", "version", "core_commit", "desktop_commit", "scope",
                   "outer", "frozen", "components", "native_scope_evidence",
                   "pending", "reviewed_for_draft", "scope_notes", "release_approved"}
CONTROL = {"release_approved", "publication_approval", "reviewed_for_draft", "pending"}
SCOPE = ("Реестр фактических файлов, модулей и компонентов поставщиков. "
         "Потенциальные зависимости отмечены отдельно; точная статическая линковка "
         "всех групп и неизвестные лицензии не объявляются установленными.")
SPDX_NAME = "PII Shield Windows component inventory"

def need(ok, message):
    if not ok:
        raise ValueError(message)

def no_control(value):
    if isinstance(value, dict):
        need(not CONTROL.intersection(value), "Промежуточный статус в пользовательском реестре")
        for item in value.values():
            no_control(item)
    elif isinstance(value, list):
        for item in value:
            no_control(item)

def evidence_root(commit):
    need(isinstance(commit, str) and re.fullmatch(r"[a-f0-9]{64}", commit),
         "Нет точной ревизии доказательств")
    return WEB + "/tree/" + commit + "/release/windows-020015"

def check_public_component(doc, plan, commit):
    need(set(doc) == PUBLIC_FIELDS and doc["schema"] == 2, "Неверная схема итогового реестра")
    need(doc["version"] == plan["version"] and
         doc["core_commit"] == plan["sources"]["core"]["commit"] and
         doc["desktop_commit"] == plan["sources"]["desktop"]["commit"],
         "Изменились исходники итогового реестра")
    need(doc["scope"] == SCOPE and doc["evidence_root"] == evidence_root(commit),
         "Изменена область или ревизия реестра")
    need(all(isinstance(doc[k], list) for k in ("outer", "frozen", "components")),
         "Неверный тип состава")
    no_control(doc)
    return doc

def public_component(internal, plan, reviewed, commit):
    need(set(internal) == INTERNAL_FIELDS and internal["schema"] == 1,
         "Неизвестный внутренний реестр")
    need(internal["release_approved"] is False and
         isinstance(internal["pending"], list) and
         bool(internal["pending"]) == (not reviewed) and
         internal["reviewed_for_draft"] is reviewed,
         "Некорректная приёмка внутреннего реестра")
    doc = {k: internal[k] for k in ("version", "core_commit", "desktop_commit",
                                   "outer", "frozen", "components")}
    doc.update(schema=2, scope=SCOPE, evidence_root=evidence_root(commit))
    return check_public_component(doc, plan, commit)

def public_sbom(doc, component_bytes):
    # Меняем только собственный сгенерированный SPDX, не SPDX поставщика.
    need(doc["spdxVersion"] == "SPDX-2.3" and doc["SPDXID"] == "SPDXRef-DOCUMENT",
         "Неверный собственный SPDX")
    result = dict(doc)
    result["name"] = SPDX_NAME
    result["documentComment"] = SCOPE
    result["documentNamespace"] = WEB + "/spdx/components/" + hashlib.sha256(component_bytes).hexdigest()
    no_control(result)
    return result

def check_layout(actual, runtime, catalog, evidence):
    # Разрешённый перечень файлов итогового ZIP. Не допускает отчёты
    # промежуточной приёмки даже при согласованной подмене манифеста.
    base = "LICENSES/native-catalog/"
    fixed = {"LICENSE", "README.md", "README.pdf", "BUILD.md", "UPDATE_WINDOWS.txt",
             "THIRD_PARTY_NOTICES.md", "SBOM.spdx.json", "SBOM.components.spdx.json",
             "LICENSES/docs-masked-MIT.txt", "LICENSES/MICROSOFT-RUNTIME.md",
             "LICENSES/runtime-inventory.json", "LICENSES/wheel-inventory.json",
             base + "components/component-inventory.json",
             base + "components/SBOM.components.spdx.json"}
    fixed |= {base + "source-catalog/" + p for p in CATALOG_FILES}
    materials = {}
    for row in catalog["materials"]:
        path = base + "source-catalog/" + row["file"]
        value = (row["bytes"], row["sha256"])
        need(path not in materials or materials[path] == value, "Неоднозначный материал")
        materials[path] = value
    for row in evidence["materials"]:
        path = "LICENSES/evidence/" + row["owner"] + "/" + row["path"]
        need(path not in materials, "Повтор материала поставщика")
        materials[path] = (row["bytes"], row["sha256"])
    need(set(actual) == set(runtime) | fixed | set(materials),
         "Лишний файл или неполный итоговый комплект")
    need(all(actual.get(path) == value for path, value in materials.items()),
         "Изменились оригинальные материалы")
    return True

def dependency_baseline(rows, version):
    """Исторические байты не изменяем; сопоставляем только имя нового EXE.

    Это не хеш нового EXE. Он проверяется отдельно по фактическим байтам.
    Все остальные имена, размеры, хеши и происхождение остаются точными.
    """
    need(version in ("0.20.011","0.20.012","0.20.013","0.20.014","0.20.015"), "Нет проверенного профиля зависимостей")
    old = "PII-Shield-v0.20.011.exe"
    new = "PII-Shield-v" + version + ".exe"
    need(sum(x["path"] == old for x in rows) == 1, "Нет исторического имени EXE")
    result = [{**x, "path": new} if x["path"] == old else dict(x) for x in rows]
    need(len({x["path"] for x in result}) == len(result), "Коллизия имени EXE")
    return result
