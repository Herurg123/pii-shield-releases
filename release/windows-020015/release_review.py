"""Проверка зафиксированной приёмки точных входов, не разрешение публикации."""
import ast,hashlib,json,re
from pathlib import Path
ROOT=Path(__file__).resolve().parent
HEX=re.compile(r"[0-9a-f]{64}")
CHECKS={"privacy","corresponding-source","native-notices","component-inventory","technical-acceptance"}
PINS={"build_candidate_bootstrap.py","build_candidate_runtime.py","package_candidate.py","verify_candidate_zip.py","prepare_licensing.py","collect_source_catalog.py","build_component_inventory.py","verify_native_notices.py","validate_release_plan.py","release_review.py","release_handoff.py","distribution_inventory.py","evidence.json","source-inputs.json","source-audit-result.json","native-source-inputs.json","source-catalog-result.json","native-provenance-result.json","final-native-evidence.json","qt-platform-bom-result.json","mupdf-source-scope-result.json","msvc-rights.json","msvc-provenance-result.json","MICROSOFT-RUNTIME.md","relink_lxml.py","relink-result.json","candidate-README.md","candidate-BUILD.md","candidate-UPDATE_WINDOWS.txt","candidate-THIRD_PARTY_NOTICES.md","gate_rc6.py","contract.json","migration_frozen.py","mupdf-expected.json","test_release_handoff.py","test_gate_rc6.py","finalize_review.py"}
def need(ok,msg):
    if not ok: raise ValueError(msg)
def read(p):return json.loads(p.read_text(encoding="utf-8"))
def blob(raw):return hashlib.sha256(b"blob "+str(len(raw)).encode("ascii")+b"\0"+raw).hexdigest()
def review_ready(plan,review,plan_bytes):
    need(plan["mode"] in ("draft-ready","test-draft") and plan["pending"]==[] and plan["publication_approval"] is None,"План не допускает защищённый черновик")
    need(plan["version"] not in ("0.20.013","0.20.014") or plan["mode"]=="test-draft","Испытательный выпуск не допускает публикацию")
    need(review["schema"]==1 and review["status"]=="accepted" and review["plan_blob"]==blob(plan_bytes),"Приёмка не относится к точному плану")
    need(review["sources"]==plan["sources"] and review["version"]==plan["version"],"Снимок приёмки изменился")
    need(set(review["pins"])==PINS and all(HEX.fullmatch(v) for v in review["pins"].values()),"Не закреплены все входы приёмки")
    need(set(review["checks"])==CHECKS,"Не закрыты обязательные области")
    for x in review["checks"].values():
        need(x["status"]=="pass" and type(x["run"]) is int and x["run"]>0 and HEX.fullmatch(x["commit"]) and isinstance(x["detail"],str) and x["detail"],"Нет доказательства приёмки")
        need({"run":x["run"],"sha":x["commit"]} in plan["evidence"],"Проверка не указана в плане")
    need(isinstance(review["scope_notes"],list) and review["scope_notes"],"Не указаны ограничения")
    return True
def load(root=ROOT,verify_pins=False):
    plan_path=root/"plan.json";plan=read(plan_path)
    if plan["mode"]=="candidate-only":
        need(plan["pending"] and plan["publication_approval"] is None,"Неверный кандидат")
        return plan,None
    review=read(root/"release-review.json")
    review_ready(plan,review,plan_path.read_bytes())
    if verify_pins:
        for name,want in review["pins"].items():
            need(blob((root/name).read_bytes())==want,"Изменился принятый вход "+name)
    return plan,review
def provider_metadata(catalog,get_material,review):
    expected=review["mupdf"]
    hits=[x for x in catalog["materials"] if x["owner"]=="native-pymupdf-1.28.2-cp310-abi3-win-amd64.whl" and x["member"].endswith("/_build.py")]
    need(len(hits)==1,"Нет однозначных метаданных PyMuPDF")
    row=hits[0];raw=get_material(row["file"])
    need(hashlib.sha256(raw).hexdigest()==row["sha256"]==expected["metadata_sha256"],"Изменились метаданные PyMuPDF")
    tree=ast.parse(raw.decode("utf-8"));values={}
    for node in tree.body:
        if isinstance(node,ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name) and node.targets[0].id in ("pymupdf_version","mupdf_location"):
            key=node.targets[0].id;need(key not in values,"Повтор метаданных");values[key]=ast.literal_eval(node.value)
    need(values=={"pymupdf_version":"1.28.2","mupdf_location":expected["url"]},"Источник MuPDF не совпал")
    matches=[x for x in catalog["archives"] if x["owner"]=="native-mupdf-1.28.2-source.tar.gz"]
    need(len(matches)==1 and matches[0]["url"]==expected["url"] and matches[0]["sha256"]==expected["source_sha256"],"Нет закреплённого исходного архива MuPDF")
    print("MUPDF_PROVIDER_SOURCE_PASS",expected["metadata_sha256"],flush=True)
