"""Заполнение прежнего release-review.json только после нового завершённого CI.

Не выдаёт допуск самостоятельно. Вход — фактические пять решений Open Source/00
с указанием одного завершённого нового прогона и его точного commit.
Никаких API записи; локальные файлы создаются в отдельной копии.
"""
import argparse, base64, json, re
from pathlib import Path
from release_review import PINS, CHECKS, blob, review_ready, need
ROOT=Path(__file__).resolve().parent
REPO="repos/Herurg123/pii-shield-releases"
PROFILE="release/windows-020015/"
WORKFLOW=".github/workflows/windows-release-020015.yml"

def verify_candidate_evidence(root,plan,review,api):
    tech=review["checks"]["technical-acceptance"]
    run,commit=tech["run"],tech["commit"]
    need(type(run) is int and run>0 and re.fullmatch(r"[a-f0-9]{64}",commit),"Нет точного нового прогона")
    need(all(x["run"]==run and x["commit"]==commit for x in review["checks"].values()),"Все пять проверок должны относиться к новому кандидату")
    response=api(REPO+"/actions/runs/"+str(run))
    need(response["id"]==run and response["head_sha"]==commit and response["status"]=="completed" and response["conclusion"]=="success" and response["event"]=="workflow_dispatch" and response["path"].split("@",1)[0]==WORKFLOW,"Не подтверждён завершённый новый CI")
    need(response["repository"]["id"]==1483494146 and response["head_repository"]["id"]==1483494146 and response["head_branch"] in ("main","automation/windows-020015-candidate"),"Неверный репозиторий прогона")
    jobs=api(REPO+"/actions/runs/"+str(run)+"/jobs?filter=latest")
    rows=jobs["jobs"]
    need(jobs["total_count"]==len(rows) and len(rows)==5,"Неполный набор job")
    success={x["name"] for x in rows if x["status"]=="completed" and x["conclusion"]=="success"}
    need(success=={"plan","build","summary"} and all(x["status"]=="completed" and x["conclusion"] in ("success","skipped") for x in rows),"Кандидат не прошёл полный маршрут")
    c=api(REPO+"/git/commits/"+commit)
    need(c["sha"]==commit,"Неверный commit доказательства")
    tree=api(REPO+"/git/trees/"+c["tree"]["sha"]+"?recursive=1")
    need(not tree["truncated"] and tree["sha"]==c["tree"]["sha"],"Неполное дерево доказательства")
    entries={x["path"]:x for x in tree["tree"] if x["type"]!="tree"}
    actual={p.removeprefix(PROFILE) for p in entries if p.startswith(PROFILE)}
    need(actual==set(PINS)|{"plan.json","release-review.json"},"Изменён состав рецепта между этапами")
    for name in sorted(PINS):
        raw=(root/name).read_bytes()
        row=entries[PROFILE+name]
        need(row["mode"]=="100644" and row["type"]=="blob" and row["size"]==len(raw) and row["sha"]==blob(raw),"Изменён проверенный рецепт: "+name)
    raw=(root.parent.parent/WORKFLOW).read_bytes()
    row=entries[WORKFLOW]
    need(row["mode"]=="100644" and row["sha"]==blob(raw),"Изменён проверенный workflow")
    row=entries[PROFILE+"plan.json"]
    response=api(REPO+"/git/blobs/"+row["sha"])
    need(response["encoding"]=="base64" and response["sha"]==row["sha"],"Неверный blob плана")
    raw=base64.b64decode(response["content"])
    need(blob(raw)==row["sha"],"Не совпали байты плана кандидата")
    initial=json.loads(raw)
    need(initial["mode"]=="candidate-only" and initial["pending"] and initial["publication_approval"] is None and initial["sources"]==plan["sources"] and initial["version"]==plan["version"]=="0.20.015","Не совпал кандидатный план")
    need(plan["evidence"]==initial["evidence"]+[{"run":run,"sha":commit}],"Не совпали доказательства нового плана")
    print("EXACT_COMPLETED_CANDIDATE_EVIDENCE_PASS",run,commit,flush=True)

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--reviewed",type=Path,required=True,help="Фактически согласованные checks и scope_notes")
    parser.add_argument("--output",type=Path,required=True,help="Новый локальный каталог для двух файлов")
    args=parser.parse_args()
    from validate_release_plan import api, validate, verify_relink_evidence
    prior=json.loads((ROOT/"plan.json").read_text(encoding="utf-8"))
    validate(prior); verify_relink_evidence(prior)
    need(prior["mode"]=="candidate-only","Неверный исходный режим")
    supplied=json.loads(args.reviewed.read_text(encoding="utf-8"))
    need(set(supplied)=={"checks","scope_notes"} and set(supplied["checks"])==CHECKS,"Нужна фактическая приёмка всех областей")
    tech=supplied["checks"]["technical-acceptance"]
    plan={**prior,"mode":"draft-ready","pending":[],"evidence":prior["evidence"]+[{"run":tech["run"],"sha":tech["commit"]}]}
    raw=(json.dumps(plan,ensure_ascii=False,indent=2)+"\n").encode("utf-8")
    review={"schema":1,"status":"accepted","version":plan["version"],"sources":plan["sources"],"plan_blob":blob(raw),"pins":{name:blob((ROOT/name).read_bytes()) for name in sorted(PINS)},"checks":supplied["checks"],"scope_notes":supplied["scope_notes"],"mupdf":json.loads((ROOT/"mupdf-expected.json").read_text(encoding="utf-8"))}
    review_ready(plan,review,raw)
    verify_candidate_evidence(ROOT,plan,review,api)
    args.output.mkdir(parents=True,exist_ok=False)
    (args.output/"plan.json").write_bytes(raw)
    (args.output/"release-review.json").write_text(json.dumps(review,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    print("План подготовлен локально; отдельный допуск владельца и release-publish обязательны.")
if __name__=="__main__": main()
