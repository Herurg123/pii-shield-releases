"""Проверка точного плана сборки. Не выдаёт разрешение на распространение."""
import ast, hashlib, json, os, re, urllib.request, copy
from pathlib import Path
ROOT=Path(__file__).resolve().parent
def need(ok,msg):
    if not ok: raise ValueError(msg)
def read(path):
    def pairs(xs):
        d={}
        for k,v in xs:
            need(k not in d,"Повтор ключа "+k);d[k]=v
        return d
    return json.loads(path.read_text(encoding="utf-8"),object_pairs_hook=pairs)
def literal(path,name):
    tree=ast.parse(path.read_text(encoding="utf-8"),filename=str(path))
    hits=[n.value for n in tree.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id==name for t in n.targets)]
    need(len(hits)==1,"Нет однозначной константы "+name)
    return ast.literal_eval(hits[0])
def verify_relink_evidence(plan):
    # Не пересобираем неизменившуюся стороннюю библиотеку на каждом выпуске.
    # Изменение проверенного рецепта или входного wheel требует нового доказательства.
    run=47745036843
    commit="1c60135d7d4642655b4f85c93a2ba273b3b107107132203b30878774c4df3dfd"
    expected="f0881bb8e8447c96395422d8d07a17b1b49330f6dcb1f658de8cb8d11b035c02"
    path=ROOT/"relink_lxml.py";raw=path.read_bytes()
    blob=hashlib.sha256(b"blob "+str(len(raw)).encode("ascii")+b"\0"+raw).hexdigest()
    need(blob==expected,"Изменился проверенный рецепт libiconv; требуется новый тест")
    need({"run":run,"sha":commit} in plan["evidence"],"Нет подтверждённого запуска libiconv")
    report=read(ROOT/"relink-result.json")
    need(report["run"]==run and report["sha"]==commit and report["release_approved"] is False,"Не совпало доказательство libiconv")
    results=[x["data"] for x in report["records"] if x["kind"]=="RELINK_RESULT"]
    need(results==[{"modified_libiconv_used":True,"original_negative_pass":True,"release_approved":False}],"Нет положительной и отрицательной проверки libiconv")
    pinned=literal(path,"WHEELS")
    evidence=read(ROOT/"evidence.json")["wheels"]
    for name,version,filename,size,digest in pinned:
        need(any((x["name"],x["version"],x["filename"],x["bytes"],x["sha256"])==(name,version,filename,size,digest) for x in evidence),"Изменился вход пересборки "+name)
    print("RELINK_EVIDENCE_REUSED",run,flush=True)

def validate(plan):
    need(set(plan)=={"schema","version","mode","sources","evidence","pending","publication_approval"},"Неизвестная структура плана")
    need(plan["schema"]==1 and plan["mode"] in ("candidate-only","draft-ready","test-draft") and plan["publication_approval"] is None,"Неизвестный режим; автоматический допуск запрещён")
    need(re.fullmatch(r"\d+\.\d+\.\d+",plan["version"]) is not None,"Неверная версия")
    need(plan["version"] not in ("0.20.013","0.20.014") or plan["mode"] in ("candidate-only","test-draft"),"0.20.013 и 0.20.014 допускают только испытательный черновик")
    need(set(plan["sources"])=={"core","desktop"},"Неверный набор исходников")
    need(plan["version"]=="0.20.015","Профиль только 0.20.015")
    contract=read(ROOT/"contract.json")
    need(contract["public_sources"]==plan["sources"],"Контракт исходников изменился")
    need((plan["sources"]["core"]["tree"],plan["sources"]["core"]["files"],plan["sources"]["core"]["bytes"])==("ef7810f8907e2f62236755f77e4e3cf2320e39c39fb0933ab5ffa8c5caad48bc",97,1207485),"Изменилось принятое дерево Core")
    need((plan["sources"]["desktop"]["tree"],plan["sources"]["desktop"]["files"],plan["sources"]["desktop"]["bytes"])==("111fd5ac7f9f5a06d121cab68aa1d0c593af57e3daf1c0490f430db210494400",220,2433084),"Изменилось принятое дерево Desktop")
    pins=literal(ROOT/"build_candidate_runtime.py","SOURCES")
    for role,src in plan["sources"].items():
        need(set(src)=={"repository","repository_id","commit","tree","files","bytes"},"Неизвестные данные исходника")
        need(src["repository"]=="Herurg123/pii-shield-"+role,"Неверный репозиторий")
        need(all(isinstance(src[k],str) and re.fullmatch("[0-9a-f]{64}",src[k]) for k in ("commit","tree")),"Неверный SHA")
        need(tuple(src[k] for k in ("commit","tree","files","bytes"))==pins[role],"План и исходники сборщика различаются")
        need(literal(ROOT/"package_candidate.py",role.upper())==src["commit"],"План и упаковщик различаются")
    need(literal(ROOT/"package_candidate.py","VERSION")==plan["version"],"Версия упаковщика не совпала")
    need(isinstance(plan["pending"],list) and all(isinstance(x,str) and x for x in plan["pending"]) and bool(plan["pending"])==(plan["mode"]=="candidate-only"),"Некорректное состояние условий")
    need(isinstance(plan["evidence"],list) and len(plan["evidence"])>=3,"Недостаточно проверок")
    for item in plan["evidence"]:
        need(set(item)=={"run","sha"} and type(item["run"]) is int and re.fullmatch("[0-9a-f]{64}",item["sha"]),"Неверное доказательство")
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        raise ValueError("Перенаправление API запрещено")
def api(path):
    need(re.fullmatch(r"repos/Herurg123/pii-shield-(?:core|desktop|releases)(?:/git/(?:commits|trees|blobs)/[0-9a-f]{64}(?:\?recursive=1)?|/actions/runs/[0-9]+(?:/jobs\?filter=latest)?)?",path) is not None,"Неразрешённый адрес API")
    url="https://api.github.com/"+path
    headers={"User-Agent":"PII-Shield-release-plan","Accept":"application/vnd.github+json"}
    token=os.environ.get("PLAN_API_TOKEN")
    need(bool(token),"Нет штатного токена чтения плана")
    headers["Authorization"]="Bearer "+token
    opener=urllib.request.build_opener(NoRedirect())
    req=urllib.request.Request(url,headers=headers)
    with opener.open(req,timeout=60) as r:
        need(r.geturl()==url,"Неожиданное перенаправление API")
        return json.load(r)
def main():
    need(os.environ.get("GITHUB_REPOSITORY")=="Herurg123/pii-shield-releases","Неверный репозиторий")
    from release_review import load
    plan,review=load(ROOT,verify_pins=True);validate(plan);verify_relink_evidence(plan)
    if review is not None:
        from finalize_review import verify_candidate_evidence
        verify_candidate_evidence(ROOT,plan,review,api)
    for path in ROOT.glob("*.py"): compile(path.read_text(encoding="utf-8"),str(path),"exec")
    for path in ROOT.glob("*.json"): read(path)
    for change in ("source","mode","approval","pending"):
        bad=copy.deepcopy(plan)
        if change=="source": bad["sources"]["core"]["commit"]="0"*64
        elif change=="mode": bad["mode"]="publish"
        elif change=="approval": bad["publication_approval"]={}
        else: bad["pending"]=[] if plan["mode"]=="candidate-only" else ["незакрытое условие"]
        try: validate(bad)
        except ValueError: pass
        else: raise ValueError("Не сработал отказ "+change)
    if plan["version"] in ("0.20.013","0.20.014"):
        bad=copy.deepcopy(plan);bad["mode"]="draft-ready";bad["pending"]=[]
        try: validate(bad)
        except ValueError: print("TEST_"+plan["version"].replace(".","")+"_PUBLICATION_BLOCK_PASS",flush=True)
        else: raise ValueError("Разрешён публичный выпуск испытательной версии")
    for role,src in plan["sources"].items():
        repo=api("repos/"+src["repository"])
        need(repo["id"]==src["repository_id"] and repo["private"] is False,"Неверная публичная цель")
        commit=api("repos/"+src["repository"]+"/git/commits/"+src["commit"])
        need(commit["sha"]==src["commit"] and commit["tree"]["sha"]==src["tree"],"Снимок изменён")
        tree=api("repos/"+src["repository"]+"/git/trees/"+src["tree"]+"?recursive=1")
        need(tree["sha"]==src["tree"] and not tree["truncated"],"Неполное дерево")
        blobs=[x for x in tree["tree"] if x["type"]!="tree"]
        need(all(x["type"]=="blob" and x["mode"] in ("100644","100755") for x in blobs),"Особый объект")
        need(len(blobs)==src["files"] and sum(x["size"] for x in blobs)==src["bytes"],"Состав исходников изменён")
        print("SOURCE_PLAN_PASS",role,src["commit"],len(blobs),flush=True)
    for e in plan["evidence"]:
        run=api("repos/Herurg123/pii-shield-releases/actions/runs/"+str(e["run"]))
        need(run["head_sha"]==e["sha"] and run["status"]=="completed" and run["conclusion"]=="success","Не подтверждён CI "+str(e["run"]))
    with open(os.environ["GITHUB_OUTPUT"],"a",encoding="utf-8") as f: f.write("pending_count="+str(len(plan["pending"]))+"\nmode="+plan["mode"]+"\n")
    with open(os.environ["GITHUB_STEP_SUMMARY"],"a",encoding="utf-8") as f:
        f.write("## План Windows "+plan["version"]+"\n\nИсходники и ранее пройденные проверки подтверждены. Публикация закрыта:\n\n"+"\n".join("- "+x for x in plan["pending"])+"\n")
    print("RELEASE_PLAN_PASS",plan["mode"],"Публикация требует отдельного подтверждения",flush=True)
if __name__=="__main__": main()
