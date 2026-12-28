"""Синтетические проверки, без сети, токена или создания релизов."""
import copy,json,tempfile,zipfile
from pathlib import Path
from release_handoff import *
import release_handoff
from release_review import PINS,blob
def bad(fn):
    try:fn()
    except ValueError:return
    raise AssertionError("Принято неверное состояние")
def protected_root_selftest():
    # Настоящий verifier и защищённые функции, синтетические байты и review.
    # Сетевые операции не выполняются, успешная приёмка неполного ZIP запрещена.
    import hashlib,shutil,subprocess,sys
    source=Path(__file__).resolve().parent
    worker='''import json,sys
from pathlib import Path
bootstrap,bundle,folder,request,output=map(Path,sys.argv[1:6])
label=sys.argv[6]
sys.path.insert(0,str(bootstrap))
import verify_candidate_zip as cached
sys.path.insert(0,str(bundle))
import release_handoff as hand
assert Path(cached.__file__).resolve()==bootstrap/"verify_candidate_zip.py"
assert hand.ROOT==bundle and sys.modules["verify_candidate_zip"] is cached
raw=(request/"plan.json").read_bytes();plan=json.loads(raw)
review=json.loads((request/"release-review.json").read_bytes())
commit="3"*64
archive,manifest=folder/hand.NAME,folder/hand.MANIFEST
if label=="old-cache":
    try: cached.verify(archive,manifest)
    except FileNotFoundError as exc:
        assert Path(exc.filename)==bootstrap/"plan.json"
        print("OLD_BOOTSTRAP_ROOT_REPRODUCED",flush=True)
    else: raise AssertionError("Не воспроизведён прежний неверный корень")
    raise SystemExit(0)
h,m=hand.digest_file(archive),hand.digest_file(manifest)
class ReadOnlyAPI:
    def obj(self,path,expected=200,method="GET",body=None,auth=True):
        assert method=="GET", "Запись API недопустима"
        if path.endswith("/approvals"):
            return [{"state":"approved","user":{"login":"synthetic-owner"},"environments":[{"name":"release-publish","can_admins_bypass":False}],"comment":"APPROVE "+h}]
        if path.startswith("/actions/runs/"):
            return {"head_sha":commit,"status":"completed","conclusion":"success"}
        if path=="/releases/5":return rel
        raise AssertionError("Неожиданный API "+path)
    def request(self,*args,**kwargs):raise AssertionError("Не допускается обращение к сети")
    def asset_bytes(self,a,auth=True):return (folder/a["name"]).read_bytes()
rel={"id":5,"tag_name":"v"+plan["version"],"target_commitish":commit,"draft":True,"prerelease":True,
     "assets":[{"id":i+10,"name":name,"state":"uploaded","size":(folder/name).stat().st_size,
                "digest":"sha256:"+hand.digest_file(folder/name)} for i,name in enumerate(sorted(hand.ASSETS))]}
api=ReadOnlyAPI()
try:
    if label=="stage":hand.stage(api,folder,plan,review,raw,commit,123,"synthetic-owner")
    elif label=="verify-saved":hand.verify_saved(api,rel,rel["tag_name"],commit,h,m,plan,raw,review)
    elif label=="publish" or label=="test-draft-publish":hand.publish(api,5,h,m,commit,plan,review,raw,123,"synthetic-owner")
    else:hand.handoff(archive,manifest,output,plan,review,raw,commit)
except ValueError as exc:
    print("EXPECTED_PROTECTED_ROOT_REJECTION",label,str(exc),flush=True)
else:raise AssertionError("Принят неполный синтетический ZIP")
assert not output.exists()
'''
    with tempfile.TemporaryDirectory(prefix="protected-root-selftest-") as td:
        root=Path(td).resolve()
        bootstrap,bundle,folder,request,output=(root/name for name in ("bootstrap","package-inputs","artifacts","request","protected-output"))
        for path in (bootstrap,bundle,folder,request):path.mkdir()
        # В CI копируются все 37 настоящих закрепляемых входов, без изменения байтов.
        for name in PINS:shutil.copyfile(source/name,bundle/name)
        shutil.copyfile(bundle/"verify_candidate_zip.py",bootstrap/"verify_candidate_zip.py")
        plan={"mode":"test-draft","pending":[],"publication_approval":None,"version":"0.20.015",
              "sources":{"core":{"commit":"1"*64,"repository":"Herurg123/pii-shield-core"},"desktop":{"commit":"2"*64,"repository":"Herurg123/pii-shield-desktop"}},
              "evidence":[{"run":1,"sha":"3"*64}]}
        def write_plan(mode):
            plan["mode"]=mode
            raw=json.dumps(plan,sort_keys=True).encode("utf-8")
            review={"schema":1,"status":"accepted","plan_blob":blob(raw),"sources":plan["sources"],"version":plan["version"],
                    "pins":{name:blob((bundle/name).read_bytes()) for name in PINS},"scope_notes":["Только синтетическая проверка корня"],
                    "checks":{name:{"status":"pass","run":1,"commit":"3"*64,"detail":"Синтетическое испытание"} for name in CHECKS}}
            for path in (bundle,request):
                (path/"plan.json").write_bytes(raw)
                (path/"release-review.json").write_text(json.dumps(review,sort_keys=True),encoding="utf-8")
            return raw
        raw=write_plan("test-draft")
        from distribution_inventory import public_component
        internal={"schema":1,"version":plan["version"],"core_commit":"1"*64,"desktop_commit":"2"*64,"scope":"synthetic","outer":[],"frozen":[],"components":[],"native_scope_evidence":{},"pending":[],"reviewed_for_draft":True,"scope_notes":["synthetic"],"release_approved":False}
        content={name:b"synthetic only" for name in ("LICENSE","README.md","README.pdf","BUILD.md","SBOM.components.spdx.json","SBOM.spdx.json","THIRD_PARTY_NOTICES.md")}
        content["LICENSES/native-catalog/components/component-inventory.json"]=json.dumps(public_component(internal,plan,True,"3"*64)).encode("utf-8")
        archive,manifest=folder/NAME,folder/MANIFEST
        with zipfile.ZipFile(archive,"w") as z:
            for name,data in sorted(content.items()):z.writestr(name,data)
        meta={"archive_sha256":digest_file(archive),"version":plan["version"],"orchestrator_commit":"3"*64,"core_commit":"1"*64,"desktop_commit":"2"*64,
              "files":[{"path":name,"bytes":len(data),"sha256":sha(data)} for name,data in sorted(content.items())]}
        manifest.write_text(json.dumps(meta,sort_keys=True),encoding="utf-8")
        (folder/SUMS).write_bytes(sums(digest_file(archive),digest_file(manifest)))
        def run_case(label,expected,bound=False):
            proc=subprocess.run([sys.executable,"-I","-B","-X","utf8","-c",worker,*map(str,(bootstrap,bundle,folder,request,output)),label],
                                cwd=bootstrap,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=60)
            log=proc.stdout.decode("utf-8","replace")
            assert proc.returncode==0 and expected in log, log
            assert ("PROTECTED_ZIP_CONTEXT_BOUND" in log)==bound, log
            if label!="old-cache":assert "EXPECTED_PROTECTED_ROOT_REJECTION "+label in log, log
            assert "INDEPENDENT_ZIP_VERIFY_PASS" not in log and "PROTECTED_DRAFT_SAVED" not in log and "PUBLIC_PRE_RELEASE_BYTES_PASS" not in log, log
            assert not output.exists()
            print("PROTECTED_ROOT_CASE_PASS",label,flush=True)
        run_case("old-cache","OLD_BOOTSTRAP_ROOT_REPRODUCED")
        run_case("handoff","Неверный внешний состав",True)
        run_case("stage","Неверный внешний состав",True)
        run_case("verify-saved","Неверный внешний состав",True)
        run_case("test-draft-publish","Режим личных испытаний запрещает публикацию")
        write_plan("draft-ready")
        run_case("publish","Неверный внешний состав",True)
        raw=write_plan("test-draft")
        plan_path=bundle/"plan.json"
        plan_path.unlink();run_case("missing-plan","FileNotFoundError");plan_path.write_bytes(raw)
        plan_path.write_bytes(raw+b"\n");run_case("changed-plan","План инспектора ZIP изменился");plan_path.write_bytes(raw)
        candidate=dict(plan,mode="candidate-only",pending=["synthetic"])
        plan_path.write_text(json.dumps(candidate),encoding="utf-8")
        run_case("candidate-substitution","План инспектора ZIP изменился");plan_path.write_bytes(raw)
        review_path=bundle/"release-review.json";review_raw=review_path.read_bytes()
        review_path.unlink();run_case("missing-review","FileNotFoundError");review_path.write_bytes(review_raw)
        changed=json.loads(review_raw);changed["scope_notes"].append("Изменено")
        review_path.write_text(json.dumps(changed),encoding="utf-8")
        run_case("changed-review","Приёмка инспектора ZIP изменилась");review_path.write_bytes(review_raw)
        pin=bundle/"evidence.json";pin_raw=pin.read_bytes()
        pin.unlink();run_case("missing-pin","FileNotFoundError");pin.write_bytes(pin_raw)
        pin.write_bytes(pin_raw+b"changed");run_case("changed-pin","Изменился принятый вход evidence.json");pin.write_bytes(pin_raw)
        archive_raw=archive.read_bytes();manifest_raw=manifest.read_bytes()
        archive.write_bytes(archive_raw+b"changed");run_case("changed-zip","Хеш ZIP отличается",True)
        archive.write_bytes(b"not a ZIP");meta["archive_sha256"]=digest_file(archive)
        manifest.write_text(json.dumps(meta),encoding="utf-8");run_case("corrupt-zip","BadZipFile",True)
        archive.write_bytes(archive_raw);manifest.write_bytes(manifest_raw)
        run_case("restored-context","Неверный внешний состав",True)
    print("PROTECTED_HANDOFF_ROOT_SELFTEST_PASS",16,flush=True)

def main():
    protected_root_selftest()
    plan={"mode":"draft-ready","pending":[],"publication_approval":None,"version":"0.20.011","sources":{"core":{"commit":"1"*64,"repository":"Herurg123/pii-shield-core"},"desktop":{"commit":"2"*64,"repository":"Herurg123/pii-shield-desktop"}},"evidence":[{"run":1,"sha":"3"*64}]}
    raw=json.dumps(plan).encode();commit="3"*64
    review={"schema":1,"status":"accepted","plan_blob":blob(raw),"sources":plan["sources"],"version":plan["version"],"pins":{x:"4"*64 for x in PINS},"scope_notes":["Синтетическое испытание"],"checks":{x:{"status":"pass","run":1,"commit":commit,"detail":"Синтетическое испытание"} for x in CHECKS}}
    assert review_ready(plan,review,raw)
    trial=copy.deepcopy(plan);trial["mode"]="test-draft"
    trial_raw=json.dumps(trial).encode();trial_review=copy.deepcopy(review);trial_review["plan_blob"]=blob(trial_raw)
    assert review_ready(trial,trial_review,trial_raw)
    # Запрет до любого обращения к GitHub, даже при точном хеше и review.
    bad(lambda:publish(None,5,"a"*64,"b"*64,commit,trial,trial_review,trial_raw,123,"owner"))
    from distribution_inventory import dependency_baseline
    baseline=[{"path":"PII-Shield-v0.20.011.exe","sha256":"a"*64},{"path":"_internal/lib.dll","sha256":"b"*64}]
    renamed=dependency_baseline(baseline,"0.20.012")
    assert renamed[0]["path"]=="PII-Shield-v0.20.012.exe" and renamed[0]["sha256"]==baseline[0]["sha256"] and renamed[1]==baseline[1]
    assert baseline[0]["path"]=="PII-Shield-v0.20.011.exe"
    bad(lambda:dependency_baseline(baseline[1:],"0.20.012"))
    bad(lambda:dependency_baseline(baseline+[{"path":"PII-Shield-v0.20.012.exe"}],"0.20.012"))
    renamed=dependency_baseline(baseline,"0.20.013")
    assert renamed[0]["path"]=="PII-Shield-v0.20.013.exe" and renamed[0]["sha256"]==baseline[0]["sha256"] and renamed[1]==baseline[1]
    bad(lambda:dependency_baseline(baseline+[{"path":"PII-Shield-v0.20.013.exe"}],"0.20.013"))
    renamed=dependency_baseline(baseline,"0.20.014")
    assert renamed[0]["path"]=="PII-Shield-v0.20.014.exe" and renamed[0]["sha256"]==baseline[0]["sha256"] and renamed[1]==baseline[1]
    bad(lambda:dependency_baseline(baseline+[{"path":"PII-Shield-v0.20.014.exe"}],"0.20.014"))
    renamed=dependency_baseline(baseline,"0.20.015")
    assert renamed[0]["path"]=="PII-Shield-v0.20.015.exe" and renamed[0]["sha256"]==baseline[0]["sha256"] and renamed[1]==baseline[1]
    bad(lambda:dependency_baseline(baseline+[{"path":"PII-Shield-v0.20.015.exe"}],"0.20.015"))
    bad(lambda:dependency_baseline(baseline,"0.20.016"))
    trial14=copy.deepcopy(trial);trial14["version"]="0.20.014"
    raw14=json.dumps(trial14).encode();review14=copy.deepcopy(trial_review);review14["version"]="0.20.014";review14["plan_blob"]=blob(raw14)
    assert review_ready(trial14,review14,raw14)
    bad(lambda:publish(None,5,"a"*64,"b"*64,commit,trial14,review14,raw14,123,"owner"))
    blocked14=copy.deepcopy(trial14);blocked14["mode"]="draft-ready"
    blocked_raw=json.dumps(blocked14).encode();blocked_review=copy.deepcopy(review14);blocked_review["plan_blob"]=blob(blocked_raw)
    bad(lambda:review_ready(blocked14,blocked_review,blocked_raw))
    bad(lambda:publish(None,5,"a"*64,"b"*64,commit,blocked14,blocked_review,blocked_raw,123,"owner"))
    print("TEST_DRAFT_PUBLICATION_BLOCK_SELFTEST_PASS",flush=True)
    broken=copy.deepcopy(review);broken["pins"].pop(next(iter(PINS)));bad(lambda:review_ready(plan,broken,raw))
    checked=[]
    def synthetic_verify(a,m,plan_bytes,review):
        with zipfile.ZipFile(a) as z: assert zip_rows(z)==rows(json.loads(m.read_text(encoding="utf-8"))["files"])
        checked.append(a.name)
    release_handoff.verify_exact_zip=synthetic_verify
    for k,value in (("mode","candidate-only"),("pending",["license"]),("publication_approval",{})):
        p=copy.deepcopy(plan);p[k]=value;bad(lambda:review_ready(p,review,json.dumps(p).encode()))
    bad(lambda:review_ready(plan,review,raw+b" "))
    class Fake:
        def __init__(self,state="approved",bypass=False,comment="APPROVE "+"a"*64,login="owner"):self.state=state;self.bypass=bypass;self.comment=comment;self.login=login
        def obj(self,path):return [{"state":self.state,"user":{"login":self.login},"environments":[{"name":"release-publish","can_admins_bypass":self.bypass}],"comment":self.comment}]
    owner_review(Fake(),123,"owner","APPROVE "+"a"*64)
    for api in (Fake("rejected"),Fake(bypass=True),Fake(comment=""),Fake(login="other")):bad(lambda:owner_review(api,123,"owner","APPROVE "+"a"*64))
    with tempfile.TemporaryDirectory() as td:
        root=Path(td);a=root/"a.zip";m=root/"m.json"
        from distribution_inventory import public_component,check_public_component,check_layout,public_sbom
        internal={"schema":1,"version":plan["version"],"core_commit":"1"*64,"desktop_commit":"2"*64,"scope":"synthetic","outer":[],"frozen":[],"components":[{"scope":"potential-native-link","license_declared":"NOASSERTION"}],"native_scope_evidence":{"release_approved":False},"pending":[],"reviewed_for_draft":True,"scope_notes":["synthetic"],"release_approved":False}
        c=public_component(internal,plan,True,commit)
        assert c["components"]==internal["components"] and "release_approved" not in c
        for key,value in (("release_approved",True),("pending",["license"]),("reviewed_for_draft",False)):
            broken=copy.deepcopy(internal);broken[key]=value
            bad(lambda:public_component(broken,plan,True,commit))
        broken=copy.deepcopy(c);broken["components"][0]["release_approved"]=False
        bad(lambda:check_public_component(broken,plan,commit))
        broken=copy.deepcopy(c);broken["release_approved"]=False
        bad(lambda:check_public_component(broken,plan,commit))
        bad(lambda:check_public_component(c,plan,"4"*64))
        # Разрешённый состав и оригинальные байты проверяются отдельно от флага допуска.
        from distribution_inventory import CATALOG_FILES,SPDX_NAME,SCOPE,public_sbom
        base_path="LICENSES/native-catalog/"
        fixed={"LICENSE","README.md","README.pdf","BUILD.md","UPDATE_WINDOWS.txt",
               "THIRD_PARTY_NOTICES.md","SBOM.spdx.json","SBOM.components.spdx.json",
               "LICENSES/docs-masked-MIT.txt","LICENSES/MICROSOFT-RUNTIME.md",
               "LICENSES/runtime-inventory.json","LICENSES/wheel-inventory.json",
               base_path+"components/component-inventory.json",base_path+"components/SBOM.components.spdx.json"}
        fixed|={base_path+"source-catalog/"+x for x in CATALOG_FILES}
        raw_license=b"Original license"
        value=(len(raw_license),sha(raw_license))
        material=base_path+"source-catalog/materials/example/LICENSE"
        vendor="LICENSES/evidence/example/LICENSE"
        runtime={"app.exe":(1,"a"*64)}
        actual={**runtime,**{x:(1,"b"*64) for x in fixed},material:value,vendor:value}
        catalog={"materials":[{"file":"materials/example/LICENSE","bytes":value[0],"sha256":value[1]}]}
        evidence={"materials":[{"owner":"example","path":"LICENSE","bytes":value[0],"sha256":value[1]}]}
        assert check_layout(actual,runtime,catalog,evidence)
        for name in ("LICENSES/release-review.json","LICENSES/msvc-rights.json",
                     base_path+"source-catalog/catalog-summary.json",
                     base_path+"source-catalog/source-parse-warnings.json"):
            broken=dict(actual);broken[name]=(1,"c"*64)
            bad(lambda:check_layout(broken,runtime,catalog,evidence))
        broken=dict(actual);broken.pop(material)
        bad(lambda:check_layout(broken,runtime,catalog,evidence))
        broken=dict(actual);broken[vendor]=(value[0],"c"*64)
        bad(lambda:check_layout(broken,runtime,catalog,evidence))
        internal_sbom={"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","name":"candidate","documentComment":"intermediate","packages":[{"licenseConcluded":"NOASSERTION","filesAnalyzed":False}]}
        final_sbom=public_sbom(internal_sbom,json.dumps(c).encode())
        assert final_sbom["name"]==SPDX_NAME and final_sbom["documentComment"]==SCOPE
        assert final_sbom["packages"]==internal_sbom["packages"]
        # Синтетически запускаем точную функцию статической проверки GUI
        # без зависимостей Windows и без выполнения кода GUI.
        import ast,re
        runtime_source=Path(__file__).with_name("build_candidate_runtime.py").read_text(encoding="utf-8")
        fn=next(x for x in ast.parse(runtime_source).body if isinstance(x,ast.FunctionDef) and x.name=="check_public_gui_labels")
        ns={"re":re}
        exec(compile(ast.Module(body=[fn],type_ignores=[]),"public-label-test","exec"),ns)
        gui=root/"src/pii_shield_windows";gui.mkdir(parents=True)
        for name in ("ui.py","about.py","section_help.py"):
            (gui/name).write_text('label="Предварительная проверка."\n# Stage 99Z\n',encoding="utf-8")
        ns["check_public_gui_labels"](root)
        (gui/"ui.py").write_text('label="Stage 99Z"\n',encoding="utf-8")
        bad(lambda:ns["check_public_gui_labels"](root))
        (gui/"ui.py").write_text('label="Наш движок"\n',encoding="utf-8")
        bad(lambda:ns["check_public_gui_labels"](root))
        print("PUBLIC_DISTRIBUTION_SELFTEST_PASS",flush=True)

        content={x:b"synthetic" for x in ("LICENSE","README.md","README.pdf","BUILD.md","SBOM.components.spdx.json","SBOM.spdx.json","THIRD_PARTY_NOTICES.md")}
        content["LICENSES/native-catalog/components/component-inventory.json"]=json.dumps(c).encode()
        with zipfile.ZipFile(a,"w") as z:
            for k,v in content.items():z.writestr(k,v)
        obj={"archive_sha256":digest_file(a),"version":plan["version"],"orchestrator_commit":commit,"core_commit":"1"*64,"desktop_commit":"2"*64,"files":[{"path":k,"bytes":len(v),"sha256":sha(v)} for k,v in content.items()]}
        m.write_text(json.dumps(obj),encoding="utf-8")
        h,hm=handoff(a,m,root/"out",plan,review,raw,commit)
        assert h==digest_file(a) and hm==digest_file(m) and (root/"out"/NAME).read_bytes()==a.read_bytes()
        bad(lambda:handoff(a,m,root/"out",plan,review,raw,commit))

        class MockGitHub:
            def __init__(self):
                self.rel=None;self.assets={};self.patch_count=0;self.review_comment="";self.fail_upload=False
            def obj(self,path,expected=200,method="GET",body=None,auth=True):
                if path.endswith("/approvals"):return [{"state":"approved","user":{"login":"owner"},"environments":[{"name":"release-publish","can_admins_bypass":False}],"comment":self.review_comment}]
                if path.startswith("/actions/runs/"):return {"head_sha":commit,"status":"completed","conclusion":"success"}
                if path=="/releases?per_page=100":return [{"id":3,"tag_name":"v0.19.001","draft":False}]+([] if self.rel is None or (not auth and self.rel["draft"]) else [copy.deepcopy(self.rel)])
                if path=="/git/ref/tags/v"+plan["version"]:return {"object":{"sha":commit,"type":"commit"}}
                if path=="/releases" and method=="POST":
                    assert body["draft"] and body["prerelease"]
                    self.rel={**body,"id":5,"assets":[],"html_url":WEB+"/releases/edit/untagged-test"}
                    return copy.deepcopy(self.rel)
                if path=="/releases/5":
                    if method=="PATCH":
                        assert self.rel["draft"] and body=={"draft":False,"prerelease":True,"make_latest":"false"}
                        self.patch_count+=1;self.rel.update(body)
                    return copy.deepcopy(self.rel)
                raise AssertionError(path)
            def request(self,url,method="GET",body=None,accept=None,content_type=None,auth=True,follow=False,limit=MAX):
                if url.startswith("https://uploads.github.com/") and method=="POST":
                    if self.fail_upload:return 500,b""
                    name=urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)["name"][0]
                    item={"id":10+len(self.assets),"name":name,"size":len(body),"digest":"sha256:"+sha(body),"state":"uploaded","browser_download_url":WEB+"/releases/download/untagged-test/"+name}
                    self.assets[name]=body;self.rel["assets"].append(item)
                    return 201,json.dumps(item).encode()
                if method=="DELETE":
                    assert self.rel["draft"];self.rel=None;self.assets={};return 204,b""
                if not auth and self.rel is not None and not self.rel["draft"] and url.startswith(WEB+"/releases/download/v"+plan["version"]+"/"):
                    return 200,self.assets[url.rsplit("/",1)[1]]
                return 404,b""
            def asset_bytes(self,a,auth=True):return self.assets[a["name"]]
        trial_api=MockGitHub()
        trial_id,trial_h,trial_m=stage(trial_api,root/"out",trial,trial_review,trial_raw,commit,123,"owner")
        assert trial_api.rel["draft"] and trial_api.patch_count==0 and "Испытательный черновик" in trial_api.rel["body"]
        trial_api.review_comment="APPROVE "+trial_h
        bad(lambda:publish(trial_api,trial_id,trial_h,trial_m,commit,trial,trial_review,trial_raw,123,"owner"))
        assert trial_api.rel["draft"] and trial_api.patch_count==0
        api=MockGitHub()
        rid,draft_h,draft_m=stage(api,root/"out",plan,review,raw,commit,123,"owner")
        assert api.rel["draft"] and api.patch_count==0 and rid==5 and draft_h==h and draft_m==hm
        assert api.rel["body"].startswith("**[Описание программы и инструкция по использованию]("+WEB+"#readme)**")
        assert "[Структура проекта и исходный код]("+WEB+"#репозитории-pii-shield)" in api.rel["body"]
        assert "release_approved" not in api.rel["body"] and WEB+"/actions/runs/123" in api.rel["body"]
        assert "SHA-256 ZIP: "+h in api.rel["body"] and "https://github.com/"+plan["sources"]["core"]["repository"]+"/tree/"+plan["sources"]["core"]["commit"] in api.rel["body"]
        bad(lambda:publish(api,rid,h,hm,commit,plan,review,raw,123,"owner"))
        assert api.patch_count==0
        api.review_comment="APPROVE "+h
        bad(lambda:publish(api,rid,"f"*64,hm,commit,plan,review,raw,123,"owner"))
        assert api.patch_count==0
        publish(api,rid,h,hm,commit,plan,review,raw,123,"owner")
        assert api.patch_count==1 and not api.rel["draft"] and api.rel["prerelease"] and api.assets[NAME]==a.read_bytes()
        api2=MockGitHub();api2.fail_upload=True
        bad(lambda:stage(api2,root/"out",plan,review,raw,commit,123,"owner"))
        assert api2.rel is None and api2.patch_count==0

        bad(lambda:check_local(a,m,plan,"4"*64))
        obj["files"][0]["sha256"]="0"*64;m.write_text(json.dumps(obj),encoding="utf-8")
        bad(lambda:check_local(a,m,plan,commit))
    assert len(checked)>=5
    print("PROTECTED_HANDOFF_SELFTEST_PASS",18,flush=True)
if __name__=="__main__":main()
