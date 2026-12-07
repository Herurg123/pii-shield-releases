"""Синтетические проверки, без сети, токена или создания релизов."""
import copy,json,tempfile,zipfile
from pathlib import Path
from release_handoff import *
def bad(fn):
    try:fn()
    except ValueError:return
    raise AssertionError("Принято неверное состояние")
def main():
    plan={"mode":"draft-ready","pending":[],"publication_approval":None,"version":"0.20.011","sources":{"core":{"commit":"1"*64},"desktop":{"commit":"2"*64}}}
    raw=json.dumps(plan).encode();commit="3"*64
    review={"schema":1,"status":"accepted","plan_sha256":sha(raw),"sources":plan["sources"],"version":plan["version"],"checks":{x:{"status":"pass","run":1,"commit":commit} for x in CHECKS}}
    assert review_ready(plan,review,raw)
    for k,value in (("mode","candidate-only"),("pending",["license"]),("publication_approval",{})):
        p=copy.deepcopy(plan);p[k]=value;bad(lambda:review_ready(p,review,json.dumps(p).encode()))
    bad(lambda:review_ready(plan,review,raw+b" "))
    class Fake:
        def __init__(self,state="approved",bypass=False,comment="APPROVE "+"a"*64,login="owner"):self.state=state;self.bypass=bypass;self.comment=comment;self.login=login
        def obj(self,path):return [{"state":self.state,"user":{"login":self.login},"environments":[{"name":"release-publish","can_admins_bypass":self.bypass}],"comment":self.comment}]
    owner_review(Fake(),123,"owner","APPROVE "+"a"*64)
    for api in (Fake("rejected"),Fake(bypass=True),Fake(comment=""),Fake(login="other")):bad(lambda:owner_review(api,123,"owner","APPROVE "+"a"*64))
    with tempfile.TemporaryDirectory() as td:
        root=Path(td);a=root/"a.zip";m=root/"m.json";c={"pending":[],"release_approved":False,"version":plan["version"],"core_commit":"1"*64,"desktop_commit":"2"*64}
        content={x:b"synthetic" for x in ("LICENSE","README.md","README.pdf","BUILD.md","SBOM.components.spdx.json","SBOM.spdx.json","THIRD_PARTY_NOTICES.md")}
        content["LICENSES/native-catalog/components/component-inventory.json"]=json.dumps(c).encode()
        with zipfile.ZipFile(a,"w") as z:
            for k,v in content.items():z.writestr(k,v)
        obj={"archive_sha256":digest_file(a),"version":plan["version"],"orchestrator_commit":commit,"core_commit":"1"*64,"desktop_commit":"2"*64,"files":[{"path":k,"bytes":len(v),"sha256":sha(v)} for k,v in content.items()]}
        m.write_text(json.dumps(obj),encoding="utf-8")
        h,hm=handoff(a,m,root/"out",plan,review,raw,commit)
        assert h==digest_file(a) and hm==digest_file(m) and (root/"out"/NAME).read_bytes()==a.read_bytes()
        bad(lambda:handoff(a,m,root/"out",plan,review,raw,commit))
        bad(lambda:check_local(a,m,plan,"4"*64))
        obj["files"][0]["sha256"]="0"*64;m.write_text(json.dumps(obj),encoding="utf-8")
        bad(lambda:check_local(a,m,plan,commit))
    print("PROTECTED_HANDOFF_SELFTEST_PASS",12,flush=True)
if __name__=="__main__":main()
