"""Одноразовое защищённое продвижение уже принятого ZIP 0.20.014."""
import os
import sys
import unittest
from pathlib import Path

COMMIT = "cb991ac87cdd67aaf8934c6e807ba065aa930424a28602ac451f771971b29ced"
RUN = 48289298195
RELEASE = 475087093
TAG = "v0.20.014"
H = "cb5a5c9f78c1cee7f11b2ba9741d34a3a40379dae236504b11880e8a110412fa"
M = "e6060e86b9f49df31d2572ddced2eedddf81baf69ca90f3b3bac3e8c08e8ba88"
EXPECTED = {
    "PII-Shield-windows-x64.zip": (855092026, 72545325, "sha256:"+H),
    "manifest.json": (855092279, 362199, "sha256:"+M),
    "SHA256SUMS.txt": (855092245, 173, "sha256:b49742ad3f6eff934f86ec6e18d8f73547b433e7838205ac97d7b4ed7327ee1c"),
}
OLD_LABEL = "Испытательный черновик Windows x64. Только для личной проверки владельцем; публичная публикация запрещена."
NEW_LABEL = "Предварительный выпуск Windows x64. Исправлено ручное обезличивание точного оранжевого фрагмента в предпросмотре, сохранены проверки границ, повторов и восстановления."

def need(ok, message):
    if not ok:
        raise ValueError(message)

def identity(assets):
    return {name: (a["id"], a["size"], a["digest"]) for name,a in assets.items()}

def publication_body(body):
    need(body.count(OLD_LABEL)==1 and body.count("SHA-256 ZIP: "+H)==1, "Не совпало описание принятого черновика")
    return body.replace(OLD_LABEL, NEW_LABEL, 1)

def selftest():
    class Checks(unittest.TestCase):
        def test_description(self):
            body=OLD_LABEL+"\nSHA-256 ZIP: "+H+"\nЛицензии"
            self.assertEqual(publication_body(body), NEW_LABEL+"\nSHA-256 ZIP: "+H+"\nЛицензии")
        def test_reject_description(self):
            for body in ("", OLD_LABEL, OLD_LABEL*2+"\nSHA-256 ZIP: "+H, OLD_LABEL+"\nSHA-256 ZIP: "+"0"*64):
                with self.assertRaises(ValueError):
                    publication_body(body)
        def test_identity(self):
            self.assertEqual(identity({n:dict(id=a,size=b,digest=c) for n,(a,b,c) in EXPECTED.items()}), EXPECTED)
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(Checks)
    need(unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful(), "Проверки продвижения не пройдены")

def main(root, mode):
    need(mode in ("check","publish"), "Неизвестный режим")
    root=root.resolve()
    sys.path.insert(0,str(root/"release"/"windows"))
    from release_review import load
    from release_handoff import GitHub, verify_saved, check_release, anonymous_denied, owner_review, evidence_pass, API, WEB, sha
    plan,review=load(root/"release"/"windows",verify_pins=True)
    need(plan["version"]=="0.20.014" and plan["mode"]=="test-draft" and review is not None, "Изменён принятый план")
    selftest()
    if mode=="check":
        print("EXACT_PROMOTION_PREFLIGHT_PASS",flush=True)
        return
    need(os.environ.get("GITHUB_REPOSITORY")=="Herurg123/pii-shield-releases" and os.environ.get("GITHUB_REF")=="refs/heads/main", "Неверная ветка публикации")
    api=GitHub(os.environ.pop("RELEASE_TOKEN"))
    run=int(os.environ["GITHUB_RUN_ID"])
    owner_review(api,run,"Herurg123","APPROVE "+H)
    owner_review(api,RUN,"Herurg123",None)
    evidence_pass(api,review)
    previous=api.obj("/actions/runs/"+str(RUN))
    need(previous["head_sha"]==COMMIT and previous["status"]=="completed" and previous["conclusion"]=="success", "Не подтверждён исходный защищённый запуск")
    url="/releases/"+str(RELEASE)
    rel=api.obj(url)
    need(rel["id"]==RELEASE,"Подменён выпуск")
    assets=verify_saved(api,rel,TAG,COMMIT,H,M,plan)
    need(identity(assets)==EXPECTED,"Не совпали закреплённые вложения")
    anonymous_denied(api,rel,TAG,assets)
    need(api.request(API+"/git/ref/tags/"+TAG)[0]==404,"Тег уже существует")
    body=publication_body(rel["body"])
    again=api.obj(url)
    need(again["id"]==RELEASE and again["body"]==rel["body"] and identity(check_release(again,TAG,COMMIT,True))==EXPECTED,"Черновик изменился до выпуска")
    print("EXACT_DRAFT_PREPUBLICATION_PASS",RELEASE,H,flush=True)
    pub=api.obj(url,200,"PATCH",{"draft":False,"prerelease":True,"make_latest":"false","name":"PII Shield 0.20.014 — предварительный выпуск","body":body})
    need(pub["id"]==RELEASE and pub["body"]==body and identity(check_release(pub,TAG,COMMIT,False))==EXPECTED,"Изменились опубликованные данные")
    public=api.obj(url,auth=False)
    need(public["id"]==RELEASE and public["body"]==body and identity(check_release(public,TAG,COMMIT,False))==EXPECTED,"Публичные метаданные не совпали")
    for name,a in check_release(public,TAG,COMMIT,False).items():
        status,data=api.request(WEB+"/releases/download/"+TAG+"/"+name,auth=False,follow=True,accept="*/*")
        need(status==200 and len(data)==a["size"] and "sha256:"+sha(data)==a["digest"],"Анонимное скачивание не подтвердилось")
    ref=api.obj("/git/ref/tags/"+TAG,auth=False)
    need(ref["object"]["sha"]==COMMIT and ref["object"]["type"]=="commit","Тег не соответствует исходной сборке")
    print("PUBLIC_PRE_RELEASE_BYTES_PASS",RELEASE,H,flush=True)

if __name__=="__main__":
    need(len(sys.argv)==3,"Укажите точный checkout и режим")
    main(Path(sys.argv[1]),sys.argv[2])
