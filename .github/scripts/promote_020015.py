"""Одноразовое защищённое продвижение уже принятого ZIP 0.20.015."""
import os
import json
import time
import sys
import unittest
from pathlib import Path

COMMIT = "b6a2885860eb0be15bd2bff526996796593c3e94b624f90dd94b7e1952d17669"
RUN = 52449808470
RELEASE = 501886299
TAG = "v0.20.015"
H = "bd7da50bdb2eadd90c408f3feb426dca05c1de7c21223820ea663e56877c9f5c"
M = "d36648091fe7aa86cdab05710eb2fb7bff13cf8019e396f080539db70583f00a"
EXPECTED = {
    "PII-Shield-windows-x64.zip": (962895478, 72563565, "sha256:"+H),
    "manifest.json": (962896760, 362199, "sha256:"+M),
    "SHA256SUMS.txt": (962896691, 173, "sha256:dc79f57fd4215efc780e6ab7a88ee9f18760f65e00de82f7bbe6024f11d645ca"),
}
OLD_LABEL = "Испытательный черновик Windows x64. Только для личной проверки владельцем; публичная публикация запрещена."
NEW_LABEL = "Предварительный выпуск Windows x64. Исправлен риск повреждения зашифрованного хранилища Vault; добавлена предварительная поддержка казахстанских реквизитов (в том числе ТОО); уточнено различение обычных и чувствительных дат. Поддержка Казахстана требует дальнейшей проверки на разнообразных синтетических примерах."

FEEDBACK = "**Обратная связь**\n\nПомогите сделать PII Shield лучше! Присылайте пожелания, предложения по развитию и замечания о работе программы через [форму обратной связи](https://forms.yandex.ru/u/6b27582f902902cb4eab7445).\n\nПожалуйста, не отправляйте персональные данные и конфиденциальные документы.\n\n---\n\n"
ORIGINAL_BODY = "**[Описание программы и инструкция по использованию](https://github.com/Herurg123/pii-shield-releases#readme)**\n\n[Структура проекта и исходный код](https://github.com/Herurg123/pii-shield-releases#репозитории-pii-shield)\n\nИспытательный черновик Windows x64. Только для личной проверки владельцем; публичная публикация запрещена. Поставка AS IS. Используйте синтетические данные до собственной проверки. Распакуйте ZIP целиком, не переносите EXE отдельно от _internal.\n\nSHA-256 ZIP: bd7da50bdb2eadd90c408f3feb426dca05c1de7c21223820ea663e56877c9f5c\n\nСоответствующие исходники доступны бесплатно отдельно от ZIP:\n- Core: https://github.com/Herurg123/pii-shield-core/tree/059be7888be755a6efe42e78688aa67af7457da0d86f32ef3da947e0645dc45f\n- Desktop: https://github.com/Herurg123/pii-shield-desktop/tree/454f7efc50c6cfdcc3ea9256f00a03a42aa62f4db342fdfbe8b5af108690b9d0\n- [Соответствующие исходники зависимостей и лицензии](https://github.com/Herurg123/pii-shield-releases/tree/b6a2885860eb0be15bd2bff526996796593c3e94b624f90dd94b7e1952d17669/release/windows-020015/candidate-THIRD_PARTY_NOTICES.md)\n- [Рецепт сборки](https://github.com/Herurg123/pii-shield-releases/tree/b6a2885860eb0be15bd2bff526996796593c3e94b624f90dd94b7e1952d17669/release/windows-020015/candidate-BUILD.md)\n\nОригинальные тексты лицензий, уведомления, полный индекс ссылок и SBOM находятся в ZIP.\n\n[Проверка и подтверждение выпуска](https://github.com/Herurg123/pii-shield-releases/actions/runs/52449808470)."

def need(ok, message):
    if not ok:
        raise ValueError(message)

def identity(assets):
    return {name: (a["id"], a["size"], a["digest"]) for name,a in assets.items()}

def publication_body(body):
    need(body.count(OLD_LABEL)==1 and body.count("SHA-256 ZIP: "+H)==1, "Не совпало описание принятого черновика")
    need(FEEDBACK not in body, "Повтор блока обратной связи")
    return FEEDBACK + body.replace(OLD_LABEL, NEW_LABEL, 1)

def selftest():
    class Checks(unittest.TestCase):
        def test_description(self):
            body=OLD_LABEL+"\nSHA-256 ZIP: "+H+"\nЛицензии"
            self.assertEqual(publication_body(body), FEEDBACK+NEW_LABEL+"\nSHA-256 ZIP: "+H+"\nЛицензии")
            self.assertEqual(publication_body(ORIGINAL_BODY), FEEDBACK+ORIGINAL_BODY.replace(OLD_LABEL, NEW_LABEL, 1))
        def test_reject_description(self):
            for body in ("", OLD_LABEL, OLD_LABEL*2+"\nSHA-256 ZIP: "+H, OLD_LABEL+"\nSHA-256 ZIP: "+"0"*64):
                with self.assertRaises(ValueError):
                    publication_body(body)
        def test_public_read(self):
            class Fake:
                def __init__(self,statuses): self.statuses=iter(statuses); self.calls=0
                def request(self,url,**kwargs):
                    need(kwargs["auth"] is False,"Неанонимное чтение")
                    self.calls+=1
                    return next(self.statuses), b"payload"
            fake=Fake([404,404,200])
            self.assertEqual(public_read(fake,"https://github.com",pause=lambda _:None),b"payload")
            self.assertEqual(fake.calls,3)
            for codes in ([403],[404]*7):
                with self.assertRaises(ValueError):
                    public_read(Fake(codes),"https://github.com",pause=lambda _:None)
        def test_identity(self):
            self.assertEqual(identity({n:dict(id=a,size=b,digest=c) for n,(a,b,c) in EXPECTED.items()}), EXPECTED)
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(Checks)
    need(unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful(), "Проверки продвижения не пройдены")

def public_read(api, url, accept="application/vnd.github+json", follow=False, limit=160*1024*1024, pause=time.sleep):
    # После PATCH GitHub может временно отдавать 404. Повторяется только чтение.
    for attempt in range(7):
        status, data = api.request(url, auth=False, accept=accept, follow=follow, limit=limit)
        if status != 404 or attempt == 6:
            need(status == 200, "Публичное чтение не подтвердилось: "+str(status))
            return data
        pause(10)
    raise ValueError("Публичное чтение не подтвердилось")

def main(root, mode):
    need(mode in ("check","publish"), "Неизвестный режим")
    root=root.resolve()
    sys.path.insert(0,str(root/"release"/"windows-020015"))
    from release_review import load
    from release_handoff import GitHub, verify_saved, check_release, anonymous_denied, owner_review, evidence_pass, API, WEB, sha
    plan,review=load(root/"release"/"windows-020015",verify_pins=True)
    need(plan["version"]=="0.20.015" and plan["mode"]=="test-draft" and review is not None, "Изменён принятый план")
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
    need(previous["id"]==RUN and previous["head_sha"]==COMMIT and previous["status"]=="completed" and previous["conclusion"]=="success" and previous["repository"]["id"]==1483494146 and previous["head_branch"]=="main" and previous["event"]=="workflow_dispatch" and previous["path"].split("@",1)[0]==".github/workflows/windows-release-020015.yml", "Не подтверждён исходный защищённый запуск")
    url="/releases/"+str(RELEASE)
    rel=api.obj(url)
    need(rel["id"]==RELEASE and rel["body"]==ORIGINAL_BODY,"Подменён выпуск или описание")
    raw=(root/"release"/"windows-020015"/"plan.json").read_bytes()
    assets=verify_saved(api,rel,TAG,COMMIT,H,M,plan,raw,review)
    need(identity(assets)==EXPECTED,"Не совпали закреплённые вложения")
    anonymous_denied(api,rel,TAG,assets)
    need(api.request(API+"/git/ref/tags/"+TAG)[0]==404,"Тег уже существует")
    body=publication_body(rel["body"])
    again=api.obj(url)
    need(again["id"]==RELEASE and again["body"]==rel["body"] and identity(check_release(again,TAG,COMMIT,True))==EXPECTED,"Черновик изменился до выпуска")
    print("EXACT_DRAFT_PREPUBLICATION_PASS",RELEASE,H,flush=True)
    pub=api.obj(url,200,"PATCH",{"draft":False,"prerelease":True,"make_latest":"false","name":"PII Shield 0.20.015 — предварительный выпуск","body":body})
    need(pub["id"]==RELEASE and pub["body"]==body and identity(check_release(pub,TAG,COMMIT,False))==EXPECTED,"Изменились опубликованные данные")
    public=json.loads(public_read(api,API+url,limit=4*1024**2))
    need(public["id"]==RELEASE and public["body"]==body and identity(check_release(public,TAG,COMMIT,False))==EXPECTED,"Публичные метаданные не совпали")
    for name,a in check_release(public,TAG,COMMIT,False).items():
        data=public_read(api,WEB+"/releases/download/"+TAG+"/"+name,follow=True,accept="*/*")
        need(len(data)==a["size"] and "sha256:"+sha(data)==a["digest"],"Анонимное скачивание не подтвердилось")
    ref=json.loads(public_read(api,API+"/git/ref/tags/"+TAG,limit=4*1024**2))
    need(ref["object"]["sha"]==COMMIT and ref["object"]["type"]=="commit","Тег не соответствует исходной сборке")
    print("PUBLIC_PRE_RELEASE_BYTES_PASS",RELEASE,H,flush=True)

if __name__=="__main__":
    need(len(sys.argv)==3,"Укажите точный checkout и режим")
    main(Path(sys.argv[1]),sys.argv[2])
