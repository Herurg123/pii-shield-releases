"""Локальная передача и защищённое продвижение точного Windows ZIP.
Никакой записи в GitHub из режима candidate-only. Транспорт не пересобирает ZIP.
"""
import hashlib,io,json,os,re,shutil,subprocess,sys,tempfile,urllib.error,urllib.parse,urllib.request,zipfile
from pathlib import Path
from verify_candidate_zip import zip_rows,rows,decode
from release_review import review_ready,CHECKS
ROOT=Path(__file__).resolve().parent
REPO="Herurg123/pii-shield-releases"
API="https://api.github.com/repos/"+REPO
WEB="https://github.com/"+REPO
NAME="PII-Shield-windows-x64.zip"
MANIFEST="manifest.json"
SUMS="SHA256SUMS.txt"
ASSETS={NAME,MANIFEST,SUMS}
HEX=re.compile(r"[0-9a-f]{64}")
MAX=160*1024*1024
def need(ok,msg):
    if not ok: raise ValueError(msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def digest_file(p):
    with p.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def read(path):return decode(path.read_bytes())
# Инспектор запускается из полного доверенного рецепта, а не из кеша
# sys.modules bootstrap. ZIP и каталог передачи не являются корнем кода.
VERIFY_CHILD = '''import hashlib,json,sys
from pathlib import Path
root,archive,manifest=map(Path,sys.argv[1:4])
sys.path.insert(0,str(root))
import release_review,verify_candidate_zip
for module in (release_review,verify_candidate_zip):
    if Path(module.__file__).resolve()!=root/(module.__name__+".py"):
        raise ValueError("Неверный корень инспектора ZIP")
if hashlib.sha256((root/"plan.json").read_bytes()).hexdigest()!=sys.argv[4]:
    raise ValueError("План инспектора ZIP изменился")
plan,review=release_review.load(root,verify_pins=True)
if review is None or hashlib.sha256(json.dumps(review,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")).hexdigest()!=sys.argv[5]:
    raise ValueError("Приёмка инспектора ZIP изменилась")
print("PROTECTED_ZIP_CONTEXT_BOUND",flush=True)
verify_candidate_zip.verify(archive,manifest)
'''
def verify_exact_zip(archive,manifest,plan_bytes,review):
    # Не передаём токены или PYTHONPATH независимой локальной проверке.
    env={k:v for k,v in os.environ.items() if k.upper() in {"SYSTEMROOT","WINDIR","PATH","TEMP","TMP","TMPDIR","HOME","USERPROFILE","LANG","LC_ALL"}}
    args=[sys.executable,"-I","-B","-X","utf8","-c",VERIFY_CHILD,str(ROOT),
          str(archive.absolute()),str(manifest.absolute()),sha(plan_bytes),
          sha(json.dumps(review,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii"))]
    try:
        subprocess.run(args,cwd=ROOT,env=env,check=True,timeout=240)
    except (OSError,subprocess.SubprocessError) as exc:
        raise ValueError("Независимая проверка ZIP не пройдена: "+type(exc).__name__) from None
def check_local(archive,manifest,plan,commit):
    need(archive.is_file() and manifest.is_file() and not archive.is_symlink() and not manifest.is_symlink(),"Нет обычных файлов для передачи")
    need(0<archive.stat().st_size<=MAX and 0<manifest.stat().st_size<=16*1024*1024,"Недопустимый размер")
    m=read(manifest);h=digest_file(archive)
    need(m["archive_sha256"]==h and m["orchestrator_commit"]==commit and HEX.fullmatch(commit),"Изменились точные байты или сценарий")
    need(m["version"]==plan["version"] and m["core_commit"]==plan["sources"]["core"]["commit"] and m["desktop_commit"]==plan["sources"]["desktop"]["commit"],"Изменились исходники")
    with zipfile.ZipFile(archive) as z:
        a=zip_rows(z)
        need(a==rows(m["files"]),"ZIP не совпадает с манифестом")
        base="LICENSES/native-catalog/components/component-inventory.json"
        need(base in a,"Нет компонентного реестра")
        c=decode(z.read(base))
        from distribution_inventory import check_public_component
        check_public_component(c,plan,commit)
        need(c["version"]==m["version"] and c["core_commit"]==m["core_commit"] and c["desktop_commit"]==m["desktop_commit"],"Изменился реестр")
        for p in ("LICENSE","README.md","README.pdf","BUILD.md","SBOM.components.spdx.json","SBOM.spdx.json","THIRD_PARTY_NOTICES.md"):
            need(p in a,"Нет обязательного файла "+p)
        need(b"candidate-only" not in z.read("README.md") and "Не предназначен для распространения до окончательного допуска".encode() not in z.read("README.md"),"В комплекте осталось описание пробной сборки")
    return h,digest_file(manifest)
def sums(h,m):return (h+"  "+NAME+"\n"+m+"  "+MANIFEST+"\n").encode("ascii")
def handoff(archive,manifest,output,plan,review,plan_bytes,commit):
    review_ready(plan,review,plan_bytes)
    verify_exact_zip(archive,manifest,plan_bytes,review)
    h,m=check_local(archive,manifest,plan,commit)
    need(not output.exists() and output.parent.is_dir(),"Каталог передачи уже существует или недоступен")
    output.mkdir()
    try:
        for src,name in ((archive,NAME),(manifest,MANIFEST)):
            with src.open("rb") as f,(output/name).open("xb") as out:shutil.copyfileobj(f,out)
        (output/SUMS).write_bytes(sums(h,m))
        need(check_local(output/NAME,output/MANIFEST,plan,commit)==(h,m),"Переданные байты изменились")
        need({p.name for p in output.iterdir()}==ASSETS,"Лишний файл передачи")
    except Exception:
        shutil.rmtree(output);raise
    return h,m
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None
class GitHub:
    def __init__(self,token):
        need(bool(token),"Нет краткоживущего токена")
        self.token=token
        self.opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    def request(self,url,method="GET",body=None,accept="application/vnd.github+json",content_type=None,auth=True,follow=False,limit=MAX):
        allowed={"api.github.com","uploads.github.com","github.com","release-assets.githubusercontent.com","objects.githubusercontent.com"}
        for _ in range(6):
            p=urllib.parse.urlsplit(url)
            need(p.scheme=="https" and p.netloc in allowed and not p.fragment,"Недопустимый адрес")
            headers={"Accept":accept,"User-Agent":"PII-Shield-protected-release","X-GitHub-Api-Version":"2022-11-28","Cache-Control":"no-cache"}
            if auth:
                need(p.netloc in {"api.github.com","uploads.github.com"} and p.path.startswith("/repos/"+REPO+"/"),"Недопустимая область токена")
                headers["Authorization"]="Bearer "+self.token
            if content_type:headers["Content-Type"]=content_type
            req=urllib.request.Request(url,data=body,headers=headers,method=method)
            try:r=self.opener.open(req,timeout=180)
            except urllib.error.HTTPError as e:r=e
            with r:
                if r.status in (301,302,303,307,308) and follow:
                    need(method=="GET" and r.headers.get("Location"),"Неожиданное перенаправление")
                    url=urllib.parse.urljoin(url,r.headers["Location"]);auth=False;continue
                data=r.read(limit+1);need(len(data)<=limit,"Превышен размер ответа")
                return r.status,data
        raise ValueError("Слишком много перенаправлений")
    def obj(self,path,expected=200,method="GET",body=None,auth=True):
        status,data=self.request(API+path,method,None if body is None else json.dumps(body).encode(),content_type="application/json",auth=auth,limit=4*1024**2)
        need(status==expected,"Неожиданный статус API "+str(status))
        return decode(data)
    def asset_bytes(self,asset,auth=True):
        status,data=self.request(API+"/releases/assets/"+str(asset["id"]),accept="application/octet-stream",auth=auth,follow=True)
        need(status==200 and len(data)==asset["size"] and asset["digest"]=="sha256:"+sha(data),"Не совпали загруженные байты")
        return data
def owner_review(api,run,owner,required_comment):
    need(type(run) is int and run>0,"Неверный запуск")
    reviews=api.obj("/actions/runs/"+str(run)+"/approvals")
    matches=[x for x in reviews if x.get("state")=="approved" and x.get("user",{}).get("login")==owner and any(e.get("name")=="release-publish" and e.get("can_admins_bypass") is False for e in x.get("environments",[]))]
    need(matches,"Нет подтверждённого защищённого review владельца без обхода")
    if required_comment is not None:need(any(x.get("comment","").strip()==required_comment for x in matches),"Подтверждение не привязано к точному SHA-256")
def evidence_pass(api,review):
    for x in review["checks"].values():
        run=api.obj("/actions/runs/"+str(x["run"]))
        need(run["head_sha"]==x["commit"] and run["status"]=="completed" and run["conclusion"]=="success","Не подтверждён запуск приёмки")
def check_release(rel,tag,commit,draft=True):
    need(type(rel["id"]) is int and rel["id"]>0 and rel["tag_name"]==tag and rel["target_commitish"]==commit and rel["draft"] is draft and rel["prerelease"] is True,"Не совпал защищённый выпуск")
    need(all(type(a["id"]) is int and a["id"]>0 and a["name"] in ASSETS and a["state"]=="uploaded" and a["size"]>0 and re.fullmatch(r"sha256:[0-9a-f]{64}",a.get("digest","")) for a in rel["assets"]),"Неверное вложение")
    need(len(rel["assets"])==len({a["name"] for a in rel["assets"]}) and {a["name"] for a in rel["assets"]}==ASSETS,"Не совпал набор вложений")
    return {a["name"]:a for a in rel["assets"]}
def verify_saved(api,rel,tag,commit,h,m,plan,plan_bytes,review,draft=True):
    assets=check_release(rel,tag,commit,draft)
    need(assets[NAME]["digest"]=="sha256:"+h and assets[MANIFEST]["digest"]=="sha256:"+m,"Хеш черновика не совпал")
    with tempfile.TemporaryDirectory() as td:
        root=Path(td)
        for name,a in assets.items():
            (root/name).write_bytes(api.asset_bytes(a))
        need((root/SUMS).read_bytes()==sums(h,m),"Неверный SHA256SUMS")
        need(check_local(root/NAME,root/MANIFEST,plan,commit)==(h,m),"Не прошла приёмка сохранённого ZIP")
        verify_exact_zip(root/NAME,root/MANIFEST,plan_bytes,review)
    return assets
def list_releases(api,auth=True):
    result=[]
    for page in range(1,101):
        url="/releases?per_page=100"+("&page="+str(page) if page>1 else "")
        rows=api.obj(url,auth=auth)
        need(isinstance(rows,list),"Неверный список выпусков")
        result.extend(rows)
        if len(rows)<100:return result
    raise ValueError("Не удалось проверить весь список выпусков")
def anonymous_denied(api,rel,tag,assets):
    public=list_releases(api,False)
    need(not any(x["id"]==rel["id"] or x["tag_name"]==tag for x in public),"Черновик виден в списке")
    for name,a in assets.items():
        direct=a["browser_download_url"];p=urllib.parse.urlsplit(direct)
        need(p.scheme=="https" and p.netloc=="github.com" and not p.query and not p.fragment and re.fullmatch("/"+REPO+r"/releases/download/[A-Za-z0-9._-]+/"+re.escape(name),p.path),"Неизвестный адрес черновика")
        for url,accept in [(API+"/releases/assets/"+str(a["id"]),"application/vnd.github+json"),(API+"/releases/assets/"+str(a["id"]),"application/octet-stream"),(direct,"*/*"),(WEB+"/releases/download/"+tag+"/"+name,"*/*")]:
            need(api.request(url,accept=accept,auth=False,follow=True,limit=1024**2)[0]==404,"Вложение черновика доступно без авторизации")
    need(api.request(API+"/releases/"+str(rel["id"]),auth=False)[0]==404,"Черновик доступен по ID")
    page=urllib.parse.urlsplit(rel["html_url"])
    need(page.scheme=="https" and page.netloc=="github.com" and not page.query and not page.fragment and re.fullmatch("/"+REPO+r"/releases/(?:tag|edit)/[A-Za-z0-9._-]+",page.path),"Неизвестный адрес страницы черновика")
    for url in (rel["html_url"],WEB+"/releases/tag/"+tag):
        need(api.request(url,auth=False,follow=True,limit=1024**2)[0]==404,"Страница черновика доступна")
def stage(api,folder,plan,review,plan_bytes,commit,run,owner):
    review_ready(plan,review,plan_bytes);evidence_pass(api,review);owner_review(api,run,owner,None)
    need({p.name for p in folder.iterdir()}==ASSETS,"Лишние файлы передачи")
    verify_exact_zip(folder/NAME,folder/MANIFEST,plan_bytes,review)
    h,m=check_local(folder/NAME,folder/MANIFEST,plan,commit)
    need((folder/SUMS).read_bytes()==sums(h,m),"Изменились контрольные суммы")
    tag="v"+plan["version"]
    need(re.fullmatch(r"v\d+\.\d+\.\d+",tag),"Неверный тег")
    need(not any(x["tag_name"]==tag for x in list_releases(api)) and api.request(API+"/git/ref/tags/"+tag)[0]==404,"Выпуск или тег этой версии уже существует")
    source_root=WEB+"/tree/"+commit+"/release/windows-020015"
    label=("Испытательный черновик Windows x64. Только для личной проверки владельцем; публичная публикация запрещена." if plan["mode"]=="test-draft" else "Предварительный выпуск Windows x64.")
    body=("**[Описание программы и инструкция по использованию]("+WEB+"#readme)**\n\n"
          "[Структура проекта и исходный код]("+WEB+"#репозитории-pii-shield)\n\n"
          +label+" Поставка AS IS. Используйте синтетические данные до собственной проверки. Распакуйте ZIP целиком, не переносите EXE отдельно от _internal.\n\nSHA-256 ZIP: "+h+
          "\n\nСоответствующие исходники доступны бесплатно отдельно от ZIP:\n- Core: https://github.com/"+plan["sources"]["core"]["repository"]+"/tree/"+plan["sources"]["core"]["commit"]+
          "\n- Desktop: https://github.com/"+plan["sources"]["desktop"]["repository"]+"/tree/"+plan["sources"]["desktop"]["commit"]+
          "\n- [Соответствующие исходники зависимостей и лицензии]("+source_root+"/candidate-THIRD_PARTY_NOTICES.md)\n- [Рецепт сборки]("+source_root+"/candidate-BUILD.md)\n\nОригинальные тексты лицензий, уведомления, полный индекс ссылок и SBOM находятся в ZIP.\n\n"
          "[Проверка и подтверждение выпуска]("+WEB+"/actions/runs/"+str(run)+").")
    rel=api.obj("/releases",201,"POST",{"tag_name":tag,"target_commitish":commit,"name":"PII Shield "+plan["version"]+(" — испытательный черновик" if plan["mode"]=="test-draft" else " — предварительный выпуск"),"body":body,"draft":True,"prerelease":True,"generate_release_notes":False})
    need(type(rel["id"]) is int and rel["id"]>0 and rel["tag_name"]==tag and rel["draft"] is True and rel["prerelease"] is True,"Не подтверждён новый черновик")
    rid=rel["id"]
    try:
        for name in sorted(ASSETS):
            data=(folder/name).read_bytes()
            status,response=api.request("https://uploads.github.com/repos/"+REPO+"/releases/"+str(rid)+"/assets?name="+urllib.parse.quote(name,safe=""),"POST",data,content_type="application/octet-stream",limit=4*1024**2)
            need(status==201,"Не удалось загрузить вложение")
            a=decode(response);need(a["name"]==name and a["size"]==len(data) and a["digest"]=="sha256:"+sha(data),"Не совпало загруженное вложение")
        saved=api.obj("/releases/"+str(rid));assets=verify_saved(api,saved,tag,commit,h,m,plan,plan_bytes,review)
        anonymous_denied(api,saved,tag,assets)
    except Exception:
        # Не удаляем чужой или уже опубликованный релиз.
        current=api.obj("/releases/"+str(rid))
        need(current["id"]==rid and current["draft"] is True and current["tag_name"]==tag and current["target_commitish"]==commit,"Неоднозначная очистка; остановка")
        need(api.request(API+"/releases/"+str(rid),"DELETE",limit=1024**2)[0]==204,"Не удалён неполный черновик")
        raise
    print("PROTECTED_DRAFT_SAVED",json.dumps({"release_id":rid,"archive_sha256":h,"manifest_sha256":m,"commit":commit},sort_keys=True),flush=True)
    return rid,h,m
def publish(api,release_id,h,m,commit,plan,review,plan_bytes,run,owner):
    need(plan["mode"]=="draft-ready" and plan["version"] not in ("0.20.013","0.20.014"),"Режим личных испытаний запрещает публикацию")
    review_ready(plan,review,plan_bytes);evidence_pass(api,review)
    need(type(release_id) is int and release_id>0 and all(HEX.fullmatch(x) for x in (h,m,commit)),"Неверные точные идентификаторы")
    owner_review(api,run,owner,"APPROVE "+h)
    tag="v"+plan["version"];url="/releases/"+str(release_id)
    rel=api.obj(url);assets=verify_saved(api,rel,tag,commit,h,m,plan,plan_bytes,review)
    need(rel["id"]==release_id,"Подменён черновик")
    anonymous_denied(api,rel,tag,assets)
    again=api.obj(url);current_assets=check_release(again,tag,commit,True)
    need(again["id"]==rel["id"] and again["body"]==rel["body"] and {k:(v["id"],v["digest"],v["size"]) for k,v in current_assets.items()}=={k:(v["id"],v["digest"],v["size"]) for k,v in assets.items()},"Черновик изменился до публикации")
    pub=api.obj(url,200,"PATCH",{"draft":False,"prerelease":True,"make_latest":"false"})
    actual=check_release(pub,tag,commit,False)
    need(pub["id"]==release_id and {k:(v["id"],v["digest"]) for k,v in actual.items()}=={k:(v["id"],v["digest"]) for k,v in assets.items()},"Публикация изменила вложения")
    for name,a in actual.items():
        status,data=api.request(WEB+"/releases/download/"+tag+"/"+name,auth=False,follow=True,accept="*/*")
        need(status==200 and len(data)==a["size"] and "sha256:"+sha(data)==a["digest"],"Анонимное скачивание не подтвердилось")
    tag_ref=api.obj("/git/ref/tags/"+tag,auth=False)
    need(tag_ref["object"]["sha"]==commit and tag_ref["object"]["type"]=="commit","Тег не соответствует точным сценариям сборки")
    print("PUBLIC_PRE_RELEASE_BYTES_PASS",release_id,h,flush=True)
