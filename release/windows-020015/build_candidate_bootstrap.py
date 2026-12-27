from pathlib import Path
CHILD = Path(__file__).with_name("build_candidate_runtime.py").read_text(encoding="utf-8")
import hashlib, json, os, re, subprocess, sys, tarfile, tempfile, urllib.parse, urllib.request
from pathlib import Path, PurePosixPath, PureWindowsPath
URL="https://github.com/astral-sh/python-build-standalone/releases/download/20261201/cpython-3.12.16%2B20261201-x86_64-pc-windows-msvc-install_only.tar.gz"
SIZE=47528372
SHA="67d952ecde2c1e0b8d1ccc2912944e44399a7b6d67e5d23184d63c8ae6e8f4fa"
def need(ok,msg):
    if not ok: raise ValueError(msg)
class SafeRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        u=urllib.parse.urlsplit(newurl)
        need(u.scheme=="https" and u.netloc in {"release-assets.githubusercontent.com","objects.githubusercontent.com"} and not u.fragment,"Недопустимый адрес перенаправления")
        return super().redirect_request(req,fp,code,msg,headers,newurl)
need(os.environ.get("GITHUB_REPOSITORY")=="Herurg123/pii-shield-releases" and os.environ.get("GITHUB_REF") in ("refs/heads/main","refs/heads/automation/windows-020015-candidate") and sys.platform=="win32","Неверное окружение")
need(os.environ.get("GITHUB_REF")=="refs/heads/main" or not os.environ.get("PII_HANDOFF_DIR"),"Ветка проверки не может сохранять ZIP")
with tempfile.TemporaryDirectory(prefix="pii-runtime-probe-") as temp:
    root=Path(temp);archive=root/"python.tar.gz";digest=hashlib.sha256();size=0
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),SafeRedirect())
    with opener.open(urllib.request.Request(URL,headers={"User-Agent":"PII-Shield-runtime-probe"}),timeout=120) as reply, archive.open("xb") as f:
        need(reply.status==200,"Ошибка скачивания")
        while chunk:=reply.read(1024*1024):
            size+=len(chunk);need(size<=SIZE,"Лишние байты");digest.update(chunk);f.write(chunk)
    need(size==SIZE and digest.hexdigest()==SHA,"Неверный архив Python")
    print("PYTHON_ARCHIVE_SHA256_PASS",size,SHA,flush=True)
    target=root/"unpacked";target.mkdir();seen=set()
    with tarfile.open(archive,"r:gz") as t:
        members=t.getmembers()
        need(0<len(members)<100000 and sum(x.size for x in members)<1024**3,"Недопустимый объём архива")
        for m in members:
            p=PurePosixPath(m.name)
            need(not p.is_absolute() and p.parts and p.parts[0]=="python" and all(x not in {".",".."} and not any(c in x for c in '\\\\:<>|?*"') and x==x.rstrip(". ") and not PureWindowsPath(x).is_reserved() for x in p.parts),"Недопустимый путь архива")
            key=str(p).casefold()
            need(key not in seen and (m.isfile() or m.isdir()),"Недопустимый тип или дубликат архива")
            seen.add(key)
        ssl_names={"libcrypto-3-x64.dll","libssl-3-x64.dll","libcrypto-3.dll","libssl-3.dll"}
        ssl_manifest={}
        for m in members:
            p=PurePosixPath(m.name)
            if m.isfile() and p.name.casefold() in ssl_names:
                need(0<m.size<64*1024**2,"Неверный размер OpenSSL")
                with t.extractfile(m) as f:
                    digest=hashlib.file_digest(f,"sha256").hexdigest()
                ssl_manifest[PurePosixPath(*p.parts[1:]).as_posix()]={"bytes":m.size,"sha256":digest}
        need(ssl_manifest,"Нет OpenSSL в точном архиве Python")
        print("PYTHON_ARCHIVE_SSL_MANIFEST",json.dumps(ssl_manifest,sort_keys=True),flush=True)
        manifest=root/"ssl-manifest.json";manifest.write_text(json.dumps(ssl_manifest),encoding="utf-8")
        t.extractall(target,members=members,filter="data")
    python=target/"python"/"python.exe";need(python.is_file(),"Нет интерпретатора")
    env={k:v for k,v in os.environ.items() if k.upper() in {"SYSTEMROOT","WINDIR","COMSPEC","SYSTEMDRIVE","NUMBER_OF_PROCESSORS","PROCESSOR_ARCHITECTURE","OS","PATHEXT","PROGRAMFILES","PROGRAMFILES(X86)","PROGRAMDATA"}}
    import shutil
    # Явный путь к штатному Git, не наследуем PATH сборочного сервера.
    candidates=[Path(os.environ[k])/"Git"/"cmd"/"git.exe" for k in ("ProgramFiles","ProgramFiles(x86)") if os.environ.get(k)]
    git=next((str(p) for p in candidates if p.is_file()),None)
    need(git is not None,"Нет Git в стандартном каталоге cmd")
    print("STANDARD_GIT_CMD_PASS",flush=True)
    env.update({k:os.environ[k] for k in ("GITHUB_REPOSITORY","GITHUB_REF","GITHUB_SHA","RUNNER_OS","RUNNER_ARCH","GITHUB_OUTPUT","GITHUB_STEP_SUMMARY")})
    if "PII_HANDOFF_DIR" in os.environ: env["PII_HANDOFF_DIR"]=os.environ["PII_HANDOFF_DIR"]
    system=Path(env["SYSTEMROOT"])
    for name in ("home","tmp","appdata","localappdata"):
        (root/name).mkdir()
    env.update({"PATH":os.pathsep.join(map(str,[python.parent,python.parent/"DLLs",Path(git).parent,system/"System32",system])),"HOME":str(root/"home"),"USERPROFILE":str(root/"home"),"APPDATA":str(root/"appdata"),"LOCALAPPDATA":str(root/"localappdata"),"TEMP":str(root/"tmp"),"TMP":str(root/"tmp"),"PYTHONUTF8":"1","PYTHONIOENCODING":"utf-8","PIP_CONFIG_FILE":os.devnull,"QT_QPA_PLATFORM":"offscreen","PYTEST_DISABLE_PLUGIN_AUTOLOAD":"1"})
    def run(args):
        subprocess.run([str(x) for x in args],cwd=root,env=env,check=True,timeout=10800)
    run([python,"-I","-c","import sys,ssl,platform; print('BASE_PYTHON_ACTUAL',sys.version.split()[0],platform.machine(),ssl.OPENSSL_VERSION,repr(ssl.OPENSSL_VERSION_INFO),flush=True); assert sys.version_info[:3]==(3,12,16), 'Python version mismatch'; assert (ssl.OPENSSL_VERSION_INFO==(3,5,0,10,0) and ssl.OPENSSL_VERSION.split()[:2]==['OpenSSL','3.5.10']), 'OpenSSL version mismatch'; print('BASE_PYTHON_SSL_PASS',flush=True)"])
    run([python,"-I","-m","venv",root/"venv"])
    py=root/"venv"/"Scripts"/"python.exe"
    code=CHILD
    compile(code,"runtime-probe.py","exec")
    script=root/"runtime-probe.py";script.write_text(code,encoding="utf-8")
    # Поддержка из того же анонимно сверенного checkout, не из продукта.
    for name in ("gate_rc6.py","contract.json","migration_frozen.py","verify_candidate_zip.py"):
        raw=Path(__file__).with_name(name).read_bytes()
        (root/name).write_bytes(raw)
    run([py,"-I","-X","utf8",script,manifest])
    print("NEW_RUNTIME_BUILD_PROBE_PASS_NOT_RELEASE_APPROVAL",flush=True)
