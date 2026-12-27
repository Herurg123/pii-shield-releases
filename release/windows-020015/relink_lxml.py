"""Проверка пересборки lxml с изменённой статической libiconv.
Только общедоступные исходники, искусственный пример, без публикации.
"""
import hashlib, json, os, pathlib, re, runpy, subprocess, sys, tarfile, tempfile, urllib.request, zipfile
from pathlib import Path
REPOS={
    "recipe":("lxml/libxml2-win-binaries","09829d8af2e63fff6891c7b9e1627fa53cb921b7"),
    "libiconv":("winlibs/libiconv","accac417318a3eef7402685a268cab8037e62ba1"),
    "libxml2":("winlibs/libxml2","c8797dc3b7964fabdb94d0b3176afb461afbd40b"),
    "libxslt":("winlibs/libxslt","c0076eaa6e0d1f99e01107e8db225a308eb1e543"),
    "zlib":("winlibs/zlib","cf7eb981cf4fce56a88608c68fd3f255a2c452c9"),
}
WHEELS=[
("setuptools","84.2.1","setuptools-84.2.1-py3-none-any.whl",876263,"ca140b45d5325a9478f880e351484f62fef15f336462e449ca0c03c873d589c2"),
("wheel","0.48.0","wheel-0.48.0-py3-none-any.whl",33320,"3217dcc807155e45db462d7ef2431f5ddda0d7273b700d05a67b271ceb1287ab"),
("lxml","6.2.1","lxml-6.2.1-cp312-cp312-win_amd64.whl",4067467,"104de12ae0c6fae326225dd5f4b04e73226378acab0e4656b151515a7ab8fff7")]
def need(ok,msg):
    if not ok: raise RuntimeError(msg)
def emit(k,**data): print(k,json.dumps(data,ensure_ascii=True,sort_keys=True),flush=True)
def digest(p):
    with p.open("rb") as f: return hashlib.file_digest(f,"sha256").hexdigest()
def get(url,path,size,sha):
    need(url.startswith("https://"),"HTTPS required")
    with urllib.request.urlopen(urllib.request.Request(url,headers={"User-Agent":"PII-Shield-relink-test"}),timeout=120) as r,path.open("xb") as f:
        need(r.geturl().startswith("https://"),"Unexpected redirect")
        n=0
        while data:=r.read(1048576):
            n+=len(data);need(n<=size,"Unexpected archive size");f.write(data)
    need(path.stat().st_size==size and digest(path)==sha,"Pinned download mismatch")
    emit("RELINK_INPUT",name=path.name,bytes=size,sha256=sha)
def run(args,cwd,env,*,capture=False,timeout=1200):
    args=list(map(str,args));print("START",args[0],args[1:4],flush=True)
    p=subprocess.run(args,cwd=cwd,env=env,check=True,timeout=timeout,stdout=subprocess.PIPE if capture else None,stderr=None)
    return p.stdout if capture else None
def extract(archive,target):
    target.mkdir()
    with tarfile.open(archive) as t:
        members=t.getmembers()
        need(len(members)<100000 and sum(m.size for m in members)<1500*1024**2,"Archive limits")
        seen=set()
        for m in members:
            p=pathlib.PurePosixPath(m.name)
            need(not p.is_absolute() and p.parts and all(x not in {".",".."} and not any(c in x for c in '\\:<>|?*"') and x==x.rstrip(". ") and not pathlib.PureWindowsPath(x).is_reserved() for x in p.parts),"Invalid archive path")
            need(m.isfile() or m.isdir(),"Invalid archive object")
            key=str(p).casefold();need(key not in seen,"Duplicate archive member");seen.add(key)
        t.extractall(target,members=members,filter="data")
def main():
    need(os.environ.get("GITHUB_REPOSITORY")=="Herurg123/pii-shield-releases" and sys.platform=="win32","Invalid execution context")
    with tempfile.TemporaryDirectory(prefix="pii-relink-",ignore_cleanup_errors=True) as td:
        root=Path(td)
        env={k:v for k,v in os.environ.items() if k.upper() in {"SYSTEMROOT","WINDIR","COMSPEC","SYSTEMDRIVE","NUMBER_OF_PROCESSORS","PROCESSOR_ARCHITECTURE","OS","PATHEXT","PROGRAMFILES","PROGRAMFILES(X86)","PROGRAMDATA","PROGRAMW6432"}}
        system=Path(env["SYSTEMROOT"])
        for n in ("home","tmp","appdata","localappdata","hooks"): (root/n).mkdir()
        git=next((Path(os.environ[k])/"Git"/"cmd"/"git.exe" for k in ("ProgramFiles","ProgramFiles(x86)") if os.environ.get(k) and (Path(os.environ[k])/"Git"/"cmd"/"git.exe").is_file()),None)
        need(git is not None,"Git unavailable")
        env.update({"PATH":os.pathsep.join(map(str,[git.parent,system/"System32",system])),"HOME":str(root/"home"),"USERPROFILE":str(root/"home"),"APPDATA":str(root/"appdata"),"LOCALAPPDATA":str(root/"localappdata"),"TEMP":str(root/"tmp"),"TMP":str(root/"tmp"),"GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":os.devnull,"GIT_TERMINAL_PROMPT":"0","PYTHONUTF8":"1","PYTHONIOENCODING":"utf-8","PIP_CONFIG_FILE":os.devnull,"PIP_NO_INDEX":"1","PIP_DISABLE_PIP_VERSION_CHECK":"1"})
        python_archive=root/"python.tar.gz"
        get("https://github.com/astral-sh/python-build-standalone/releases/download/20261201/cpython-3.12.16%2B20261201-x86_64-pc-windows-msvc-install_only.tar.gz",python_archive,47528372,"67d952ecde2c1e0b8d1ccc2912944e44399a7b6d67e5d23184d63c8ae6e8f4fa")
        extract(python_archive,root/"python-root");python=root/"python-root"/"python"/"python.exe"
        run([python,"-I","-c","import sys; assert sys.version_info[:3]==(3,12,16)"],root,env)
        wheels=root/"wheels";wheels.mkdir()
        for package,version,filename,size,sha in WHEELS:
            with urllib.request.urlopen("https://pypi.org/pypi/"+package+"/"+version+"/json",timeout=60) as r: metadata=json.load(r)
            matches=[x for x in metadata["urls"] if x["filename"]==filename and x["size"]==size and x["digests"]["sha256"]==sha]
            need(len(matches)==1,"Pinned wheel unavailable");get(matches[0]["url"],wheels/filename,size,sha)
        run([python,"-I","-m","venv",root/"venv"],root,env)
        py=root/"venv"/"Scripts"/"python.exe"
        run([py,"-I","-m","pip","install","--no-index","--no-deps",*[wheels/x[2] for x in WHEELS]],root,env)
        negative="from lxml import etree; import sys; data=b'<?xml version=\"1.0\" encoding=\"X-PII-SHIELD-RELINK\"?><r>ok</r>'; exec('try:\\n etree.fromstring(data)\\nexcept etree.XMLSyntaxError:\\n sys.exit(0)\\nsys.exit(1)')"
        run([py,"-I","-c",negative],root,env)
        print("RELINK_ORIGINAL_NEGATIVE_PASS",flush=True)
        for name,(repo,sha) in REPOS.items():
            dest=root/name;dest.mkdir()
            g=[git,"-c","credential.helper=","-c","core.autocrlf=false","-c","core.hooksPath="+str(root/"hooks"),"-c","protocol.file.allow=never"]
            run([*g,"init",dest],root,env)
            run([*g,"-C",dest,"fetch","--depth","1","https://github.com/"+repo+".git",sha],root,env)
            got=run([*g,"-C",dest,"rev-parse","FETCH_HEAD"],root,env,capture=True).decode().strip()
            need(got==sha,"Wrong source commit")
            run([*g,"-C",dest,"checkout","--detach","FETCH_HEAD"],root,env)
            emit("RELINK_SOURCE",name=name,commit=sha)
        run([git,"-c","core.autocrlf=false","-C",root/"libiconv","apply","--check","--ignore-space-change",root/"recipe"/"libiconv.patch"],root,env)
        run([git,"-c","core.autocrlf=false","-C",root/"libiconv","apply","--ignore-space-change",root/"recipe"/"libiconv.patch"],root,env)
        # Только искусственное изменение: новый алиас кодировки для положительной проверки.
        src=root/"libiconv"/"source"/"lib"/"iconv.c";raw=src.read_bytes()
        old=b'#include "iconv_open1.h"';need(raw.count(old)==2,"Unexpected iconv implementation")
        new=b'if (strcmp(fromcode, "X-PII-SHIELD-RELINK") == 0) fromcode = "UTF-8";\n  if (strcmp(tocode, "X-PII-SHIELD-RELINK") == 0) tocode = "UTF-8";\n\n'+old
        src.write_bytes(raw.replace(old,new,1));emit("RELINK_MODIFICATION",source_sha256=hashlib.sha256(raw).hexdigest(),modified_sha256=digest(src))
        vswhere=Path(os.environ["ProgramFiles(x86)"])/"Microsoft Visual Studio"/"Installer"/"vswhere.exe"
        need(vswhere.is_file(),"vswhere unavailable")
        vs=Path(run([vswhere,"-latest","-products","*","-requires","Microsoft.VisualStudio.Component.VC.Tools.x86.x64","-property","installationPath"],root,env,capture=True).decode("utf-8","replace").strip())
        versions=sorted((vs/"VC"/"Tools"/"MSVC").glob("14.44.*"),key=lambda x:tuple(map(int,x.name.split("."))),reverse=True)
        need(versions,"MSVC 14.44 not installed")
        version=versions[0].name
        vcvars=vs/"VC"/"Auxiliary"/"Build"/"vcvars64.bat";need(vcvars.is_file(),"vcvars unavailable")
        setup=root/"compiler-env.cmd"
        setup.write_text('@call "'+str(vcvars)+'" -vcvars_ver='+version+' >nul\n@if errorlevel 1 exit /b 1\n@set\n',encoding="mbcs")
        out=run([env["COMSPEC"],"/d","/c",setup.name],root,env,capture=True).decode("mbcs","replace")
        for line in out.splitlines():
            if "=" in line and not line.startswith("="):
                k,v=line.split("=",1);env[k.upper()]=v
        need(env.get("VCTOOLSVERSION","").rstrip("\\/")==version,"MSVC selection mismatch")
        msbuild=vs/"MSBuild"/"Current"/"Bin"/"MSBuild.exe";need(msbuild.is_file(),"MSBuild unavailable")
        probe=root/"probe.c";probe.write_text("_MSC_FULL_VER\n",encoding="ascii")
        compiler_bin=vs/"VC"/"Tools"/"MSVC"/version/"bin"/"Hostx64"/"x64"
        cl=compiler_bin/"cl.exe";nmake=compiler_bin/"nmake.exe"
        need(cl.is_file() and nmake.is_file(),"Compiler tools unavailable")
        os.environ["PATH"]=env["PATH"]
        compiler=run([cl,"/nologo","/EP","/TC",probe],root,env,capture=True).decode("ascii","replace").strip()
        need(re.fullmatch(r"\d+",compiler),"Compiler identity unavailable");emit("RELINK_COMPILER",toolset=version,msc_full_ver=compiler)
        icon=root/"libiconv"/"MSVC17"
        sdk=(env.get("WINDOWSSDKVERSION") or "").rstrip("\\/")
        need(re.fullmatch(r"\d+\.\d+\.\d+\.\d+",sdk),"SDK unavailable")
        run([msbuild,icon/"libiconv_static"/"libiconv_static.vcxproj","/p:Configuration=Release","/p:Platform=x64","/p:PlatformToolset=v143","/p:VCToolsVersion="+version,"/p:WindowsTargetPlatformVersion="+sdk],icon,env)
        icon_lib=icon/"x64"/"lib";icon_inc=root/"libiconv"/"source"/"include"
        need((icon_lib/"libiconv_a.lib").is_file(),"libiconv build missing")
        # Все четыре библиотеки строятся одним установленным MSVC; /GL не смешивается с чужим компилятором.
        import shutil
        shutil.copyfile(icon_lib/"libiconv_a.lib",icon_lib/"iconv_a.lib")
        z=root/"zlib";run([nmake,"/f","win32/Makefile.msc","zlib_a.lib"],z,env)
        need((z/"zlib_a.lib").is_file(),"zlib build missing");shutil.copyfile(z/"zlib_a.lib",z/"zlib.lib")
        xml=root/"libxml2"/"win32";xml_inc=root/"libxml2"/"include"
        run([system/"System32"/"cscript.exe","//nologo","configure.js","lib="+str(z)+";"+str(icon_lib),"include="+str(z)+";"+str(icon_inc),"vcmanifest=yes","zlib=yes"],xml,env)
        run([nmake,"libxmla"],xml,env);xml_lib=xml/"bin.msvc"
        xslt=root/"libxslt"/"win32";xslt_inc=root/"libxslt";xslt_lib=xslt/"bin.msvc"
        run([system/"System32"/"cscript.exe","//nologo","configure.js","lib="+str(z)+";"+str(icon_lib)+";"+str(xml_lib),"include="+str(z)+";"+str(icon_inc)+";"+str(xml_inc),"vcmanifest=yes","zlib=yes"],xslt,env)
        run([nmake,"libxslta","libexslta"],xslt,env)
        for lib in (icon_lib/"iconv_a.lib",z/"zlib.lib",xml_lib/"libxml2_a.lib",xslt_lib/"libxslt_a.lib",xslt_lib/"libexslt_a.lib"):
            need(lib.is_file(),"Static library missing: "+lib.name);emit("RELINK_STATIC",name=lib.name,sha256=digest(lib),bytes=lib.stat().st_size)
        sdist=root/"lxml-6.2.1.tar.gz"
        get("https://files.pythonhosted.org/packages/7c/b6/bf9f4746ced527642368ca56a9afe7f8c640fbf672c0f3d64d90f3d4a11f/lxml-6.2.1.tar.gz",sdist,4483231,"6cb01e7459e7a99d0e446ef323ec4e2c50549407d606756d1ed5f3e0dc82b8c6")
        extract(sdist,root/"lxml-src");lxml=root/"lxml-src"/"lxml-6.2.1"
        need((lxml/"src"/"lxml"/"etree.c").is_file(),"Generated C unavailable; pinned Cython input required")
        # Подменяется только загрузчик готовых библиотек: исходный setup.py, макросы и линковка сохранены.
        includes=list(map(str,[icon_inc,z,xml_inc,xslt_inc]));libs=list(map(str,[icon_lib,z,xml_lib,xslt_lib]))
        driver=lxml/"relink-local.py"
        driver.write_text("import buildlibxml,runpy,sys\n"
          +"def local(download_dir,static_include_dirs,static_library_dirs,arch=None):\n"
          +"    static_include_dirs.extend("+repr(includes)+")\n"
          +"    static_library_dirs.extend("+repr(libs)+")\n"
          +"buildlibxml.get_prebuilt_libxml2xslt=local\n"
          +"sys.argv=['setup.py','bdist_wheel','--static-deps','--without-cython']\n"
          +"runpy.run_path('setup.py',run_name='__main__')\n",encoding="utf-8")
        env["DISTUTILS_USE_SDK"]="1";env["MSSdk"]="1"
        run([py,driver],lxml,env,timeout=1800)
        built=list((lxml/"dist").glob("lxml-6.2.1-*.whl"));need(len(built)==1,"Rebuilt wheel missing")
        emit("RELINK_WHEEL",name=built[0].name,sha256=digest(built[0]),bytes=built[0].stat().st_size)
        run([py,"-I","-m","pip","install","--force-reinstall","--no-index","--no-deps",built[0]],root,env)
        positive="from lxml import etree; assert etree.fromstring(b'<?xml version=\"1.0\" encoding=\"X-PII-SHIELD-RELINK\"?><r>ok</r>').text=='ok'; assert etree.fromstring(b'<r>normal</r>').text=='normal'; print('RELINK_MODIFIED_POSITIVE_PASS',flush=True)"
        run([py,"-I","-c",positive],root,env)
        emit("RELINK_RESULT",modified_libiconv_used=True,original_negative_pass=True,release_approved=False)
if __name__=="__main__": main()
