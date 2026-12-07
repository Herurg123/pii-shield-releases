"""Нативные доказательства: точные бинарники, исходники и объявленные связи.
Отсутствие сигнатуры не доказывает отсутствия кода. Никакого допуска публикации.
"""
import hashlib,json,re,struct,tarfile,tempfile,zipfile
from pathlib import Path,PurePosixPath
import collect_source_catalog as source
from audit_native_scope import project_scope,qt_scope
ROOT=Path(__file__).resolve().parent
def need(ok,msg):
    if not ok: raise ValueError(msg)
def read(name): return json.loads((ROOT/name).read_text(encoding="utf-8"))
def emit(key,obj): print(key,json.dumps(obj,ensure_ascii=True,sort_keys=True),flush=True)
def digest(b): return hashlib.sha256(b).hexdigest()

# Узкие сигнатуры функций/названий; совпадения сохраняются как признаки,
# а не как утверждение о составе всех объектных файлов.
MUPDF_MARKERS={
 "brotli":[r"BrotliDecoderDecompress",r"BrotliDecoderVersion",r"BrotliEncoderVersion"],
 "cmark-gfm":[r"cmark_gfm_",r"cmark_version_string"],
 "extract":[r"extract_begin",r"extract_end",r"extract_document"],
 "freetype":[r"FT_Init_FreeType",r"FT_Library_Version",r"FreeType"],
 "gumbo-parser":[r"gumbo_parse",r"gumbo_destroy_output"],
 "harfbuzz":[r"hb_shape",r"hb_version_string",r"HarfBuzz"],
 "jbig2dec":[r"jbig2_ctx_new",r"jbig2_data_in",r"jbig2dec"],
 "lcms2":[r"cmsCreateTransform",r"cmsGetEncodedCMMversion",r"Little CMS"],
 "leptonica":[r"getLeptonicaVersion",r"pixCreate",r"Leptonica"],
 "libjpeg":[r"jpeg_CreateDecompress",r"jpeg_std_error",r"Independent JPEG Group"],
 "mujs":[r"js_newstate",r"js_dostring",r"MuJS"],
 "openjpeg":[r"opj_create_decompress",r"opj_version",r"OpenJPEG"],
 "tesseract":[r"TessBaseAPI",r"Tesseract Open Source OCR Engine"],
 "zint":[r"ZBarcode_Create",r"ZBarcode_Encode",r"ZBarcode_Version"],
 "zlib":[r"zlibVersion",r"inflateInit_",r"deflateInit_"],
 "zxing-cpp":[r"ZXing",r"ReadBarcode",r"BarcodeFormat"],
}
QT_MARKERS={
 "blake2":[r"blake2b_init",r"blake2b_update"],"doubleconversion":[r"DoubleToStringConverter",r"StringToDoubleConverter"],
 "freetype":[r"FT_Init_FreeType",r"FreeType"],"harfbuzz-ng":[r"hb_shape",r"HarfBuzz"],
 "libjpeg":[r"jpeg_CreateDecompress",r"Independent JPEG Group"],"libpng":[r"png_get_libpng_ver",r"libpng version",r"libpng warning"],
 "libpsl":[r"psl_builtin",r"psl_is_public_suffix"],"md4c":[r"md_parse",r"MD4C"],
 "pcre2":[r"PCRE2",r"pcre2_compile"],"sqlite":[r"SQLite format 3",r"sqlite3_libversion"],
 "tinycbor":[r"cbor_parser_init",r"cbor_encode_uint"],"zlib":[r"zlibVersion",r"inflateInit_",r"deflateInit_"],
 "libwebp":[r"WebPGetDecoderVersion",r"WebPDecode",r"VP8GetInfo"],
 "libtiff":[r"TIFFGetVersion",r"LIBTIFF"],"d3d12memoryallocator":[r"D3D12MA",r"D3D12MemoryAllocator"],
 "vulkanmemoryallocator":[r"VulkanMemoryAllocator",r"VmaAllocator"],"sha3_keccak":[r"KeccakP1600",r"KeccakF1600"]
}
def scan_markers(data,markers):
    result={}
    for name,patterns in markers.items():
        hits=[p for p in patterns if re.search(p.encode("ascii"),data)]
        if hits: result[name]=hits
    return result

def archive_file(row,tmp):
    p=tmp/row["name"]
    source.get(row["url"],p,row["bytes"],row["sha256"])
    return p

def inspect_wheels(tmp,evidence,rows):
    retained={x["path"]:x for x in evidence["native"]
              if x["path"].startswith(("_internal/PySide6/","_internal/pymupdf/"))
              and not re.search(r"/Qt6(?:Qml[^/]*|Quick)\.dll$",x["path"])}
    result=[]
    for pkg,patterns in (("pymupdf",MUPDF_MARKERS),("pyside6-essentials",QT_MARKERS)):
        matches=[x for x in rows if x["name"].startswith(pkg.replace("-","_")+"-") and x["name"].endswith(".whl")]
        need(len(matches)==1,"Нет точного wheel "+pkg)
        path=archive_file(matches[0],tmp)
        with zipfile.ZipFile(path) as z:
            need(len(z.namelist())==len(set(z.namelist())),"Повтор в wheel")
            for name,entry in retained.items():
                member=[w["member"] for w in entry["wheel_matches"] if w["package"]==pkg]
                if not member: continue
                need(len(member)==1,"Неоднозначный источник DLL")
                info=z.getinfo(member[0]);need(0<info.file_size<=128*1024**2,"Неверный размер DLL")
                data=z.read(info)
                need(data[:2]==b"MZ" and digest(data)==entry["sha256"],"Изменены байты DLL")
                hits=scan_markers(data,patterns)
                result.append({"path":name,"sha256":digest(data),"markers":hits,"bytes":len(data)})
    need(any(x["path"].endswith("mupdfcpp64.dll") for x in result),"Нет точного MuPDF")
    need(any(x["path"].endswith("Qt6Core.dll") for x in result),"Нет точного Qt")
    return result

def cpython_scope(evidence,meta,archive):
    # PYTHON.json описывает объекты сборки; действительные PE-импорты имеют приоритет
    # над устаревшими строковыми именами OpenSSL в метаданных поставщика.
    actual={x["path"]:x for x in evidence["native"] if x["origin"]=="python-installation"}
    modules=[]
    for name,variants in sorted(meta["extensions"].items()):
        path="_internal/"+name+".pyd"
        if path not in actual:
            continue
        need(len(variants)==1,"Неоднозначная конфигурация CPython")
        row=variants[0]
        modules.append({"name":name,"objects":row["objs"],"declared_licenses":row.get("licenses",[]),
            "license_paths":row.get("license_paths",[]),"actual_imports":actual[path]["imports"]})
    core=[PurePosixPath(x).stem.casefold() for x in meta["core"]["objs"]]
    relevant=set(core)
    for m in modules:
        relevant.update(PurePosixPath(x).stem.casefold() for x in m["objects"])
    notices=[]
    markers=re.compile(rb"redistribution and use|permission is hereby granted|permission to use|public domain|copyright.*(?:ucd|unicode|david m\. gay)",re.I)
    with tarfile.open(archive,"r:*") as t:
        for m in t:
            if not m.isfile() or not 0<m.size<=2_000_000: continue
            p=PurePosixPath(m.name)
            if len(p.parts)<3 or p.parts[0]!="Python-3.12.16": continue
            if p.suffix.lower() not in (".c",".h",".txt",".md"): continue
            rel="/".join(p.parts[1:])
            if p.stem.casefold() not in relevant and not rel.startswith(("Modules/_blake2/","Modules/cjkcodecs/","Modules/unicodedata")): continue
            data=t.extractfile(m).read()
            hit=markers.search(data[:16000])
            if hit:
                notices.append({"member":m.name,"bytes":m.size,"sha256":digest(data),"already_selected":source.selected(m.name) or source.cpython_notice_source("native-cpython-3.12.16.tar.xz",m.name)})
    need(len(modules)>10 and len(core)>100,"Не охвачен CPython")
    return {"core_objects":len(core),"retained_extensions":modules,"notice_candidates":sorted(notices,key=lambda x:x["member"]),"scope":"объекты поставщика и фактические PE-импорты, сигнатуры уведомлений"}

def selftest():
    need(scan_markers(b"xyz BrotliDecoderVersion abc",MUPDF_MARKERS)=={"brotli":["BrotliDecoderVersion"]},"Ошибка сигнатуры")
    need(scan_markers(b"unknown",MUPDF_MARKERS)=={},"Ложная сигнатура")
    print("FINAL_NATIVE_SELFTEST_PASS",flush=True)

def main():
    selftest()
    e=read("evidence.json"); rows=read("native-source-inputs.json")
    prov={x["event"]:x["data"] for x in read("native-provenance-result.json")["records"]}
    with tempfile.TemporaryDirectory() as td:
        tmp=Path(td)
        binary=inspect_wheels(tmp,e,rows)
        pyrow=next(x for x in rows if x["name"]=="cpython-3.12.16.tar.xz")
        py=cpython_scope(e,prov["PYTHON_BUILD_METADATA"],archive_file(pyrow,tmp))
    mupdf=project_scope(prov["MUPDF_WINDOWS_PROJECTS"],"mupdfcpp.vcxproj")
    qt=qt_scope(e,prov["QT_BUILD_SOURCE_REFERENCES"])
    emit("FINAL_NATIVE_BINARY_EVIDENCE",binary)
    emit("FINAL_NATIVE_CPYTHON_EVIDENCE",py)
    emit("FINAL_NATIVE_SCOPE",{"mupdf":mupdf,"qt":qt,"release_approved":False})
    print("FINAL_NATIVE_EVIDENCE_PASS_NOT_RELEASE_APPROVAL",flush=True)
if __name__=="__main__": main()
