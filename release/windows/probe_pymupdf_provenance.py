"""Проверка публичных метаданных происхождения точного PyMuPDF wheel.
Не исполняет сторонний код и не считает аттестацию загрузки доказательством исходников сборки.
"""
import base64,json,re,urllib.request,urllib.error
from pathlib import Path
ROOT=Path(__file__).resolve().parent
NAME="pymupdf-1.28.2-cp310-abi3-win_amd64.whl"
def get(url):
    try:
        req=urllib.request.Request(url,headers={"User-Agent":"PII-Shield-source-provenance"})
        with urllib.request.urlopen(req,timeout=45) as r:
            if not r.geturl().startswith("https://pypi.org/"):raise ValueError("Неверный источник")
            raw=r.read(8*1024*1024+1)
            if len(raw)>8*1024*1024:raise ValueError("Слишком большой ответ")
            return r.status,json.loads(raw)
    except urllib.error.HTTPError as e:return e.code,None
def emit(k,v):print(k,json.dumps(v,ensure_ascii=True,sort_keys=True),flush=True)
def main():
    e=json.loads((ROOT/"evidence.json").read_text(encoding="utf-8"))
    row=next(x for x in e["wheels"] if x["filename"]==NAME)
    status,meta=get("https://pypi.org/pypi/PyMuPDF/1.28.2/json")
    if status==200:
        files=[x for x in meta["urls"] if x["filename"]==NAME]
        if len(files)!=1 or files[0]["digests"]["sha256"]!=row["sha256"]:raise ValueError("PyPI wheel не совпал")
        emit("PYMUPDF_PYPI_METADATA",{"filename":NAME,"sha256":files[0]["digests"]["sha256"],"upload_time":files[0].get("upload_time_iso_8601"),"project_urls":meta["info"].get("project_urls")})
    else:emit("PYMUPDF_METADATA_UNAVAILABLE",status)
    status,doc=get("https://pypi.org/integrity/pymupdf/1.28.2/"+NAME+"/provenance")
    if status!=200:
        emit("PYMUPDF_ATTESTATION_UNAVAILABLE",status);return
    rows=[]
    for b in doc.get("attestation_bundles",[]):
        publisher=b.get("publisher",{})
        for a in b.get("attestations",[]):
            envelope=a.get("envelope",{})
            statement={}
            if envelope.get("statement"):
                statement=json.loads(base64.b64decode(envelope["statement"],validate=True))
            rows.append({"publisher":publisher,"predicate_type":statement.get("predicateType"),"subjects":statement.get("subject",[]),"predicate_keys":sorted(statement.get("predicate",{})) if isinstance(statement.get("predicate"),dict) else [],"verification_material_keys":sorted(a.get("verification_material",{}))})
    emit("PYMUPDF_ATTESTATION_METADATA",{"bundles":len(doc.get("attestation_bundles",[])),"attestations":rows,"scope":"метаданные PyPI; криптографическая проверка аттестации и точный источник MuPDF не установлены"})
if __name__=="__main__":main()
