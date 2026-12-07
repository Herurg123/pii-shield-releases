"""Изолированное испытание только трёх архивов, без пересборки EXE."""
import json,tempfile
from pathlib import Path
import collect_source_catalog as source
from verify_native_notices import verify_bytes,verify_native_notices,CPYTHON_EXTRA_NOTICE_HASHES
ROOT=Path(__file__).resolve().parent
def main():
    rows=json.loads((ROOT/"native-source-inputs.json").read_text(encoding="utf-8"))
    wanted={"cpython-3.12.16.tar.xz","openssl-4.1.1.tar.gz","openssl-3.5.10.tar.gz"}
    selected=[r for r in rows if r["name"] in wanted]
    assert len(selected)==3
    with tempfile.TemporaryDirectory() as td:
        tmp=Path(td);catalog=source.Catalog(tmp/"catalog")
        for r in selected:
            catalog.archive("native-"+r["name"],r,tmp)
        catalog.finish()
        doc=json.loads((catalog.out/"material-index.json").read_text(encoding="utf-8"))
        provenance=json.loads((ROOT/"native-provenance-result.json").read_text(encoding="utf-8"))
        result=verify_bytes(catalog.out,doc,provenance)
        for key in ("openssl-4.1.1/LICENSE.txt","Python-3.12.16/Modules/_hacl/Hacl_Hash_SHA2.c",next(iter(CPYTHON_EXTRA_NOTICE_HASHES))):
            bad={**doc,"materials":[r for r in doc["materials"] if r["member"]!=key]}
            try:verify_native_notices(bad,provenance)
            except ValueError:pass
            else:raise AssertionError("Принят неполный комплект")
        print("NATIVE_NOTICE_NEGATIVE_PASS",3,flush=True)
        print("NATIVE_NOTICE_TEST_PASS",json.dumps(result,sort_keys=True),flush=True)
if __name__=="__main__":main()
