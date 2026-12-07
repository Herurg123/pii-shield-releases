"""Проверка всех потенциальных групп MuPDF и исходных уведомлений FreeType."""
import copy,json,tempfile
from pathlib import Path
import collect_source_catalog as source
from verify_native_notices import verify_mupdf_group_materials,MUPDF_NOTICE_HASHES
ROOT=Path(__file__).resolve().parent
def read(name):return json.loads((ROOT/name).read_text(encoding="utf-8"))
def main():
    report=read("mupdf-source-scope-result.json")
    row=next(x for x in read("native-source-inputs.json") if x["name"]=="mupdf-1.28.2-source.tar.gz")
    with tempfile.TemporaryDirectory() as td:
        tmp=Path(td);c=source.Catalog(tmp/"out")
        c.archive("native-"+row["name"],row,tmp)
        doc={"materials":c.materials,"archives":c.archives}
        result=verify_mupdf_group_materials(doc,report)
        for member in [x for x in MUPDF_NOTICE_HASHES if "/freetype/docs/" in x]:
            bad=copy.deepcopy(doc)
            bad["materials"]=[x for x in bad["materials"] if x["member"]!=member]
            try:verify_mupdf_group_materials(bad,report)
            except ValueError:pass
            else:raise AssertionError("Принят неполный комплект FreeType")
        print("MUPDF_GROUP_NEGATIVE_TESTS_PASS",2,flush=True)
        print("MUPDF_GROUP_TEST_PASS",json.dumps(result,sort_keys=True),flush=True)
if __name__=="__main__":main()
