"""Изолированная проверка оригинальных уведомлений Qt и MuPDF."""
import copy,json,tempfile,hashlib
from pathlib import Path
import collect_source_catalog as source
from verify_native_notices import (QT_SOURCE_OWNERS,MUPDF_OWNER,MUPDF_NOTICE_HASHES,
    verify_qt_mupdf_notices,qt_reference_path)
ROOT=Path(__file__).resolve().parent
def main():
    qt=[r for r in source.read(ROOT/"source-inputs.json") if r["name"] in QT_SOURCE_OWNERS]
    mupdf=[r for r in source.read(ROOT/"native-source-inputs.json") if "native-"+r["name"]==MUPDF_OWNER]
    assert len(qt)==len(QT_SOURCE_OWNERS) and len(mupdf)==1
    with tempfile.TemporaryDirectory() as td:
        tmp=Path(td);catalog=source.Catalog(tmp/"catalog")
        for r in qt: catalog.archive(r["name"],r,tmp)
        catalog.archive(MUPDF_OWNER,mupdf[0],tmp)
        catalog.finish()
        doc=source.read(catalog.out/"material-index.json")
        attr=source.read(catalog.out/"qt-attribution-index.json")
        result=verify_qt_mupdf_notices(doc,attr)
        for row in doc["materials"]:
            data=(catalog.out/row["file"]).read_bytes()
            assert len(data)==row["bytes"] and hashlib.sha256(data).hexdigest()==row["sha256"]
        for kind in ("missing-mupdf","missing-qt-reference","changed-qt-hash"):
            bad=copy.deepcopy(doc)
            if kind=="missing-mupdf":
                bad["materials"]=[x for x in bad["materials"] if x["member"]!=next(iter(MUPDF_NOTICE_HASHES))]
            elif kind=="missing-qt-reference": bad["qt_notice_references"].pop()
            else: next(x for x in bad["qt_notice_references"] if x["status"]=="included")["sha256"]="0"*64
            try: verify_qt_mupdf_notices(bad,attr)
            except ValueError: pass
            else: raise AssertionError("Принят неверный комплект "+kind)
        for target in ("../../outside", "/absolute", "C:\\outside"):
            try: qt_reference_path("root/dir/qt_attribution.json",target)
            except ValueError: pass
            else: raise AssertionError("Принята небезопасная ссылка")
        assert qt_reference_path("root/dir/qt_attribution.json","../LICENSE")=="root/LICENSE"
        print("QT_MUPDF_NEGATIVE_PASS",6,flush=True)
        print("QT_MUPDF_NOTICE_REPORT",json.dumps(result,ensure_ascii=True,sort_keys=True),flush=True)
        print("QT_MUPDF_NOTICE_TEST_PASS_NOT_RELEASE_APPROVAL",flush=True)
if __name__=="__main__": main()
