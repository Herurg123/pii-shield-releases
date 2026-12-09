"""Побайтовая проверка wheel и инвентаризация лицензий без установки."""
import email.parser
import email.policy
import hashlib
import json
import os
import platform
import re
import struct
import sys
import tempfile
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path, PurePosixPath
from pip._vendor.packaging.utils import canonicalize_name, parse_wheel_filename
from pip._vendor.packaging.version import Version
from pip._vendor.packaging.tags import sys_tags

ROWS = [{"bytes":21228,"filename":"altgraph-0.17.5-py2.py3-none-any.whl","groups":["build"],"name":"altgraph","sha256":"f3a22400bce1b0c701683820ac4f3b159cd301acab067c51c653e06961600597","version":"0.17.5"},{"bytes":107721,"filename":"beautifulsoup4-4.14.3-py3-none-any.whl","groups":["runtime"],"name":"beautifulsoup4","sha256":"0918bfe44902e6ad8d57732ba310582e98da931428d231a5ecb9e7c703a735bb","version":"4.14.3"},{"bytes":185919,"filename":"cffi-2.1.1-cp312-cp312-win_amd64.whl","groups":["runtime"],"name":"cffi","sha256":"f53e442b08449d42821fa4a4fba000095af9f62742a500f978a9f557ec44339a","version":"2.1.1"},{"bytes":207486,"filename":"charset_normalizer-3.5.2-cp312-cp312-win_amd64.whl","groups":["runtime"],"name":"charset-normalizer","sha256":"780fbe7cab297b81dad9fb8dc5eb003c0468ffb0d9e5f65068c53a34661a96bc","version":"3.5.2"},{"bytes":25335,"filename":"colorama-0.4.6-py2.py3-none-any.whl","groups":["test"],"name":"colorama","sha256":"4f1d9991f5acc0ca119f9d443620b77f9d6b33703e51011c16baf57afb285fc6","version":"0.4.6"},{"bytes":3968981,"filename":"cryptography-51.0.1-cp311-abi3-win_amd64.whl","groups":["runtime"],"name":"cryptography","sha256":"4cff43c6fde29acf0466adca952a9be5832e08fc4486d2e2bc500578b15c4854","version":"51.0.1"},{"bytes":18059,"filename":"et_xmlfile-2.0.0-py3-none-any.whl","groups":["runtime"],"name":"et-xmlfile","sha256":"7a91720bc756843502c3b7504c77b8fe44217c85c537d85037f0f536151b2caa","version":"2.0.0"},{"bytes":7552,"filename":"iniconfig-2.3.1-py3-none-any.whl","groups":["test"],"name":"iniconfig","sha256":"9121e2c1fdb355232495be3194c8dfe87ccc2d5dee45947b78e68f499790d7a7","version":"2.3.1"},{"bytes":4067467,"filename":"lxml-6.2.1-cp312-cp312-win_amd64.whl","groups":["runtime"],"name":"lxml","sha256":"104de12ae0c6fae326225dd5f4b04e73226378acab0e4656b151515a7ab8fff7","version":"6.2.1"},{"bytes":96951,"filename":"markdown_it_py-4.3.0-py3-none-any.whl","groups":["runtime"],"name":"markdown-it-py","sha256":"7aa1511a46c39138de78d9eba92ce47e63124d8003fc98b3a351909e04239efa","version":"4.3.0"},{"bytes":15724,"filename":"markdownify-1.2.2-py3-none-any.whl","groups":["runtime"],"name":"markdownify","sha256":"3f02d3cc52714084d6e589f70397b6fc9f2f3a8531481bf35e8cc39f975e186a","version":"1.2.2"},{"bytes":9979,"filename":"mdurl-0.1.2-py3-none-any.whl","groups":["runtime"],"name":"mdurl","sha256":"84008a41e51615a49fc9966191ff91509e3c40b939176e643fd50a5c2196b8f8","version":"0.1.2"},{"bytes":250910,"filename":"openpyxl-3.1.5-py2.py3-none-any.whl","groups":["runtime"],"name":"openpyxl","sha256":"5282c12b107bffeef825f4617dc029afaf41d0ea60823bbb665ef3079dc79de2","version":"3.1.5"},{"bytes":140049,"filename":"packaging-26.4-py3-none-any.whl","groups":["build","test"],"name":"packaging","sha256":"81383611a09c1bc0b08b76e0fd5829d7c6824c65b27a6aee339da133f4233ea2","version":"26.4"},{"bytes":74766,"filename":"pefile-2024.8.26-py3-none-any.whl","groups":["build"],"name":"pefile","sha256":"76f8b485dcd3b1bb8166f1128d395fa3d87af26360c2358fb75b80019b957c6f","version":"2024.8.26"},{"bytes":27082,"filename":"pluggy-1.7.0-py3-none-any.whl","groups":["test"],"name":"pluggy","sha256":"7dd7b0d8832ba3cb632c306926ded123429211b83641b35dc5c41ad2d34f9bec","version":"1.7.0"},{"bytes":62600,"filename":"pycparser-3.12-py3-none-any.whl","groups":["runtime"],"name":"pycparser","sha256":"a076f3f489b39b43ed13563a1dafe42447445bec2e294154ec5c57fcdda4c85e","version":"3.12"},{"bytes":1250147,"filename":"pygments-2.21.0-py3-none-any.whl","groups":["runtime","test"],"name":"pygments","sha256":"2363c69b61c4a97c838da3b130dcd6468f4848992b21a82f2a63ec34377137d9","version":"2.21.0"},{"bytes":1454907,"filename":"pyinstaller-6.22.3-py3-none-win_amd64.whl","groups":["build"],"name":"pyinstaller","sha256":"500bd58c7bf7e584a8435adccbd763a0b918d5c12b08d74ff50fd79b2915458b","version":"6.22.3"},{"bytes":463652,"filename":"pyinstaller_hooks_contrib-2026.10-py3-none-any.whl","groups":["build"],"name":"pyinstaller-hooks-contrib","sha256":"dfc3cde20a7ce6c92e803016e66eed4b7050467e2c5f886a3745d89b258c6d6d","version":"2026.10"},{"bytes":19826532,"filename":"pymupdf-1.28.2-cp310-abi3-win_amd64.whl","groups":["runtime"],"name":"pymupdf","sha256":"ebd244918798502d7b4504c90410d1711a4d7675a32584ca30f1bab419ecbffe","version":"1.28.2"},{"bytes":3641,"filename":"pyside6-6.12.1-cp310-abi3-win_amd64.whl","groups":["runtime"],"name":"pyside6","sha256":"16e83d63c1d859e028c0073459119afeed041fd37d6d3bd04915460e1bdfedc6","version":"6.12.1"},{"bytes":40544147,"filename":"pyside6_addons-6.12.1-cp310-abi3-win_amd64.whl","groups":["runtime"],"name":"pyside6-addons","sha256":"14c5264550e47d0a0647cee989bb1568021c37c8cec976c39a492a14e9ca2bb7","version":"6.12.1"},{"bytes":81906382,"filename":"pyside6_essentials-6.12.1-cp310-abi3-win_amd64.whl","groups":["runtime"],"name":"pyside6-essentials","sha256":"b5b31abbf2d5c64e8b756d81b198744ef62b0a3c47f0e33ca87523fdd369a9ea","version":"6.12.1"},{"bytes":2988697,"filename":"pyside6_pdf-6.12.1.140-cp310-abi3-win_amd64.whl","groups":["runtime"],"name":"pyside6-pdf","sha256":"e52e2bdac52639e09ad5067ef7b1e91f3a1dc992107658e1f500ff2b35bd4f75","version":"6.12.1.140"},{"bytes":131976157,"filename":"pyside6_webengine-6.12.1.140-cp310-abi3-win_amd64.whl","groups":["runtime"],"name":"pyside6-webengine","sha256":"53e48784eb270d75e2f6551bcb7285a9774f2a645c75d9be1f001d45caea65b6","version":"6.12.1.140"},{"bytes":411776,"filename":"pytest-9.2.0-py3-none-any.whl","groups":["test"],"name":"pytest","sha256":"07acdcf88ec174f907dc01af70bf52d49b014bbab03faeeade31c96b18c2e588","version":"9.2.0"},{"bytes":252987,"filename":"python_docx-1.2.0-py3-none-any.whl","groups":["runtime"],"name":"python-docx","sha256":"3fd478f3250fbbbfd3b94fe1e985955737c145627498896a8a6bf81f4baf66c7","version":"1.2.0"},{"bytes":30756,"filename":"pywin32_ctypes-0.2.3-py3-none-any.whl","groups":["build"],"name":"pywin32-ctypes","sha256":"8a1513379d709975552d202d942d9837758905c8d01eb82b8bcc30918929e7b8","version":"0.2.3"},{"bytes":310654,"filename":"rich-15.0.0-py3-none-any.whl","groups":["runtime"],"name":"rich","sha256":"33bd4ef74232fb73fe9279a257718407f169c09b78a87ad3d296f548e27de0bb","version":"15.0.0"},{"bytes":876263,"filename":"setuptools-84.2.1-py3-none-any.whl","groups":["build"],"name":"setuptools","sha256":"ca140b45d5325a9478f880e351484f62fef15f336462e449ca0c03c873d589c2","version":"84.2.1"},{"bytes":1284082,"filename":"shiboken6-6.12.1-cp310-abi3-win_amd64.whl","groups":["runtime"],"name":"shiboken6","sha256":"2f1946526681a6b18c5cb9bc3dd40c30d1eb1e074d5ae092ab05ecdd9b50b8ff","version":"6.12.1"},{"bytes":11050,"filename":"six-1.17.0-py2.py3-none-any.whl","groups":["runtime"],"name":"six","sha256":"4721f391ed90541fddacab5acf947aa0d3dc7d27b2e1e8eda2be8970586c3274","version":"1.17.0"},{"bytes":62119,"filename":"soupsieve-4.1.4-py3-none-any.whl","groups":["runtime"],"name":"soupsieve","sha256":"03bbb16915c1e13a4746fdc84a97e5999888aae3208516604d7bfc786aba0aef","version":"4.1.4"},{"bytes":45571,"filename":"typing_extensions-4.16.0-py3-none-any.whl","groups":["runtime"],"name":"typing-extensions","sha256":"481caa481374e813c1b176ada14e97f1f67a4539ce9cfeb3f350d78d6370c2e8","version":"4.16.0"},{"bytes":33320,"filename":"wheel-0.48.0-py3-none-any.whl","groups":["build"],"name":"wheel","sha256":"3217dcc807155e45db462d7ef2431f5ddda0d7273b700d05a67b271ceb1287ab","version":"0.48.0"}]
HEX = re.compile(r"[0-9a-f]{64}\Z")
LIMIT = 4*1024*1024

def need(ok, reason):
    if not ok:
        raise ValueError(reason)

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise ValueError("Неожиданная переадресация")

def request(url):
    parsed=urllib.parse.urlsplit(url)
    need(parsed.scheme=="https" and parsed.netloc in ("pypi.org","files.pythonhosted.org") and not parsed.query and not parsed.fragment,"Недопустимый адрес")
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    reply=opener.open(urllib.request.Request(url,headers={"User-Agent":"PII-Shield-wheel-audit"}),timeout=60)
    if reply.status!=200 or reply.geturl()!=url:
        reply.close()
        raise ValueError("Ошибка HTTPS")
    return reply

def download(row, dest):
    name, version, fn, digest, size=(row[k] for k in ("name","version","filename","sha256","bytes"))
    need(re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*",name) and str(Version(version))==version and HEX.fullmatch(digest) and type(size) is int and 0<size<=512*1024*1024,"Неверная запись lock")
    pkg, ver, _, tags=parse_wheel_filename(fn)
    need(pkg==name and ver==Version(version) and bool(tags & set(sys_tags())),"Несовместимый wheel")
    with request(f"https://pypi.org/pypi/{name}/{version}/json") as reply:
        raw=reply.read(8*1024*1024+1)
    need(len(raw)<=8*1024*1024,"Слишком большой ответ")
    data=json.loads(raw)
    need(canonicalize_name(data["info"]["name"])==name and Version(data["info"]["version"])==Version(version),"Неверные метаданные")
    hits=[x for x in data["urls"] if x.get("filename")==fn and x.get("size")==size and x.get("packagetype")=="bdist_wheel" and x.get("yanked") is False and x.get("digests",{}).get("sha256")==digest]
    need(len(hits)==1,"Изменились метаданные wheel")
    url=hits[0]["url"]
    need(urllib.parse.urlsplit(url).netloc=="files.pythonhosted.org" and urllib.parse.unquote(urllib.parse.urlsplit(url).path.rsplit("/",1)[-1])==fn,"Неверный источник файла")
    h=hashlib.sha256(); count=0
    with request(url) as reply, dest.open("xb") as f:
        while chunk:=reply.read(1024*1024):
            count+=len(chunk)
            need(count<=size,"Лишние байты")
            h.update(chunk); f.write(chunk)
    need(count==size and h.hexdigest()==digest,"Неверные байты wheel")

def small(z, info):
    need(0<=info.file_size<=LIMIT,"Слишком большой файл метаданных или лицензии")
    with z.open(info) as f:
        raw=f.read(LIMIT+1)
    need(len(raw)==info.file_size,"Неверный размер файла")
    return raw

def inspect(row, dest):
    with zipfile.ZipFile(dest) as z:
        infos=z.infolist()
        need(0<len(infos)<=100000 and sum(x.file_size for x in infos)<=4*1024**3,"Неприемлемый состав ZIP")
        names=[x.filename for x in infos]
        need(len(set(names))==len(names),"Дубли в wheel")
        for p in names:
            parts=PurePosixPath(p).parts
            need(p and not p.startswith("/") and "\\" not in p and not any(x in (".","..") or ":" in x for x in parts),"Небезопасный путь")
        mets=[x for x in infos if x.filename.count("/")==1 and x.filename.endswith(".dist-info/METADATA")]
        need(len(mets)==1,"Неоднозначные метаданные")
        prefix=mets[0].filename.rsplit("/",1)[0]+"/"
        msg=email.parser.BytesParser(policy=email.policy.default).parsebytes(small(z,mets[0]))
        need(canonicalize_name(str(msg["Name"]))==row["name"] and Version(str(msg["Version"]))==Version(row["version"]),"Неверное имя/версия в wheel")
        licenses=[]
        declared=[str(x) for x in msg.get_all("License-File",[])]
        for x in infos:
            if x.is_dir():
                continue
            p=x.filename
            base=PurePosixPath(p).name.casefold()
            if p.startswith(prefix+"licenses/") or p in {prefix+x for x in declared} or base.startswith(("license","licence","copying","notice","copyright","third_party","third-party","thirdparty")):
                raw=small(z,x)
                licenses.append({"path":p,"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()})
        declared=[str(x) for x in msg.get_all("License-File",[])]
        missing=[x for x in declared if not any(y["path"] in (prefix+"licenses/"+x,prefix+x) for y in licenses)]
        classifiers=[str(x) for x in msg.get_all("Classifier",[]) if str(x).startswith("License ::")]
        expression=str(msg.get("License-Expression",""))
        legacy=str(msg.get("License",""))
        if len(legacy)>300:
            legacy="LONG_LEGACY_LICENSE_FIELD"
        return {"name":row["name"],"version":row["version"],"filename":row["filename"],"sha256":row["sha256"],"bytes":row["bytes"],"groups":row["groups"],"license_expression":expression,"license_field":legacy,"license_classifiers":classifiers,"declared_license_files":declared,"missing_declared_license_files":missing,"license_files":licenses,"files":len([x for x in infos if not x.is_dir()]),"native_files":sum(x.filename.lower().endswith((".dll",".pyd",".exe")) for x in infos),"qt_modules":sorted({PurePosixPath(x.filename).name for x in infos if re.search(r"(?i)(qt6(?:webengine|pdf|virtualkeyboard)[^/]*\.dll|qtwebengineprocess\.exe)$",x.filename)})}


import base64
import csv
import io
import subprocess
import tarfile
import tomllib
import venv
from pip._vendor.packaging.markers import default_environment
from pip._vendor.packaging.requirements import Requirement

# Заполнить только фактическими одобренными публичными SHA-256 и составом.
# Ни один закрытый SHA не допускается. Незаполненная конфигурация блокирует запуск.
SOURCES = {
    "core": ("c527aef91bb4a379fdd01f3e903f5d198826ae514dfef49fedfddce658f8e4b9","f58baade2a2f8bb6023650281f221e143a37b97cb41b83f455004e43a7c3ba35",45,620903),
    "desktop": ("93edc864c6be3d96940a50a4fa978e580d1f2b0ddb957e8547dca2ffe75a5a49","3644a69a895cc3c5f200fbe07c038350e9721d230f2bd96f1c86018bcde9d7d9",208,2263520),
}
OLD_DESKTOP = ("da9ce6901baa0cdc00e3adb6e15137ec7f7fcc19300a8973a0c7ecdd07ae9374","8b254a0e658d35f0b024e7053e3eb1ef894136ca9c0f8ea8acb0d461a5ace3ed",205,2179744)
PREVIOUS_HIGHLIGHT_DESKTOP = ("a53bf4c7524f047bc9c91ed179da1a78584fe856dc52db22a291e69d2efa5098","d542fd7ec7260e548b2c3db95063d4c0b39e13d51dc3e89edcd16c84b77fa484",207,2233114)
INCOMPLETE=[]
HIGHLIGHT_COMPARISON_SCRIPT = "\"\"\"Независимая проверка реального окна на двух точных версиях, только синтетика.\"\"\"\nimport copy\nimport sys\nimport tempfile\nfrom pathlib import Path\nfrom unittest.mock import patch\nfrom PySide6.QtGui import QTextCursor\nfrom PySide6.QtWidgets import QApplication, QDialog, QListWidget, QPushButton, QPlainTextEdit, QMessageBox\nfrom pii_shield_windows import __version__\nfrom pii_shield_windows.engine import load_document\nfrom pii_shield_windows.manual_review import effective_analysis\nfrom pii_shield_windows.pdf_text import write_local_pdf\nfrom pii_shield_windows.portable import PortableStore\nfrom pii_shield_windows.ui import MainWindow\nfrom pii_shield_windows.delivery import prepare_masked\nimport pii_shield, pii_shield_windows\n\nVALUE = \"условная зона альфа\"\nSHORT = \"зона альфа\"\nKIND = \"paranoid:address-field\"\nYES = QMessageBox.StandardButton.Yes\nNO = QMessageBox.StandardButton.No\n\ndef need(ok, message):\n    if not ok:\n        raise AssertionError(message)\n\ndef main():\n    mode, src = sys.argv[1:]\n    need(mode in (\"old\", \"new\"), \"Неизвестный режим\")\n    need(__version__ == (\"0.20.013\" if mode == \"old\" else \"0.20.014\"), \"Неверная версия сравнения\")\n    for module in (pii_shield, pii_shield_windows):\n        need(Path(module.__file__).resolve().is_relative_to((Path(src)/\"src\").resolve()), \"Импорт вне точного снимка\")\n    app = QApplication.instance() or QApplication([])\n    scenarios = (\"single\",) if mode == \"old\" else (\"single\", \"repeat\", \"manual\")\n    for scenario in scenarios:\n        with tempfile.TemporaryDirectory(prefix=\"synthetic-highlight-\") as folder:\n            root = Path(folder)\n            pdf = root/\"sample.pdf\"\n            text = \"Описание: \"+VALUE\n            if scenario == \"repeat\":\n                text += \" / \"+VALUE\n            write_local_pdf([text+\"\\nПочта: sample@example.test\"], pdf)\n            store = PortableStore(root/\"state\", \"synthetic-password\")\n            w = MainWindow(store)\n            try:\n                w.create_project(\"Синтетическое испытание\")\n                w._source_input(load_document(pdf))\n                before = copy.deepcopy(store.current())\n                original, _ = effective_analysis(before)\n                need(original[\"masked\"].count(VALUE) == (2 if scenario == \"repeat\" else 1), \"Не воспроизведён открытый фрагмент\")\n                need(bool(original[\"entities\"]), \"Нет контрольного псевдонима\")\n                def findings(*args, **kwargs):\n                    masked = args[2]\n                    need(isinstance(masked, str), \"Неверный текст проверки\")\n                    if VALUE not in masked:\n                        return []\n                    start = masked.index(VALUE)\n                    return [dict(kind=KIND, value=VALUE, position=0, length=0,\n                                 replaceable=False, structural=False, unit_index=0,\n                                 navigation=[[start,start+len(VALUE)]], navigation_kind=\"literal\",\n                                 navigation_anchor=None, reason=\"Синтетическое замечание\")]\n                def unchanged():\n                    now = store.current()\n                    need(now.get(\"review_decisions\",[]) == before.get(\"review_decisions\",[]), \"Отказ изменил решения\")\n                    need(now[\"analysis\"] == before[\"analysis\"] and now[\"source\"] == before[\"source\"], \"Изменён исходный проект\")\n                def inspect(action):\n                    def opened(dialog):\n                        items = dialog.findChild(QListWidget,\"review_issues\")\n                        button = dialog.findChild(QPushButton,\"manual_mask\")\n                        manual = dialog.findChild(QPushButton,\"manual_selection\")\n                        area = dialog.findChild(QPlainTextEdit,\"masked_preview_text\")\n                        need(items is not None and button is not None and manual is not None and area is not None, \"Нет реального интерфейса\")\n                        need(items.count() == 1, \"Неверное количество замечаний\")\n                        items.setCurrentRow(0)\n                        if action == \"old\":\n                            need(not button.isEnabled(), \"Старый дефект не воспроизведён\")\n                            button.click()\n                            unchanged()\n                            return 0\n                        need(button.isEnabled(), \"Кнопка буквального фрагмента заблокирована\")\n                        if action == \"manual\":\n                            visible = area.toPlainText()\n                            start = visible.index(SHORT)\n                            cursor = area.textCursor()\n                            cursor.setPosition(start)\n                            cursor.setPosition(start+len(SHORT), QTextCursor.MoveMode.KeepAnchor)\n                            area.setTextCursor(cursor)\n                            need(manual.isEnabled(), \"Недоступен ручной маршрут\")\n                            with patch.object(QMessageBox,\"question\",return_value=YES) as confirm:\n                                manual.click()\n                                need(confirm.call_count == 1, \"Не подтверждены ручные границы\")\n                        elif action == \"decline\":\n                            with patch.object(QMessageBox,\"question\",return_value=NO) as confirm:\n                                button.click()\n                                need(confirm.call_count == 1, \"Нет подтверждения повторов\")\n                            unchanged()\n                        elif action == \"stale\":\n                            def stale(*args,**kwargs):\n                                area.setPlainText(area.toPlainText()+\" дополнительный текст\")\n                                return YES\n                            with patch.object(QMessageBox,\"question\",side_effect=stale) as confirm:\n                                button.click()\n                                need(confirm.call_count == 1, \"Не испытаны устаревшие координаты\")\n                            unchanged()\n                        else:\n                            with patch.object(QMessageBox,\"question\",return_value=YES) as confirm:\n                                button.click()\n                                need(confirm.call_count == (1 if scenario == \"repeat\" else 0), \"Неверное подтверждение повторов\")\n                        return 0\n                    return opened\n                def preview(action, expect_error=False):\n                    with patch.object(QDialog,\"exec\",inspect(action)), patch.object(w,\"_error\") as error:\n                        w.preview_masked()\n                        need(error.called == expect_error, \"Неожиданный результат обработки ошибки\")\n                with patch(\"pii_shield_windows.manual_review.inspect_project_mask\",side_effect=findings):\n                    if mode == \"old\":\n                        preview(\"old\")\n                        print(\"OLD_HIGHLIGHT_BUTTON_DEFECT_REPRODUCED\",flush=True)\n                        continue\n                    if scenario == \"repeat\":\n                        preview(\"decline\")\n                        preview(\"stale\",True)\n                        print(\"HIGHLIGHT_REPEAT_REFUSAL_AND_STALE_PASS\",flush=True)\n                    preview(\"manual\" if scenario == \"manual\" else \"accept\")\n                    current = store.current()\n                    chosen = SHORT if scenario == \"manual\" else VALUE\n                    effective, _ = effective_analysis(current)\n                    need(chosen not in effective[\"masked\"], \"Открытый фрагмент остался\")\n                    if scenario == \"manual\":\n                        need(\"условная\" in effective[\"masked\"], \"Ручной выбор расширен\")\n                    need(current[\"review_decisions\"][-1] == {\"kind\":\"manual:selection\",\"value\":chosen,\"action\":\"mask\"}, \"Неверный маршрут решения\")\n                    need(current[\"analysis\"] == before[\"analysis\"] and current[\"source\"] == before[\"source\"], \"Изменены исходные соответствия\")\n                    restored = w.engine.restore(current[\"id\"],effective,effective[\"masked\"],mode=\"original\")\n                    need(restored[\"restored\"] == before[\"source\"][\"text\"], \"Неверное восстановление\")\n                    need(not prepare_masked(current,w.engine).external_allowed, \"Разрешена внешняя выдача\")\n                    need(w.undo_review_choice(), \"Не выполнена отмена\")\n                    need(effective_analysis(store.current())[0][\"masked\"] == original[\"masked\"], \"Отмена не восстановила текст\")\n                    print(\"HIGHLIGHT_GUI_SCENARIO_PASS\",scenario,flush=True)\n            finally:\n                w.close()\n    if mode == \"new\":\n        print(\"NEW_HIGHLIGHT_GUI_INDEPENDENT_PASS\",flush=True)\n\nif __name__ == \"__main__\":\n    main()\n"
CLEAN_DELIVERY_SCRIPT = "\"\"\"Сравнение реальной выдачи на двух точных версиях, только синтетика.\"\"\"\nimport sys\nimport hashlib\nimport tempfile\nfrom pathlib import Path\nfrom unittest.mock import patch\nimport fitz\nfrom PySide6.QtWidgets import QApplication, QDialog, QFileDialog, QMessageBox, QPushButton, QInputDialog\nfrom pii_shield_windows import __version__\nfrom pii_shield_windows.delivery import LOCAL_MASK, prepare_masked\nfrom pii_shield_windows.pdf_text import write_local_pdf\nfrom pii_shield_windows.portable import PortableStore\nfrom pii_shield_windows.token_restore import WARNING_MARKER\nfrom pii_shield_windows.ui import MainWindow\nEMAIL = \"sample@example.test\"\nBODY = \"Contact \" + EMAIL\ndef need(ok,msg):\n    if not ok: raise AssertionError(msg)\ndef norm(text):\n    return \" \".join(text.split())\ndef pages(path):\n    with fitz.open(path) as doc:\n        return [norm(p.get_text(\"text\")) for p in doc]\ndef save(w,pane,path):\n    questions=[];errors=[]\n    def question(parent,title,message,*args,**kwargs):\n        need(not path.exists(),\"Файл создан до подтверждения\")\n        questions.append((title,message))\n        return QMessageBox.StandardButton.Yes\n    def unexpected(*args,**kwargs):\n        raise AssertionError(\"Неожиданный диалог\")\n    with patch.object(QMessageBox,\"question\",side_effect=question), patch.object(QMessageBox,\"information\"), patch.object(QMessageBox,\"warning\",side_effect=unexpected), patch.object(QMessageBox,\"critical\",side_effect=unexpected), patch.object(QFileDialog,\"getSaveFileName\",return_value=(str(path),\"\")), patch.object(QInputDialog,\"getText\",return_value=(\"РИСК\",True)), patch.object(QDialog,\"exec\",side_effect=unexpected), patch.object(w,\"_error\",side_effect=errors.append):\n        need(pane.buttons[\"Сохранить\"].isEnabled(),\"Кнопка сохранения недоступна\")\n        pane.buttons[\"Сохранить\"].click()\n    need(not errors and path.is_file() and bool(questions),\"Не выполнено реальное сохранение: \"+repr(errors))\n    return questions\ndef main():\n    mode,source_root,fixture_path=sys.argv[1:]\n    fixture=Path(fixture_path)\n    need(mode in (\"old\",\"new\"),\"Неизвестный режим\")\n    need(__version__==(\"0.20.012\" if mode==\"old\" else \"0.20.014\"),\"Не совпала версия\")\n    import pii_shield, pii_shield_windows\n    src=(Path(source_root)/\"src\").resolve()\n    for module in (pii_shield,pii_shield_windows):\n        need(Path(module.__file__).resolve().is_relative_to(src),\"Импорт вне точного снимка\")\n    app=QApplication.instance() or QApplication([])\n    with tempfile.TemporaryDirectory(prefix=\"synthetic-delivery-\") as folder:\n        root=Path(folder)\n        store=PortableStore(root/\"vault\",\"synthetic-password\")\n        w=MainWindow(store)\n        try:\n            w.create_project(\"Synthetic PDF\")\n            if mode==\"old\":\n                need(not fixture.exists(),\"Синтетический образец уже существует\")\n                write_local_pdf([BODY],fixture)\n            need(fixture.is_file(),\"Нет единого синтетического PDF\")\n            original=root/\"source.pdf\";before=fixture.read_bytes();original.write_bytes(before)\n            print(\"CLEAN_DELIVERY_FIXTURE_SHA256\",hashlib.sha256(before).hexdigest(),flush=True)\n            need(pages(original)==[BODY],\"Некорректный исходный PDF\")\n            with patch.object(w,\"_error\",side_effect=AssertionError), patch.object(QMessageBox,\"question\",return_value=QMessageBox.StandardButton.Yes):\n                w.load_source_path(str(original))\n            p=store.current()\n            entities=p[\"analysis\"][\"entities\"]\n            need(len(entities)==1,\"Не найден единственный идентификатор\")\n            token=entities[0][\"token\"]\n            delivery=prepare_masked(p,w.engine)\n            need(delivery.warnings and not delivery.eligible,\"Не воспроизведено условие предупреждения\")\n            masked=root/\"masked.pdf\";q3=save(w,w.masked,masked)\n            mask_pages=pages(masked);mask_text=norm(\" \".join(mask_pages))\n            masked_body=BODY.replace(EMAIL,token)\n            need(token in mask_text and EMAIL not in mask_text,\"Неверное обезличивание\")\n            masked_bytes=masked.read_bytes()\n            if mode==\"old\":\n                need(len(mask_pages)>=2 and mask_text.startswith(masked_body+\" \"),\"Нет отдельной добавленной страницы\")\n                report=mask_text[len(masked_body):].strip()\n                need(bool(report) and norm(LOCAL_MASK) in report and WARNING_MARKER in report,\"Отчёт не найден в старом файле\")\n                need(any(norm(LOCAL_MASK) in norm(msg) for _,msg in q3),\"Нет локального предупреждения перед выдачей\")\n            else:\n                need(mask_pages==[masked_body],\"Служебное добавление или потеря текста секции 3\")\n                need(any(title==\"Отчёт перед сохранением\" and LOCAL_MASK in msg for title,msg in q3),\"Нет отдельного отчёта секции 3\")\n                need(LOCAL_MASK in w.masked.status.text(),\"Диагностика секции 3 потеряна\")\n            with patch.object(w,\"_error\",side_effect=AssertionError), patch.object(QMessageBox,\"question\",return_value=QMessageBox.StandardButton.Yes):\n                w.load_answer_path(str(masked))\n            need(store.current()[\"restoration\"][\"substitutions_ok\"],\"Подстановки не выполнены\")\n            restored=root/\"restored.pdf\";q5=save(w,w.restored,restored)\n            restored_pages=pages(restored);restored_text=norm(\" \".join(restored_pages))\n            need(EMAIL in restored_text and token not in restored_text,\"Неверное восстановление\")\n            need(original.read_bytes()==before and masked.read_bytes()==masked_bytes,\"Исходный файл изменён\")\n            if mode==\"old\":\n                need(restored_text==mask_text.replace(token,EMAIL),\"Прежний отчёт не перенесён в точности\")\n                need(report.replace(token,EMAIL) in restored_text and restored_text.count(WARNING_MARKER)==mask_text.count(WARNING_MARKER)>0,\"Не воспроизведено загрязнение обеих выдач\")\n                print(\"OLD_CLEAN_DELIVERY_DEFECT_REPRODUCED\", \"masked_pages\",len(mask_pages),\"restored_pages\",len(restored_pages),\"markers\",mask_text.count(WARNING_MARKER),restored_text.count(WARNING_MARKER),flush=True)\n            else:\n                need(restored_pages==[BODY],\"Служебное добавление или потеря текста секции 5\")\n                need(any(title==\"Отчёт перед сохранением\" and WARNING_MARKER in msg for title,msg in q5),\"Нет отдельного отчёта секции 5\")\n                need(LOCAL_MASK in w.masked.status.text() and WARNING_MARKER in w.restored.status.text(),\"Диагностика потеряна\")\n                w._refresh_all()\n                need(WARNING_MARKER in w.restored.status.text(),\"Диагностика потеряна после обновления\")\n                print(\"NEW_CLEAN_DELIVERY_ROUNDTRIP_PASS\", \"masked_pages\",len(mask_pages),\"restored_pages\",len(restored_pages),\"markers\",mask_text.count(WARNING_MARKER),restored_text.count(WARNING_MARKER),flush=True)\n        finally:\n            w.close()\nif __name__==\"__main__\":\n    main()\n"


def run(label, cmd, cwd, env, timeout=600, capture=True):
    print("START",label,flush=True)
    p=subprocess.run([str(x) for x in cmd],cwd=cwd,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=timeout)
    out=p.stdout.decode("utf-8",errors="replace")
    if capture or p.returncode:
        print(out[-12000:] if p.returncode else out[-4000:],flush=True)
    print("END",label,p.returncode,flush=True)
    need(p.returncode==0,"Ошибка этапа "+label)
    if (label.startswith("pytest:") and re.search(r"\b\d+ skipped\b",out)) or (label=="gui-ci" and re.search(r"\bskipped=\d+|\.\.\. skipped",out)):
        INCOMPLETE.append(label)
    return p.stdout

def git_env(root):
    env={k:v for k,v in os.environ.items() if k.upper() in {"SYSTEMROOT","WINDIR","COMSPEC","PATH","PATHEXT","SYSTEMDRIVE","NUMBER_OF_PROCESSORS","PROCESSOR_ARCHITECTURE","PROCESSOR_IDENTIFIER","OS","PROGRAMFILES","PROGRAMFILES(X86)","PROGRAMDATA","COMMONPROGRAMFILES","COMMONPROGRAMFILES(X86)"}}
    for name in ("home","tmp","appdata","localappdata","hooks"):
        (root/name).mkdir(exist_ok=True)
    env.update({"HOME":str(root/"home"),"USERPROFILE":str(root/"home"),"APPDATA":str(root/"appdata"),"LOCALAPPDATA":str(root/"localappdata"),"TEMP":str(root/"tmp"),"TMP":str(root/"tmp"),"GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":os.devnull,"GIT_TERMINAL_PROMPT":"0","GCM_INTERACTIVE":"Never","GIT_LFS_SKIP_SMUDGE":"1","PIP_CONFIG_FILE":os.devnull,"PYTHONUTF8":"1","PYTHONIOENCODING":"utf-8","QT_QPA_PLATFORM":"offscreen","PYTEST_DISABLE_PLUGIN_AUTOLOAD":"1"})
    return env

def clone(role, root, env, *, exact=None, label=None):
    sha,tree,count,size=exact if exact is not None else SOURCES[role]
    dest=root/(label or role)
    url="https://github.com/Herurg123/pii-shield-"+role+".git"
    git=["git","-c","credential.helper=","-c","core.autocrlf=false","-c","core.hooksPath="+str(root/"hooks"),"-c","protocol.file.allow=never"]
    dest.mkdir()
    def g(*args):
        return run("git:"+role,[*git,"-C",dest,*args],root,env,capture=False)
    g("init","--object-format=sha256")
    run("fetch:"+role,[*git,"-C",dest,"fetch","--depth","1",url,sha],root,env,timeout=180)
    need(g("rev-parse","FETCH_HEAD").decode("ascii").strip()==sha and g("rev-parse","FETCH_HEAD^{tree}").decode("ascii").strip()==tree and g("rev-parse","--show-object-format").decode("ascii").strip()=="sha256","Неверный снимок Git")
    g("checkout","--detach","FETCH_HEAD")
    need(g("rev-parse","HEAD").decode("ascii").strip()==sha,"Изменился checkout")
    entries=g("ls-files","--stage","-z").split(b"\0")
    total=0; seen=set()
    for entry in entries:
        if not entry:
            continue
        meta, rawpath=entry.split(b"\t",1)
        mode,oid,stage=meta.decode("ascii").split()
        path=rawpath.decode("utf-8")
        need(mode=="100644" and stage=="0" and HEX.fullmatch(oid) and path.casefold() not in seen and not any(x in (".","..",".git","") or ":" in x or "\\" in x for x in path.split("/")),"Недопустимый файл")
        seen.add(path.casefold())
        full=dest.joinpath(*path.split("/"))
        need(full.is_file() and not full.is_symlink() and full.resolve().is_relative_to(dest.resolve()),"Необычный тип файла")
        raw=full.read_bytes()
        total+=len(raw)
        digest=hashlib.sha256(b"blob "+str(len(raw)).encode("ascii")+b"\0"+raw).hexdigest()
        need(digest==oid,"Байты checkout отличаются от Git")
    need(len(seen)==count and total==size,"Неверный состав checkout")
    need(not g("status","--porcelain","--untracked-files=all").strip(),"Checkout не чист")
    print("SOURCE_BYTES_PASS",role,count,total,flush=True)
    return dest

def requirements_map(wheelhouse):
    result={}
    for row in ROWS:
        with zipfile.ZipFile(wheelhouse/row["filename"]) as z:
            metas=[x for x in z.infolist() if x.filename.count("/")==1 and x.filename.endswith(".dist-info/METADATA")]
            need(len(metas)==1,"Нет METADATA")
            msg=email.parser.BytesParser(policy=email.policy.default).parsebytes(small(z,metas[0]))
            result[row["name"]]={**row,"requires":[str(x) for x in msg.get_all("Requires-Dist",[])]}
    return result

def closure(mapping, roots):
    pending=[Requirement(x) for x in roots]; active={}; env=default_environment()
    while pending:
        req=pending.pop()
        if req.marker and not req.marker.evaluate({**env,"extra":""}):
            continue
        name=canonicalize_name(req.name)
        need(not req.url and name in mapping and req.specifier.contains(mapping[name]["version"],prereleases=True),"Зависимость не входит в lock")
        extras={canonicalize_name(x) for x in req.extras}|{""}
        prior=active.get(name,set()); new=extras-prior
        if not new:
            continue
        active[name]=prior|extras
        for line in mapping[name]["requires"]:
            dep=Requirement(line)
            if dep.marker is None or any(dep.marker.evaluate({**env,"extra":x}) for x in new):
                # Условие уже проверено для extras родительского пакета.
                dep.marker=None
                pending.append(dep)
    return sorted(active)

def env_install(label, root, wheelhouse, mapping, names, env):
    target=root/label
    run("venv:"+label,[sys.executable,"-m","venv",target],root,env)
    py=target/"Scripts"/"python.exe"
    req=root/(label+".txt")
    req.write_text("".join(f"{n}=={mapping[n]['version']} --hash=sha256:{mapping[n]['sha256']}\n" for n in names),encoding="ascii")
    run("install:"+label,[py,"-m","pip","--isolated","--disable-pip-version-check","--no-cache-dir","--no-input","install","--no-index","--find-links",wheelhouse,"--require-hashes","--no-deps","-r",req],root,env,timeout=900)
    run("pip-check:"+label,[py,"-m","pip","check"],root,env)
    raw=run("pip-list:"+label,[py,"-m","pip","list","--format=json"],root,env,capture=False)
    actual={canonicalize_name(x["name"]):x["version"] for x in json.loads(raw)}
    need(set(actual)-{"pip"}==set(names) and all(Version(actual[n])==Version(mapping[n]["version"]) for n in names),"Установленный состав не равен lock")
    print("INSTALLED_LOCK_PASS",label,len(names),flush=True)
    return py

def verify_core_wheel(src, wheel):
    with zipfile.ZipFile(wheel) as z:
        names=z.namelist()
        need(len(set(names))==len(names),"Дубли в wheel Core")
        need(all(not n.startswith("/") and not any(x in ("..",".","") for x in n.split("/")) for n in names),"Путь в wheel Core")
        records=[n for n in names if n.endswith(".dist-info/RECORD")]
        need(len(records)==1,"Нет RECORD")
        record=records[0]
        rows=list(csv.reader(io.StringIO(z.read(record).decode("utf-8"))))
        need(len(rows)==len(names) and {r[0] for r in rows}==set(names),"Неполный RECORD")
        for path,h,size in rows:
            if path==record:
                need(not h and not size,"Неверная запись RECORD")
                continue
            raw=z.read(path); digest=base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).decode("ascii").rstrip("=")
            need(h=="sha256="+digest and size==str(len(raw)),"Неверный RECORD")
        expected=[p.relative_to(src).as_posix() for p in (src/"pii_shield").glob("*.py")]+["mcp_server.py"]
        need(len(expected)==26 and all(p in names and z.read(p)==(src/p).read_bytes() for p in expected),"Не совпал код Core")
        for name in ("LICENSE","LICENSES/docs-masked-MIT.txt"):
            matches=[p for p in names if p.endswith(".dist-info/licenses/"+name)]
            need(len(matches)==1 and z.read(matches[0])==(src/name).read_bytes(),"Не совпала лицензия Core")
        print("CORE_WHEEL_PASS",len(names),len(expected),hashlib.sha256(wheel.read_bytes()).hexdigest(),flush=True)

def verify_core_sdist(src, archive):
    with tarfile.open(archive,"r:gz") as t:
        members=t.getmembers(); seen={}
        for m in members:
            parts=m.name.split("/")
            need(len(parts)>0 and all(p not in ("",".","..") and ":" not in p and "\\" not in p for p in parts) and (m.isfile() or m.isdir()),"Недопустимый sdist")
            if m.isfile():
                name="/".join(parts[1:])
                need(name and name not in seen,"Дубли sdist")
                seen[name]=m
        expected=[p.relative_to(src).as_posix() for p in (src/"pii_shield").glob("*.py")]+["mcp_server.py","pyproject.toml","README.md","LICENSE","LICENSES/docs-masked-MIT.txt"]
        need(all(p in seen and t.extractfile(seen[p]).read()==(src/p).read_bytes() for p in expected),"Неполный исходный архив")
        print("CORE_SDIST_PASS",len(seen),len(expected),hashlib.sha256(archive.read_bytes()).hexdigest(),flush=True)

def core_tests(root,src,wheelhouse,mapping,env):
    meta=tomllib.loads((src/"pyproject.toml").read_text(encoding="utf-8"))
    need(meta["project"]["version"]=="0.1.0rc5","Версия Core")
    need(meta["build-system"]["requires"]==["setuptools>=84.2.1"],"Требование сборки Core")
    need("cryptography>=51.0.1" in meta["project"]["dependencies"] and meta["project"]["optional-dependencies"]["dev"]==["pytest>=9.2.0"],"Минимальные версии Core")
    build=closure(mapping,meta["build-system"]["requires"]+["wheel==0.48.0"])
    py=env_install("core-build",root,wheelhouse,mapping,build,env)
    out=root/"core-packages";out.mkdir()
    run("core-wheel",[py,"-c","from setuptools.build_meta import build_wheel; import sys; print(build_wheel(sys.argv[1]))",out],src,env)
    run("core-sdist",[py,"-c","from setuptools.build_meta import build_sdist; import sys; print(build_sdist(sys.argv[1]))",out],src,env)
    wheels=list(out.glob("*.whl")); sdists=list(out.glob("*.tar.gz"))
    need(len(wheels)==1 and len(sdists)==1,"Неоднозначный результат Core")
    verify_core_wheel(src,wheels[0]);verify_core_sdist(src,sdists[0])
    with zipfile.ZipFile(wheels[0]) as z:
        paths=[x for x in z.namelist() if x.endswith(".dist-info/METADATA")]
        need(len(paths)==1,"Нет метаданных Core")
        msg=email.parser.BytesParser(policy=email.policy.default).parsebytes(z.read(paths[0]))
        reqs=[Requirement(x) for x in msg.get_all("Requires-Dist",[])]
        crypt=[x for x in reqs if canonicalize_name(x.name)=="cryptography"]
        dev=[x for x in reqs if canonicalize_name(x.name)=="pytest"]
        need(len(crypt)==1 and str(crypt[0].specifier)==">=51.0.1" and crypt[0].marker is None and len(dev)==1 and str(dev[0].specifier)==">=9.2.0","Метаданные wheel не соответствуют новым минимальным версиям")
        print("CORE_METADATA_PASS",flush=True)
    names=closure(mapping,meta["project"]["dependencies"]+["pytest==9.2.0"])
    py=env_install("core-test",root,wheelhouse,mapping,names,env)
    run("install:core-wheel",[py,"-m","pip","--isolated","--disable-pip-version-check","install","--no-index","--no-deps",wheels[0]],root,env)
    run("pip-check:core-wheel",[py,"-m","pip","check"],root,env)
    run("core-import",[py,"-I","-c","import pathlib,sys,pii_shield; p=pathlib.Path(pii_shield.__file__).resolve(); assert p.is_relative_to(pathlib.Path(sys.prefix).resolve()); assert pii_shield.__version__=='0.1.0rc5'; print(pii_shield.__version__)"],root,env)
    for args in (["--version"],["formats"],["selftest"]):
        run("cli:"+args[0],[py,"-m","pii_shield.cli",*args],root,env)
    run("pytest:core-html",[py,"-m","pytest","-q","-rs",src/"tests/test_prerelease_html_cli.py"],root,env)
    core_result=run("pytest:core-all",[py,"-m","pytest","-q","-rs",src/"tests"],root,env,timeout=1200).decode("utf-8",errors="replace")
    need(re.search(r"\b434 passed\b",core_result) is not None and not re.search(r"\b\d+ (?:skipped|xfailed|xpassed)\b",core_result),"Изменилось количество регрессий Core")
    print("CORE_PROFILE_COMPLETED",flush=True)

def check_public_gui_labels(src):
    # Проверяем литералы пользовательских модулей, не переписывая исходники.
    import ast
    for name in ("ui.py","about.py","section_help.py"):
        path=src/"src/pii_shield_windows"/name
        tree=ast.parse(path.read_text(encoding="utf-8"),filename=name)
        for node in ast.walk(tree):
            if isinstance(node,ast.Constant) and isinstance(node.value,str):
                if re.search(r"\bStage\s*\d+[a-z]*\b|\bНаш движок\b",node.value,re.IGNORECASE):
                    raise ValueError("Внутреннее обозначение этапа в GUI: "+name+":"+str(node.lineno))
    print("PUBLIC_GUI_LABELS_PASS",flush=True)

def delivery_comparison(root, src, py, env, mode):
    script=root/"clean-delivery-comparison.py"
    if script.exists():
        need(script.read_text(encoding="utf-8")==CLEAN_DELIVERY_SCRIPT,"Изменился сравнительный тест")
    else:
        script.write_text(CLEAN_DELIVERY_SCRIPT,encoding="utf-8")
    result=run("clean-delivery:"+mode,[py,"-I",script,mode,src,root/"clean-delivery-fixture.pdf"],src,env,timeout=240).decode("utf-8",errors="replace")
    marker="OLD_CLEAN_DELIVERY_DEFECT_REPRODUCED" if mode=="old" else "NEW_CLEAN_DELIVERY_ROUNDTRIP_PASS"
    need(re.search(r"(?m)^"+marker+r" ",result) is not None,"Нет доказательства сравнительного испытания")

def previous_delivery_test(root,wheelhouse,mapping,env):
    src=clone("desktop",root,env,exact=OLD_DESKTOP,label="desktop-old")
    meta=tomllib.loads((src/"pyproject.toml").read_text(encoding="utf-8"))
    need(meta["project"]["version"]=="0.20.012","Неверная прежняя версия")
    names=closure(mapping,meta["project"]["dependencies"]+meta["build-system"]["requires"]+["pyinstaller==6.22.3","pytest==9.2.0"])
    need(set(names)==set(mapping),"Неполный прежний lock")
    py=env_install("desktop-old-test",root,wheelhouse,mapping,names,env)
    run("install:desktop-old",[py,"-m","pip","--isolated","--disable-pip-version-check","install","--no-index","--no-deps","--no-build-isolation","-e","."],src,env)
    run("pip-check:desktop-old",[py,"-m","pip","check"],src,env)
    delivery_comparison(root,src,py,env,"old")

def highlight_comparison(root,src,py,env,mode):
    script=root/"highlight-comparison.py"
    if script.exists():
        need(script.read_text(encoding="utf-8")==HIGHLIGHT_COMPARISON_SCRIPT,"Изменился сравнительный тест подсветки")
    else:
        script.write_text(HIGHLIGHT_COMPARISON_SCRIPT,encoding="utf-8")
    result=run("highlight-comparison:"+mode,[py,"-I",script,mode,src],src,env,timeout=300).decode("utf-8",errors="replace")
    if mode=="old":
        markers=("OLD_HIGHLIGHT_BUTTON_DEFECT_REPRODUCED",)
    else:
        markers=("HIGHLIGHT_REPEAT_REFUSAL_AND_STALE_PASS","HIGHLIGHT_GUI_SCENARIO_PASS single","HIGHLIGHT_GUI_SCENARIO_PASS repeat","HIGHLIGHT_GUI_SCENARIO_PASS manual","NEW_HIGHLIGHT_GUI_INDEPENDENT_PASS")
    need(all(re.search(r"(?m)^"+re.escape(marker)+r"\s*$",result) for marker in markers),"Нет доказательств сравнения подсветки")

def previous_highlight_test(root,wheelhouse,mapping,env):
    src=clone("desktop",root,env,exact=PREVIOUS_HIGHLIGHT_DESKTOP,label="desktop-highlight-old")
    meta=tomllib.loads((src/"pyproject.toml").read_text(encoding="utf-8"))
    need(meta["project"]["version"]=="0.20.013","Неверная прежняя версия подсветки")
    names=closure(mapping,meta["project"]["dependencies"]+meta["build-system"]["requires"]+["pyinstaller==6.22.3","pytest==9.2.0"])
    need(set(names)==set(mapping),"Неполный прежний lock")
    py=env_install("desktop-highlight-old-test",root,wheelhouse,mapping,names,env)
    run("install:desktop-highlight-old",[py,"-m","pip","--isolated","--disable-pip-version-check","install","--no-index","--no-deps","--no-build-isolation","-e","."],src,env)
    run("pip-check:desktop-highlight-old",[py,"-m","pip","check"],src,env)
    highlight_comparison(root,src,py,env,"old")

def desktop_tests(root,src,wheelhouse,mapping,env):
    meta=tomllib.loads((src/"pyproject.toml").read_text(encoding="utf-8"))
    need(meta["project"]["version"]=="0.20.014","Версия Desktop")
    allnames=closure(mapping,meta["project"]["dependencies"]+meta["build-system"]["requires"]+["pyinstaller==6.22.3","pytest==9.2.0"])
    need(set(allnames)==set(mapping),"Desktop lock не полон")
    py=env_install("desktop-test",root,wheelhouse,mapping,allnames,env)
    run("install:desktop-source",[py,"-m","pip","--isolated","--disable-pip-version-check","install","--no-index","--no-deps","--no-build-isolation","-e","."],src,env)
    run("pip-check:desktop",[py,"-m","pip","check"],src,env)
    run("desktop-isolated-import",[py,"-I","-c","import pathlib,pii_shield,pii_shield_windows; from pii_shield_windows.ui import MainWindow; root=(pathlib.Path.cwd()/'src').resolve(); assert pathlib.Path(pii_shield.__file__).resolve().is_relative_to(root); assert pathlib.Path(pii_shield_windows.__file__).resolve().is_relative_to(root); print('ISOLATED_IMPORT_AND_GUI_PASS')"],src,env)
    manifest=json.loads((src/"docs/ENGINE_SNAPSHOT.json").read_text(encoding="utf-8"))
    need(manifest["public_core_commit"]==SOURCES["core"][0],"Несовпадение точной привязки Core")
    for path in ("scripts/check_tracked_safety.py","scripts/verify_engine_snapshot.py","tests/engine28/samples/make_samples.py"):
        run("desktop:"+path,[py,path],src,env)
    regression=json.loads((src/"docs/ENGINE_SNAPSHOT.json").read_text(encoding="utf-8"))["regression"]
    tests=[v for k,v in regression.items() if not re.search(r"(_git_blob_sha|_sha256|_bytes)$",k) and isinstance(v,str) and re.search(r"(^|/)test_.*\.py$",v)]
    need(len(tests)==16 and len(set(tests))==16,"Неполный список регрессий")
    for path in tests:
        run("pytest:"+path,[py,"-m","pytest","-q","-rs",path],src,env,timeout=600)
    run("pytest:desktop-base",[py,"-m","pytest","-q","-rs","tests/test_core.py","tests/test_gui.py","tests/test_source_preview_identity.py"],src,env)
    run("pytest:desktop-scripts",[py,"-m","pytest","-q","-rs","scripts/test_check_tracked_safety.py","scripts/test_release_payload_gate.py"],src,env)
    delivery_comparison(root,src,py,env,"new")
    clean=run("clean-delivery-six",[py,"-m","unittest","discover","-s","tests","-p","test_v20_013_clean_delivery.py","-v"],src,env,timeout=600).decode("utf-8",errors="replace")
    need(re.search(r"(?m)^Ran 6 tests? in ",clean) is not None and re.search(r"(?m)^OK\s*$",clean) is not None and not re.search(r"skipped|expected failure|unexpected success",clean),"Не все шесть сквозных GUI-тестов прошли")
    print("CLEAN_DELIVERY_SIX_METHODS_PASS",flush=True)
    highlight_comparison(root,src,py,env,"new")
    highlight=run("highlight-three",[py,"-m","unittest","discover","-s","tests","-p","test_v20_014_highlight_review.py","-v"],src,env,timeout=600).decode("utf-8",errors="replace")
    need(re.search(r"(?m)^Ran 3 tests? in ",highlight) is not None and re.search(r"(?m)^OK\s*$",highlight) is not None and not re.search(r"skipped|expected failure|unexpected success",highlight),"Не все три новых теста подсветки прошли")
    print("HIGHLIGHT_THREE_METHODS_PASS",flush=True)
    gui_result=run("gui-ci",[py,"-u","scripts/run_gui_ci.py"],src,env,timeout=1200).decode("utf-8",errors="replace")
    need(re.search(r"(?m)^Ran 419 tests? in ",gui_result) is not None,"Изменилось количество GUI-регрессий")
    need(re.search(r"(?m)^OK\s*$",gui_result) is not None,"GUI не подтвердил полный успех без пропусков")
    print("DESKTOP_PROFILE_COMPLETED",flush=True)


def inventory_payload(payload, toc_path, name):
    """Сверка состава COLLECT и фактических байтов, без допуска дистрибуции."""
    import ast, stat, unicodedata
    from pathlib import PureWindowsPath
    def key(rel):
        parts=rel.split('/')
        need(len(rel)<=1024 and all(p and p not in ('.','..') and p==p.rstrip(' .') and not PureWindowsPath(p).is_reserved() and not any(c in '\\:<>"|?*' or unicodedata.category(c).startswith('C') for c in p) for p in parts), 'Недопустимый путь')
        need(not any(p.casefold() in {'state.pii','state.previous.pii','pii-shield-data','.git','.venv'} for p in parts), 'Закрытый объект')
        return unicodedata.normalize('NFC',rel).casefold()
    def digest(path):
        with path.open('rb') as f:
            return hashlib.file_digest(f,'sha256').hexdigest()
    need(toc_path.is_file() and 0<toc_path.stat().st_size<=16*1024**2,'Нет допустимого COLLECT TOC')
    raw=ast.literal_eval(toc_path.read_text(encoding='utf-8'))
    need(isinstance(raw,tuple) and len(raw)==1 and isinstance(raw[0],list) and 0<len(raw[0])<=20000,'Неверный формат COLLECT TOC')
    expected={}
    for row in raw[0]:
        need(isinstance(row,tuple) and len(row)==3 and all(isinstance(x,str) for x in row),'Неверная запись TOC')
        dest,source,kind=row
        need(kind in {'DATA','BINARY','EXTENSION','EXECUTABLE','PKG','ZIPFILE'},'Неожиданный тип TOC: '+kind)
        rel=dest.replace('\\','/')
        rel=rel if kind in {'EXECUTABLE','PKG'} else '_internal/'+rel
        k=key(rel);need(k not in expected,'Дубли TOC: '+rel)
        expected[k]=(rel,Path(source),kind)
    errors=[];records=[];seen=set();actual=set();total=0
    def fail(rel,reason):
        errors.append({'path':rel,'reason':reason})
    for path in sorted(payload.rglob('*')):
        rel=path.relative_to(payload).as_posix()
        try:
            k=key(rel);need(k not in seen,'Коллизия пути');seen.add(k)
            s=path.lstat()
            need(not path.is_symlink() and not (getattr(s,'st_file_attributes',0)&getattr(stat,'FILE_ATTRIBUTE_REPARSE_POINT',0x400)),'Ссылка/reparse point')
            if stat.S_ISDIR(s.st_mode):
                continue
            actual.add(k)
            need(stat.S_ISREG(s.st_mode),'Не обычный файл, mode='+oct(s.st_mode))
            need(0<=s.st_size<=512*1024**2,'Недопустимый размер: '+str(s.st_size))
            need(k in expected,'Нет записи COLLECT')
            expected_rel,source,kind=expected[k]
            need(rel==expected_rel,'Расхождение написания пути COLLECT')
            native=path.suffix.lower() in {'.exe','.dll','.pyd'} or kind in {'BINARY','EXTENSION','EXECUTABLE'}
            need(source.is_file(),'Отсутствует источник COLLECT')
            source_size=source.stat().st_size
            if s.st_size==0:
                need(not native and kind=='DATA' and source_size==0,'Пустой объект без подтверждённого пустого DATA-источника')
            sha=digest(path)
            if kind=='DATA':
                need(source_size==s.st_size and digest(source)==sha,'DATA не совпадает с источником')
            total+=s.st_size
            records.append({'path':rel,'bytes':s.st_size,'sha256':sha,'native':native,'toc_type':kind,'empty_data_verified':s.st_size==0})
        except (ValueError,OSError) as exc:
            # Не выводить абсолютные пути источников или содержимое файлов.
            fail(rel,str(exc) if isinstance(exc,ValueError) else 'Ошибка чтения: '+type(exc).__name__)
    for k in sorted(set(expected)-actual):
        fail(expected[k][0],'Объект COLLECT отсутствует')
    for error in errors:
        print('B4_INVENTORY_ERROR',json.dumps(error,ensure_ascii=True,sort_keys=True),flush=True)
    need(not errors,'Ошибки сверки COLLECT: '+str(len(errors)))
    need(0<len(records)<=20000 and total<=2*1024**3,'Неожиданный объём')
    need(sum(x['path']==name+'.exe' and x['native'] and x['bytes']>0 for x in records)==1,'Нет корневого EXE')
    return records,total

def inventory_selftest():
    with tempfile.TemporaryDirectory(prefix='b4-inventory-test-') as tmp:
        root=Path(tmp); payload=root/'dist';payload.mkdir(); internal=payload/'_internal';internal.mkdir()
        exe=payload/'Demo.exe';exe.write_bytes(b'PE synthetic')
        source=root/'source';source.write_bytes(b''); data=internal/'empty.txt';data.write_bytes(b'')
        toc=root/'COLLECT-00.toc';base=[('Demo.exe',str(exe),'EXECUTABLE'),('empty.txt',str(source),'DATA')]
        def write(rows): toc.write_text(repr((rows,)),encoding='utf-8')
        write(base);records,total=inventory_payload(payload,toc,'Demo')
        need(len(records)==2 and any(x['empty_data_verified'] for x in records),'Пустой DATA должен быть подтверждён')
        def reject(label):
            try: inventory_payload(payload,toc,'Demo')
            except ValueError: print('B4_NEGATIVE_TEST_PASS',label,flush=True)
            else: raise ValueError('Не отклонён сценарий '+label)
        exe.write_bytes(b'');reject('empty-exe');exe.write_bytes(b'PE synthetic')
        source.write_bytes(b'x');reject('empty-mismatch');source.write_bytes(b'')
        data.write_bytes(b'x');reject('changed-data');data.write_bytes(b'')
        extra=internal/'extra.txt';extra.write_bytes(b'x');reject('unlisted-file');extra.unlink()
        data.unlink();reject('missing-file');data.write_bytes(b'')
        dll=internal/'empty.dll';dll.write_bytes(b'');write(base+[('empty.dll',str(source),'DATA')]);reject('empty-native-data');dll.unlink()
        write(base+[('empty.txt',str(source),'DATA')]);reject('duplicate-toc');write(base)
        write(base+[('../bad.txt',str(source),'DATA')]);reject('traversal');write(base)
        records,total=inventory_payload(payload,toc,'Demo');need(len(records)==2,'Не восстановлен тестовый состав')
    print('B4_INVENTORY_SELFTEST_PASS',flush=True)

NATIVE_SCRIPT = "import ast, hashlib, json, os, sys, zipfile\nfrom pathlib import Path, PurePosixPath\nimport pefile\n\ndef digest(p):\n    with p.open('rb') as f:\n        return hashlib.file_digest(f,'sha256').hexdigest()\ndef need(ok,msg):\n    if not ok: raise ValueError(msg)\ndef rel_to(p,root):\n    try: return p.resolve().relative_to(root.resolve()).as_posix()\n    except (ValueError,OSError): return None\ndef main():\n    data=json.loads(Path(sys.argv[1]).read_text(encoding='utf-8'))\n    payload=Path(data['payload']); toc=Path(data['toc'])\n    raw=ast.literal_eval(toc.read_text(encoding='utf-8'))\n    srcmap={}\n    for dest,source,kind in raw[0]:\n        p=dest.replace(chr(92),'/')\n        p=p if kind in {'EXECUTABLE','PKG'} else '_internal/'+p\n        need(p not in srcmap,'Duplicate native destination')\n        srcmap[p]=(Path(source),kind)\n    # Хеши оригинальных нативных членов всех проверенных wheel.\n    byhash={}\n    for w in data['wheels']:\n        f=Path(w['filename'])\n        need(digest(f)==w['sha256'],'Wheel changed')\n        with zipfile.ZipFile(f) as z:\n            for info in z.infolist():\n                if PurePosixPath(info.filename).suffix.casefold() not in {'.dll','.pyd','.exe'}: continue\n                need(0<info.file_size<=512*1024**2,'Invalid wheel native size')\n                with z.open(info) as member:\n                    sha=hashlib.file_digest(member,'sha256').hexdigest()\n                byhash.setdefault(sha,[]).append({'package':w['name'],'version':w['version'],'member':info.filename})\n    all_names={Path(r['path']).name.casefold() for r in data['records']}\n    removed={'qt6pdf.dll','qt6virtualkeyboard.dll','qpdf.dll','qtvirtualkeyboardplugin.dll'}\n    need(not all_names&removed,'Excluded native remains')\n    for r in data['records']:\n        p=payload/r['path']; source,kind=srcmap[r['path']]\n        need(digest(p)==r['sha256'],'Payload changed')\n        source_sha=digest(source)\n        rel=rel_to(source,Path(sys.prefix))\n        base=rel_to(source,Path(sys.base_prefix))\n        sysroot=rel_to(source,Path(os.environ['SystemRoot']))\n        if kind=='EXECUTABLE': origin='generated-pyinstaller-executable'\n        elif byhash.get(source_sha): origin='exact-wheel-native-source'\n        elif rel is not None: origin='build-environment-unmatched'\n        elif base is not None: origin='python-installation'\n        elif sysroot is not None: origin='windows-installation'\n        else: origin='unresolved'\n        # Категория и путь только внутри стандартных публичных установок runner.\n        location=None\n        for label,basepath in [('program-files',os.environ.get('PROGRAMFILES')),('program-files-x86',os.environ.get('PROGRAMFILES(X86)')),('runner-tools',os.environ.get('RUNNER_TOOL_CACHE')),('system-drive-tools',str(Path(os.environ.get('SYSTEMDRIVE','C:')+'/tools')))]:\n            if not basepath: continue\n            relative=rel_to(source,Path(basepath))\n            if relative is not None:\n                location={'root':label,'relative':relative};break\n        if origin=='unresolved':\n            print('NATIVE_UNRESOLVED_LOCATION '+json.dumps({'path':r['path'],'location':location,'source_sha256':source_sha},ensure_ascii=True,sort_keys=True),flush=True)\n        imports=set(); delays=set(); version=None\n        pe=pefile.PE(str(p),fast_load=True)\n        try:\n            need(pe.FILE_HEADER.Machine==0x8664,'Unexpected PE architecture: '+r['path'])\n            pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT'],pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT'],pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_RESOURCE']])\n            for entry in getattr(pe,'DIRECTORY_ENTRY_IMPORT',[]): imports.add(entry.dll.decode('ascii','strict').casefold())\n            for entry in getattr(pe,'DIRECTORY_ENTRY_DELAY_IMPORT',[]): delays.add(entry.dll.decode('ascii','strict').casefold())\n            need(not (imports|delays)&removed,'PE references removed module: '+r['path'])\n            vi=getattr(pe,'VS_FIXEDFILEINFO',None)\n            if vi:\n                v=vi[0]\n                version='.'.join(str(x) for x in [v.FileVersionMS>>16,v.FileVersionMS&65535,v.FileVersionLS>>16,v.FileVersionLS&65535])\n        finally:\n            pe.close()\n        print('NATIVE_RECORD '+json.dumps({'path':r['path'],'sha256':r['sha256'],'source_sha256':source_sha,'source_equals_payload':source_sha==r['sha256'],'origin':origin,'source_relative':rel if rel is not None else base if base is not None else sysroot,'wheel_matches':byhash.get(source_sha,[]),'file_version':version,'imports':sorted(imports),'delay_imports':sorted(delays),'not_in_payload':sorted((imports|delays)-all_names)},ensure_ascii=True,sort_keys=True),flush=True)\n    print('NATIVE_PE_X64_AND_EXCLUSION_CHECK_PASS',flush=True)\nif __name__=='__main__': main()\n"

def reduced_qt_build(root, src, py, name, env):
    """Исключение только четырёх конкретных объектов, после проверки списка."""
    import ast
    from pathlib import PureWindowsPath
    excluded={
        'pyside6/qt6qml.dll',
        'pyside6/qt6qmlmeta.dll',
        'pyside6/qt6qmlmodels.dll',
        'pyside6/qt6qmlworkerscript.dll',
        'pyside6/qt6quick.dll',
        'pyside6/qt6pdf.dll',
        'pyside6/qt6virtualkeyboard.dll',
        'pyside6/plugins/imageformats/qpdf.dll',
        'pyside6/plugins/platforminputcontexts/qtvirtualkeyboardplugin.dll',
    }
    # Не исключаем компоненты при явной зависимости приложения.
    for p in (src/'src').rglob('*.py'):
        raw=p.read_text(encoding='utf-8')
        if re.search(r'(?i)\b(?:QtPdf(?:Widgets)?|QtVirtualKeyboard|QtQml\w*|QtQuick\w*)\b',raw):
            raise ValueError('Найдена ссылка на исключаемый модуль: '+p.relative_to(src).as_posix())
    spec=root/'spec'/(name+'.spec')
    raw=spec.read_text(encoding='utf-8')
    marker='pyz = PYZ(a.pure)'
    need(raw.count(marker)==1,'Неподтверждённый формат PyInstaller spec')
    snippet = (
        'excluded = '+repr(sorted(excluded))+'\n'
        'def normalized_target(row):\n'
        '    return row[0].replace(chr(92), "/").casefold()\n'
        'removed = [row for row in a.binaries if normalized_target(row) in excluded]\n'
        'if len(removed) != len(excluded) or {normalized_target(row) for row in removed} != set(excluded):\n'
        '    raise ValueError("Unexpected Qt exclusion inventory")\n'
        'if any(normalized_target(row) in excluded for row in a.datas):\n'
        '    raise ValueError("Unexpected Qt data duplicate")\n'
        'a.binaries = [row for row in a.binaries if normalized_target(row) not in excluded]\n'
        'print("QT_OPTIONAL_TOC_REMOVED", sorted(normalized_target(row) for row in removed), flush=True)\n'
    )
    modified=raw.replace(marker,snippet+'\n'+marker)
    compile(modified,'reduced-spec','exec')
    # Сохраняем исходную директорию spec: относительные ресурсы не меняются.
    reduced=spec.with_name('reduced.spec')
    reduced.write_text(modified,encoding='utf-8')
    dist=root/'dist-reduced'
    run('pyinstaller-reduced',[py,'-m','PyInstaller','--noconfirm','--clean','--distpath',dist,'--workpath',root/'build-reduced',reduced],src,env,timeout=1800)
    payload=dist/name
    candidates=list((root/'build-reduced').glob('*/COLLECT-00.toc'))
    need(len(candidates)==1,'Неоднозначный COLLECT сокращённой сборки')
    for row in excluded:
        need(not (payload/'_internal'/Path(row)).exists(),'Исключённый модуль остался')
    return payload,candidates[0]

def native_audit(root, py, payload, toc_path, records, wheelhouse, mapping, names, env):
    """Фиксирует реальные PE импорты и сопоставление хешей, не выдаёт лицензионный допуск."""
    import ast
    # Встроенный скрипт запускается в уже проверенном build-окружении с pefile.
    script=root/'native-audit.py'
    script.write_text(NATIVE_SCRIPT,encoding='utf-8')
    input_file=root/'native-audit-input.json'
    input_file.write_text(json.dumps({'payload':str(payload),'toc':str(toc_path),'records':[x for x in records if x['native']],'wheels':[{'name':n,'version':mapping[n]['version'],'filename':str(wheelhouse/mapping[n]['filename']),'sha256':mapping[n]['sha256']} for n in names]},ensure_ascii=True),encoding='utf-8')
    out=run('native-audit',[py,'-I',script,input_file],root,env,timeout=600,capture=False)
    need(0<len(out)<=12*1024**2,'Неверный размер нативного отчёта')
    lines=out.decode('utf-8',errors='strict').splitlines()
    native=[json.loads(line[len('NATIVE_RECORD '):]) for line in lines if line.startswith('NATIVE_RECORD ')]
    # Сначала вывести доказательства, затем завершить проверку по строгим условиям.
    need(len(native)==len([x for x in records if x['native']]) and {x['path'] for x in native}=={x['path'] for x in records if x['native']},'Неполный нативный отчёт')
    for line in lines:
        print(line,flush=True)
    need(all(x["source_equals_payload"] for x in native),"Хеш нативного исходника не совпал")
    ssl_rows=[x for x in native if Path(x["path"]).name.casefold() in SSL_NAMES]
    need(ssl_rows and all(x["origin"]=="python-installation" and x["file_version"]=="3.5.10.0" for x in ssl_rows),"Не подтверждены версия и источник OpenSSL 3.5.10")
    print('B4_NATIVE_AUDIT_PASS_NOT_LICENSE_APPROVAL',len(native),flush=True)
    return native

EXPECTED_ARCHIVE = {"carchive":["struct","pyimod01_archive","pyimod02_importers","pyimod03_ctypes","pyimod04_pywin32","pyiboot01_bootstrap","pyi_rth_cryptography_openssl","pyi_rth_inspect","pyi_rth_multiprocessing","pyi_rth_pkgutil","pyi_rth_pyside6","launch_demo","PYZ.pyz"],"pyz":["PySide6","PySide6.support","PySide6.support.deprecated","__future__","_aix_support","_compat_pickle","_compression","_markupbase","_py_abc","_pydatetime","_pydecimal","_pyi_rth_utils","_pyi_rth_utils.qt","_strptime","_threading_local","argparse","ast","asyncio","asyncio.base_events","asyncio.base_futures","asyncio.base_subprocess","asyncio.base_tasks","asyncio.constants","asyncio.coroutines","asyncio.events","asyncio.exceptions","asyncio.format_helpers","asyncio.futures","asyncio.locks","asyncio.log","asyncio.mixins","asyncio.proactor_events","asyncio.protocols","asyncio.queues","asyncio.runners","asyncio.selector_events","asyncio.sslproto","asyncio.staggered","asyncio.streams","asyncio.subprocess","asyncio.taskgroups","asyncio.tasks","asyncio.threads","asyncio.timeouts","asyncio.transports","asyncio.trsock","asyncio.unix_events","asyncio.windows_events","asyncio.windows_utils","base64","bdb","bisect","bs4","bs4._deprecation","bs4._typing","bs4._warnings","bs4.builder","bs4.builder._html5lib","bs4.builder._htmlparser","bs4.builder._lxml","bs4.css","bs4.dammit","bs4.element","bs4.exceptions","bs4.filter","bs4.formatter","bz2","calendar","cgi","charset_normalizer","charset_normalizer.api","charset_normalizer.constant","charset_normalizer.legacy","charset_normalizer.models","charset_normalizer.utils","charset_normalizer.version","cmd","code","codeop","concurrent","concurrent.futures","concurrent.futures._base","concurrent.futures.process","concurrent.futures.thread","contextlib","contextvars","copy","cryptography","cryptography.__about__","cryptography.exceptions","cryptography.fernet","cryptography.hazmat","cryptography.hazmat._oid","cryptography.hazmat.backends","cryptography.hazmat.backends.openssl","cryptography.hazmat.backends.openssl.backend","cryptography.hazmat.bindings","cryptography.hazmat.bindings.openssl","cryptography.hazmat.bindings.openssl._conditional","cryptography.hazmat.bindings.openssl.binding","cryptography.hazmat.decrepit","cryptography.hazmat.decrepit.ciphers","cryptography.hazmat.decrepit.ciphers.algorithms","cryptography.hazmat.decrepit.ciphers.modes","cryptography.hazmat.primitives","cryptography.hazmat.primitives._asymmetric","cryptography.hazmat.primitives._cipheralgorithm","cryptography.hazmat.primitives._modes","cryptography.hazmat.primitives._serialization","cryptography.hazmat.primitives.asymmetric","cryptography.hazmat.primitives.asymmetric.ec","cryptography.hazmat.primitives.asymmetric.padding","cryptography.hazmat.primitives.asymmetric.rsa","cryptography.hazmat.primitives.asymmetric.utils","cryptography.hazmat.primitives.ciphers","cryptography.hazmat.primitives.ciphers.aead","cryptography.hazmat.primitives.ciphers.algorithms","cryptography.hazmat.primitives.ciphers.base","cryptography.hazmat.primitives.ciphers.modes","cryptography.hazmat.primitives.hashes","cryptography.hazmat.primitives.kdf","cryptography.hazmat.primitives.kdf.scrypt","cryptography.utils","csv","ctypes","ctypes._endian","dataclasses","datetime","decimal","difflib","dis","doctest","docx","docx.api","docx.blkcntnr","docx.comments","docx.dml","docx.dml.color","docx.document","docx.drawing","docx.enum","docx.enum.base","docx.enum.dml","docx.enum.section","docx.enum.shape","docx.enum.style","docx.enum.table","docx.enum.text","docx.exceptions","docx.image","docx.image.bmp","docx.image.constants","docx.image.exceptions","docx.image.gif","docx.image.helpers","docx.image.image","docx.image.jpeg","docx.image.png","docx.image.tiff","docx.opc","docx.opc.constants","docx.opc.coreprops","docx.opc.exceptions","docx.opc.oxml","docx.opc.package","docx.opc.packuri","docx.opc.part","docx.opc.parts","docx.opc.parts.coreprops","docx.opc.phys_pkg","docx.opc.pkgreader","docx.opc.pkgwriter","docx.opc.rel","docx.opc.shared","docx.opc.spec","docx.oxml","docx.oxml.comments","docx.oxml.coreprops","docx.oxml.document","docx.oxml.drawing","docx.oxml.exceptions","docx.oxml.ns","docx.oxml.numbering","docx.oxml.parser","docx.oxml.section","docx.oxml.settings","docx.oxml.shape","docx.oxml.shared","docx.oxml.simpletypes","docx.oxml.styles","docx.oxml.table","docx.oxml.text","docx.oxml.text.font","docx.oxml.text.hyperlink","docx.oxml.text.pagebreak","docx.oxml.text.paragraph","docx.oxml.text.parfmt","docx.oxml.text.run","docx.oxml.xmlchemy","docx.package","docx.parts","docx.parts.comments","docx.parts.document","docx.parts.hdrftr","docx.parts.image","docx.parts.numbering","docx.parts.settings","docx.parts.story","docx.parts.styles","docx.section","docx.settings","docx.shape","docx.shared","docx.styles","docx.styles.latent","docx.styles.style","docx.styles.styles","docx.table","docx.text","docx.text.font","docx.text.hyperlink","docx.text.pagebreak","docx.text.paragraph","docx.text.parfmt","docx.text.run","docx.text.tabstops","docx.types","email","email._encoded_words","email._header_value_parser","email._parseaddr","email._policybase","email.base64mime","email.charset","email.contentmanager","email.encoders","email.errors","email.feedparser","email.generator","email.header","email.headerregistry","email.iterators","email.message","email.parser","email.policy","email.quoprimime","email.utils","et_xmlfile","et_xmlfile.incremental_tree","et_xmlfile.xmlfile","fitz","fnmatch","fractions","ftplib","getopt","getpass","gettext","glob","gzip","hashlib","hmac","html","html.entities","html.parser","http","http.client","http.cookiejar","http.server","importlib","importlib._abc","importlib._bootstrap","importlib._bootstrap_external","importlib.abc","importlib.machinery","importlib.metadata","importlib.metadata._adapters","importlib.metadata._collections","importlib.metadata._functools","importlib.metadata._itertools","importlib.metadata._meta","importlib.metadata._text","importlib.readers","importlib.resources","importlib.resources._adapters","importlib.resources._common","importlib.resources._itertools","importlib.resources._legacy","importlib.resources.abc","importlib.resources.readers","importlib.util","inspect","ipaddress","json","json.decoder","json.encoder","json.scanner","logging","lxml","lxml.ElementInclude","lxml.cssselect","lxml.doctestcompare","lxml.html","lxml.html.ElementSoup","lxml.html._diffcommand","lxml.html._html5builder","lxml.html._setmixin","lxml.html.builder","lxml.html.clean","lxml.html.defs","lxml.html.formfill","lxml.html.html5parser","lxml.html.soupparser","lxml.html.usedoctest","lxml.includes","lxml.includes.extlibs","lxml.includes.libexslt","lxml.includes.libxml","lxml.includes.libxslt","lxml.isoschematron","lxml.pyclasslookup","lxml.usedoctest","lzma","markdownify","mimetypes","multiprocessing","multiprocessing.connection","multiprocessing.context","multiprocessing.dummy","multiprocessing.dummy.connection","multiprocessing.forkserver","multiprocessing.heap","multiprocessing.managers","multiprocessing.pool","multiprocessing.popen_fork","multiprocessing.popen_forkserver","multiprocessing.popen_spawn_posix","multiprocessing.popen_spawn_win32","multiprocessing.process","multiprocessing.queues","multiprocessing.reduction","multiprocessing.resource_sharer","multiprocessing.resource_tracker","multiprocessing.shared_memory","multiprocessing.sharedctypes","multiprocessing.spawn","multiprocessing.synchronize","multiprocessing.util","netrc","nturl2path","numbers","opcode","openpyxl","openpyxl._constants","openpyxl.cell","openpyxl.cell._writer","openpyxl.cell.cell","openpyxl.cell.read_only","openpyxl.cell.rich_text","openpyxl.cell.text","openpyxl.chart","openpyxl.chart._3d","openpyxl.chart._chart","openpyxl.chart.area_chart","openpyxl.chart.axis","openpyxl.chart.bar_chart","openpyxl.chart.bubble_chart","openpyxl.chart.chartspace","openpyxl.chart.data_source","openpyxl.chart.descriptors","openpyxl.chart.error_bar","openpyxl.chart.label","openpyxl.chart.layout","openpyxl.chart.legend","openpyxl.chart.line_chart","openpyxl.chart.marker","openpyxl.chart.picture","openpyxl.chart.pie_chart","openpyxl.chart.pivot","openpyxl.chart.plotarea","openpyxl.chart.print_settings","openpyxl.chart.radar_chart","openpyxl.chart.reader","openpyxl.chart.reference","openpyxl.chart.scatter_chart","openpyxl.chart.series","openpyxl.chart.series_factory","openpyxl.chart.shapes","openpyxl.chart.stock_chart","openpyxl.chart.surface_chart","openpyxl.chart.text","openpyxl.chart.title","openpyxl.chart.trendline","openpyxl.chart.updown_bars","openpyxl.chartsheet","openpyxl.chartsheet.chartsheet","openpyxl.chartsheet.custom","openpyxl.chartsheet.properties","openpyxl.chartsheet.protection","openpyxl.chartsheet.publish","openpyxl.chartsheet.relation","openpyxl.chartsheet.views","openpyxl.comments","openpyxl.comments.author","openpyxl.comments.comment_sheet","openpyxl.comments.comments","openpyxl.comments.shape_writer","openpyxl.compat","openpyxl.compat.numbers","openpyxl.compat.strings","openpyxl.descriptors","openpyxl.descriptors.base","openpyxl.descriptors.container","openpyxl.descriptors.excel","openpyxl.descriptors.namespace","openpyxl.descriptors.nested","openpyxl.descriptors.sequence","openpyxl.descriptors.serialisable","openpyxl.drawing","openpyxl.drawing.colors","openpyxl.drawing.connector","openpyxl.drawing.drawing","openpyxl.drawing.effect","openpyxl.drawing.fill","openpyxl.drawing.geometry","openpyxl.drawing.graphic","openpyxl.drawing.image","openpyxl.drawing.line","openpyxl.drawing.picture","openpyxl.drawing.properties","openpyxl.drawing.relation","openpyxl.drawing.spreadsheet_drawing","openpyxl.drawing.text","openpyxl.drawing.xdr","openpyxl.formatting","openpyxl.formatting.formatting","openpyxl.formatting.rule","openpyxl.formula","openpyxl.formula.tokenizer","openpyxl.formula.translate","openpyxl.packaging","openpyxl.packaging.core","openpyxl.packaging.custom","openpyxl.packaging.extended","openpyxl.packaging.manifest","openpyxl.packaging.relationship","openpyxl.packaging.workbook","openpyxl.pivot","openpyxl.pivot.cache","openpyxl.pivot.fields","openpyxl.pivot.record","openpyxl.pivot.table","openpyxl.reader","openpyxl.reader.drawings","openpyxl.reader.excel","openpyxl.reader.strings","openpyxl.reader.workbook","openpyxl.styles","openpyxl.styles.alignment","openpyxl.styles.borders","openpyxl.styles.builtins","openpyxl.styles.cell_style","openpyxl.styles.colors","openpyxl.styles.differential","openpyxl.styles.fills","openpyxl.styles.fonts","openpyxl.styles.named_styles","openpyxl.styles.numbers","openpyxl.styles.protection","openpyxl.styles.proxy","openpyxl.styles.styleable","openpyxl.styles.stylesheet","openpyxl.styles.table","openpyxl.utils","openpyxl.utils.bound_dictionary","openpyxl.utils.cell","openpyxl.utils.datetime","openpyxl.utils.escape","openpyxl.utils.exceptions","openpyxl.utils.formulas","openpyxl.utils.indexed_list","openpyxl.utils.protection","openpyxl.utils.units","openpyxl.workbook","openpyxl.workbook._writer","openpyxl.workbook.child","openpyxl.workbook.defined_name","openpyxl.workbook.external_link","openpyxl.workbook.external_link.external","openpyxl.workbook.external_reference","openpyxl.workbook.function_group","openpyxl.workbook.properties","openpyxl.workbook.protection","openpyxl.workbook.smart_tags","openpyxl.workbook.views","openpyxl.workbook.web","openpyxl.workbook.workbook","openpyxl.worksheet","openpyxl.worksheet._read_only","openpyxl.worksheet._reader","openpyxl.worksheet._write_only","openpyxl.worksheet._writer","openpyxl.worksheet.cell_range","openpyxl.worksheet.copier","openpyxl.worksheet.datavalidation","openpyxl.worksheet.dimensions","openpyxl.worksheet.drawing","openpyxl.worksheet.filters","openpyxl.worksheet.formula","openpyxl.worksheet.header_footer","openpyxl.worksheet.hyperlink","openpyxl.worksheet.merge","openpyxl.worksheet.page","openpyxl.worksheet.pagebreak","openpyxl.worksheet.print_settings","openpyxl.worksheet.properties","openpyxl.worksheet.protection","openpyxl.worksheet.related","openpyxl.worksheet.scenario","openpyxl.worksheet.table","openpyxl.worksheet.views","openpyxl.worksheet.worksheet","openpyxl.writer","openpyxl.writer.excel","openpyxl.writer.theme","openpyxl.xml","openpyxl.xml.constants","openpyxl.xml.functions","optparse","pathlib","pdb","pickle","pii_shield","pii_shield.detectors","pii_shield.dictionaries","pii_shield.documents","pii_shield.docx_comments","pii_shield.docx_fields","pii_shield.docx_hyperlinks","pii_shield.docx_metadata","pii_shield.docx_notes","pii_shield.docx_revisions","pii_shield.llm","pii_shield.masker","pii_shield.names_ru","pii_shield.pdf_annotations","pii_shield.pdf_bookmarks","pii_shield.pdf_embedded","pii_shield.pdf_links","pii_shield.pdf_metadata","pii_shield.pipeline","pii_shield.security_audit","pii_shield.tags","pii_shield.vault","pii_shield_windows","pii_shield_windows.__main__","pii_shield_windows.about","pii_shield_windows.adapter_identity","pii_shield_windows.app_icon","pii_shield_windows.archive_validation","pii_shield_windows.clipboard_save","pii_shield_windows.clipboard_views","pii_shield_windows.delivery","pii_shield_windows.dialog_sizing","pii_shield_windows.document_audit","pii_shield_windows.document_drafts","pii_shield_windows.docx_format","pii_shield_windows.docx_links","pii_shield_windows.docx_preview","pii_shield_windows.editable_answer","pii_shield_windows.engine","pii_shield_windows.entity_links","pii_shield_windows.entity_merge","pii_shield_windows.exact_edits","pii_shield_windows.export_guard","pii_shield_windows.floating_answer","pii_shield_windows.format_views","pii_shield_windows.formatted_export","pii_shield_windows.formatted_restore","pii_shield_windows.geometry_dialog","pii_shield_windows.geometry_review","pii_shield_windows.legacy_reports","pii_shield_windows.manual_review","pii_shield_windows.name_quality","pii_shield_windows.pdf_formatted","pii_shield_windows.pdf_grid_render","pii_shield_windows.pdf_layout","pii_shield_windows.pdf_text","pii_shield_windows.pdf_unicode","pii_shield_windows.person_review","pii_shield_windows.portable","pii_shield_windows.restoration_draft","pii_shield_windows.restoration_report","pii_shield_windows.review","pii_shield_windows.rich_clipboard","pii_shield_windows.roadmap","pii_shield_windows.section_help","pii_shield_windows.text_coordinates","pii_shield_windows.token_restore","pii_shield_windows.ui","pii_shield_windows.ui_style","pkgutil","platform","pprint","py_compile","pydoc","pydoc_data","pydoc_data.topics","pymupdf","pymupdf._apply_pages","pymupdf._build","pymupdf._table_headers","pymupdf._table_refine","pymupdf._table_spans","pymupdf._table_union","pymupdf._wxcolors","pymupdf.extra","pymupdf.mupdf","pymupdf.pymupdf","pymupdf.table","pymupdf.utils","queue","quopri","random","runpy","secrets","selectors","shiboken6","shlex","shutil","signal","six","socket","socketserver","soupsieve","soupsieve.__meta__","soupsieve.bidi","soupsieve.css_match","soupsieve.css_parser","soupsieve.css_types","soupsieve.pretty","soupsieve.util","ssl","statistics","string","stringprep","subprocess","sysconfig","tarfile","tempfile","textwrap","threading","token","tokenize","tracemalloc","tty","typing","typing_extensions","unittest","unittest._log","unittest.async_case","unittest.case","unittest.loader","unittest.main","unittest.mock","unittest.result","unittest.runner","unittest.signals","unittest.suite","unittest.util","urllib","urllib.error","urllib.parse","urllib.request","urllib.response","uuid","webbrowser","xml","xml.etree","xml.etree.ElementInclude","xml.etree.ElementPath","xml.etree.ElementTree","xml.etree.cElementTree","xml.parsers","xml.parsers.expat","xml.sax","xml.sax._exceptions","xml.sax.expatreader","xml.sax.handler","xml.sax.saxutils","xml.sax.xmlreader","xmlrpc","xmlrpc.client","zipfile","zipfile._path","zipfile._path.glob","zipimport"]}
FROZEN_SCRIPT = "import importlib.abc, importlib.util, json, marshal, re, sys, types, unittest\nfrom pathlib import Path, PureWindowsPath\nfrom PyInstaller.archive.readers import CArchiveReader\n\ndef need(ok,msg):\n    if not ok: raise ValueError(msg)\ndef is_app(name):\n    return name in {'pii_shield','pii_shield_windows'} or name.startswith(('pii_shield.','pii_shield_windows.'))\ndef normalize(code):\n    return code.replace(co_filename='<checked>',co_consts=tuple(normalize(x) if isinstance(x,types.CodeType) else x for x in code.co_consts))\ndef verify_filenames(code):\n    need(isinstance(code,types.CodeType),'Not a code object')\n    fn=code.co_filename\n    need(not PureWindowsPath(fn).drive and not fn.startswith(('/',chr(92))) and '..' not in fn.replace(chr(92),'/').split('/'),'Absolute or traversing code filename')\n    for x in code.co_consts:\n        if isinstance(x,types.CodeType): verify_filenames(x)\ndef check_compiled(code,source,label):\n    verify_filenames(code)\n    expected=compile(source.read_bytes(),'<checked>','exec',dont_inherit=True,optimize=0)\n    need(normalize(code)==normalize(expected),'Compiled source mismatch: '+label)\n\nclass FrozenApp(importlib.abc.MetaPathFinder,importlib.abc.Loader):\n    def __init__(self,archive,payload):\n        self.archive=archive;self.payload=payload;self.loaded=set()\n    def find_spec(self,fullname,path=None,target=None):\n        if not is_app(fullname): return None\n        need(fullname in self.archive.toc,'Application fallback prohibited: '+fullname)\n        package=self.archive.toc[fullname][0]==1\n        spec=importlib.util.spec_from_loader(fullname,self,is_package=package)\n        spec.origin=str(self.payload/'_internal'/Path(*fullname.split('.')))\n        return spec\n    def create_module(self,spec): return None\n    def exec_module(self,module):\n        n=module.__name__;module.__file__=module.__spec__.origin\n        self.loaded.add(n)\n        exec(self.archive.extract(n),module.__dict__)\n\ndef main():\n    src=Path(sys.argv[1]); exe=Path(sys.argv[2]); expected=json.loads(Path(sys.argv[3]).read_text(encoding='utf-8'))\n    c=CArchiveReader(str(exe))\n    need(set(c.toc)==set(expected['carchive']),'Unexpected CArchive entries')\n    need(c.options==['pyi-contents-directory _internal'],'Unexpected CArchive options')\n    pyz=c.open_embedded_archive('PYZ.pyz')\n    if set(pyz.toc)!=set(expected['pyz']): print('PYZ_DELTA',json.dumps({'added':sorted(set(pyz.toc)-set(expected['pyz'])),'removed':sorted(set(expected['pyz'])-set(pyz.toc))}),flush=True)\n    need(set(pyz.toc)==set(expected['pyz']),'Unexpected PYZ entries')\n    for name in sorted(c.toc):\n        if name=='PYZ.pyz': continue\n        need(c.toc[name][-1] in {'m','M','s'},'Unexpected CArchive type')\n        verify_filenames(marshal.loads(c.extract(name)))\n    check_compiled(marshal.loads(c.extract('launch_demo')),src/'scripts/launch_demo.py','launch_demo')\n    checked=0;ns=0\n    for name in sorted(pyz.toc):\n        code=pyz.extract(name)\n        if code is None:\n            need(pyz.toc[name][0]==3 and not is_app(name),'Unexpected namespace')\n            ns+=1;continue\n        verify_filenames(code)\n        if not is_app(name): continue\n        path=src/'src'/Path(*name.split('.'))\n        path=path/'__init__.py' if pyz.toc[name][0]==1 else path.with_suffix('.py')\n        need(path.is_file(),'Application source missing: '+name)\n        check_compiled(code,path,name);checked+=1\n    need(checked==69,'Application coverage mismatch')\n    print('FROZEN_CODE_SOURCE_PASS',checked,'entrypoint',1,'pyz',len(pyz.toc),'namespace',ns,flush=True)\n    # Отдельная проверка миграции по извлечённому коду самого EXE.\n    # Интерпретатор и сторонние библиотеки берутся из чистого build-окружения;\n    # это не интерактивная приёмка GUI и не выполнение EXE как процесса.\n    need(not any(is_app(n) for n in sys.modules),'Application already imported')\n    finder=FrozenApp(pyz,exe.parent);sys.meta_path.insert(0,finder)\n    path=src/'tests/test_v19_005_update.py'\n    spec=importlib.util.spec_from_file_location('synthetic_migration_test',path)\n    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)\n    suite=unittest.TestSuite([mod.SafeUpgrade('test_import_old_schema_into_fresh_installation'),mod.SafeUpgrade('test_recover_missing_primary_preserves_previous')])\n    result=unittest.TextTestRunner(verbosity=2).run(suite)\n    need(result.wasSuccessful() and result.testsRun==2 and not result.skipped,'Migration regression failed')\n    need({'pii_shield_windows.portable','pii_shield_windows.engine','pii_shield_windows.manual_review'}<=finder.loaded,'Frozen migration modules not loaded')\n    print('FROZEN_MIGRATION_CODE_PASS',result.testsRun,len(finder.loaded),flush=True)\n\nif __name__=='__main__': main()\n"

def frozen_content_audit(root, src, py, exe, env):
    script=root/'frozen-content-audit.py'
    script.write_text(FROZEN_SCRIPT,encoding='utf-8')
    expected=root/'expected-archive.json'
    expected.write_text(json.dumps(EXPECTED_ARCHIVE,ensure_ascii=True),encoding='utf-8')
    run('frozen-content-and-migration',[py,'-I',script,src,exe,expected],root,env,timeout=240)


SSL_NAMES={"libcrypto-3-x64.dll","libssl-3-x64.dll","libcrypto-3.dll","libssl-3.dll"}
def checked_ssl_source(source, record, base, original):
    """Допуск только байтов точного исходного архива, а не произвольного DLL с подходящим именем."""
    try: relative=source.resolve().relative_to(base.resolve()).as_posix()
    except (ValueError,OSError): return False
    expected=original.get(relative)
    return (expected is not None and Path(relative).name.casefold()==Path(record["path"]).name.casefold()
            and expected["sha256"]==record["sha256"] and expected["bytes"]==record["bytes"]
            and source.is_file() and source.stat().st_size==record["bytes"]
            and hashlib.sha256(source.read_bytes()).hexdigest()==expected["sha256"])

def ssl_source_selftest():
    with tempfile.TemporaryDirectory() as tmp:
        base=Path(tmp)/"python";base.mkdir();p=base/"libcrypto-3-x64.dll";p.write_bytes(b"synthetic")
        record={"path":"_internal/libcrypto-3-x64.dll","bytes":9,"sha256":hashlib.sha256(b"synthetic").hexdigest()}
        manifest={p.name:{"bytes":9,"sha256":record["sha256"]}}
        need(checked_ssl_source(p,record,base,manifest),"Ложный отказ доверенного файла")
        other=Path(tmp)/p.name;other.write_bytes(b"synthetic")
        need(not checked_ssl_source(other,record,base,manifest),"Принят внешний источник")
        need(not checked_ssl_source(p,record,base,{}),"Принят неизвестный источник")
        p.write_bytes(b"modified!")
        need(not checked_ssl_source(p,record,base,manifest),"Принята изменённая библиотека")
        need(not checked_ssl_source(p,dict(record,sha256="0"*64),base,manifest),"Принят неверный хеш")
    print("SSL_PROVENANCE_SELFTEST_PASS",5,flush=True)

def ssl_provenance(payload,toc_path,records):
    import ast
    base=Path(sys.base_prefix)
    original=json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    need(isinstance(original,dict) and original,"Нет исходного манифеста OpenSSL")
    rows={}
    for dest,source,kind in ast.literal_eval(toc_path.read_text(encoding="utf-8"))[0]:
        p=dest.replace(chr(92),"/")
        p=p if kind in {"EXECUTABLE","PKG"} else "_internal/"+p
        rows[p]=Path(source)
    chosen=[r for r in records if Path(r["path"]).name.casefold() in SSL_NAMES]
    need(chosen,"OpenSSL отсутствует в поставке")
    failed=[]
    for record in chosen:
        source=rows[record["path"]]
        ok=checked_ssl_source(source,record,base,original)
        relative=None
        for label,folder in [("python-archive",base),("program-files",os.environ.get("PROGRAMFILES")),("program-files-x86",os.environ.get("PROGRAMFILES(X86)")),("windows",os.environ.get("SYSTEMROOT"))]:
            if not folder: continue
            try:
                relative={"root":label,"path":source.resolve().relative_to(Path(folder).resolve()).as_posix()};break
            except (ValueError,OSError): pass
        print("SSL_SOURCE",json.dumps({"path":record["path"],"sha256":record["sha256"],"origin":relative,"verified":ok},ensure_ascii=True,sort_keys=True),flush=True)
        if not ok: failed.append(record["path"])
    need(not failed,"Неподтверждённые OpenSSL DLL: "+", ".join(failed))
    print("SSL_ARCHIVE_PROVENANCE_PASS",len(chosen),flush=True)

def b4_probe(root, src, wheelhouse, mapping, env):
    """Пробная сборка и инвентаризация, не выпуск и не лицензионный допуск."""
    import shutil
    import stat
    import unicodedata
    meta=tomllib.loads((src/"pyproject.toml").read_text(encoding="utf-8"))
    need(meta["project"]["version"]=="0.20.014","Неверная версия Desktop")
    names=closure(mapping,meta["project"]["dependencies"]+meta["build-system"]["requires"]+["pyinstaller==6.22.3"])
    need("pytest" not in names and "pyinstaller" in names,"Смешение профилей")
    py=env_install("desktop-build",root,wheelhouse,mapping,names,env)
    run("install:desktop-build-source",[py,"-m","pip","--isolated","--disable-pip-version-check","install","--no-index","--no-deps","--no-build-isolation","-e","."],src,env)
    run("pip-check:desktop-build",[py,"-m","pip","check"],src,env)
    run("build-isolated-import",[py,"-I","-c","import pathlib,pii_shield,pii_shield_windows; from pii_shield_windows.ui import MainWindow; root=(pathlib.Path.cwd()/'src').resolve(); assert pathlib.Path(pii_shield.__file__).resolve().is_relative_to(root); assert pathlib.Path(pii_shield_windows.__file__).resolve().is_relative_to(root)"],src,env)
    buildenv=dict(env)
    system=Path(env["SYSTEMROOT"])
    python_root=Path(sys.base_prefix)
    buildenv["PATH"]=os.pathsep.join(map(str,[py.parent,python_root,python_root/"DLLs",system/"System32",system]))
    buildenv["PYINSTALLER_CONFIG_DIR"]=str(root/"pyinstaller-config")
    name="PII-Shield-v0.20.014"
    ico=src/"src/pii_shield_windows/assets/pii_shield.ico"
    version=root/"windows-version.txt"
    dist=root/"dist"
    run("version-resource",[py,"scripts/windows_version_info.py","generate",version],src,buildenv)
    hidden=["fitz","docx","openpyxl","pii_shield.security_audit","pii_shield.docx_metadata","pii_shield.pdf_metadata","cryptography.hazmat.primitives.kdf.scrypt"]
    cmd=[py,"-m","PyInstaller","--noconfirm","--clean","--onedir","--windowed","--noupx","--name",name,"--version-file",version,"--icon",ico,"--add-data",str(ico.resolve())+":pii_shield_windows/assets","--distpath",dist,"--workpath",root/"build","--specpath",root/"spec"]
    for module in hidden:
        cmd.extend(["--hidden-import",module])
    cmd.append(src/"scripts/launch_demo.py")
    run("pyinstaller-onedir",cmd,src,buildenv,timeout=1800)
    full=dist/name
    full_records,full_total=inventory_payload(full,root/"build"/name/"COLLECT-00.toc",name)
    payload,toc_path=reduced_qt_build(root,src,py,name,buildenv)
    exe=payload/(name+".exe")
    need(exe.is_file() and (payload/"_internal").is_dir(),"Нет сокращённой автономной сборки")
    before_records,before_total=inventory_payload(payload,toc_path,name)
    ssl_provenance(payload,toc_path,before_records)
    native=native_audit(root,py,payload,toc_path,before_records,wheelhouse,mapping,names,buildenv)
    dropped=["qt6qml.dll","qt6qmlmeta.dll","qt6qmlmodels.dll","qt6qmlworkerscript.dll","qt6quick.dll"]
    need(not any(set(dropped)&set(x['imports']+x['delay_imports']) for x in native),'Остались PE-импорты QtDeclarative')
    print("B4_PRE_SELFTEST_INVENTORY_PASS",len(before_records),flush=True)
    removed={x["path"] for x in full_records}-{x["path"] for x in before_records}
    expected_removed={"_internal/PySide6/Qt6Qml.dll","_internal/PySide6/Qt6QmlMeta.dll","_internal/PySide6/Qt6QmlModels.dll","_internal/PySide6/Qt6QmlWorkerScript.dll","_internal/PySide6/Qt6Quick.dll","_internal/PySide6/Qt6Pdf.dll","_internal/PySide6/Qt6VirtualKeyboard.dll","_internal/PySide6/plugins/imageformats/qpdf.dll","_internal/PySide6/plugins/platforminputcontexts/qtvirtualkeyboardplugin.dll"}
    need(removed==expected_removed and {x["path"] for x in before_records}<={x["path"] for x in full_records},"Неожиданная дельта сокращённой поставки")
    print("B4_QT_OPTIONAL_REMOVED",json.dumps(sorted(removed)),full_total-before_total,flush=True)
    run("native-icon",[py,"scripts/verify_windows_icon.py",exe,ico],src,buildenv)
    run("native-version",[py,"scripts/windows_version_info.py","verify",exe],src,buildenv)
    # Отдельный рабочий каталог, чистые HOME/APPDATA, без проекта владельца.
    isolated=root/"exe-test"
    isolated.mkdir()
    exe_env=dict(buildenv);exe_env["PATH"]=os.pathsep.join(map(str,[system/"System32",system]))
    run("packaged-self-test",[exe,"--self-test"],isolated,exe_env,timeout=120,capture=False)
    windows_env=dict(exe_env);windows_env["QT_QPA_PLATFORM"]="windows"
    run("packaged-self-test-windows",[exe,"--self-test"],isolated,windows_env,timeout=180,capture=False)
    readme_pdf=root/"README.pdf"
    run("readme-pdf",[py,"scripts/build_readme_pdf.py","README.md",readme_pdf,"0.20.014"],src,buildenv)
    # Не добавляем в payload незакрытые лицензии или непроверенный SBOM.
    # Фиксируем каждый фактически собранный файл и его SHA-256.
    records,total=inventory_payload(payload,toc_path,name)
    need(records==before_records and total==before_total,"Самотестирование изменило поставку")
    print("B4_COLLECT_RECONCILED",len(records),total,flush=True)
    # Нативный аудит выполнен до запуска EXE; сверка выше подтверждает неизменность.
    # Отдельная проверка стандартной библиотеки Python в ZIP.
    basezip=payload/"_internal"/"base_library.zip"
    need(basezip.is_file(),"Нет base_library.zip")
    with zipfile.ZipFile(basezip) as z:
        entries=z.infolist()
        need(0<len(entries)<=20000 and sum(x.file_size for x in entries)<=512*1024**2,"Недопустимый размер base_library.zip")
        seen_zip=set()
        for x in entries:
            p=x.filename.rstrip("/")
            need(p and not p.startswith("/") and "\\" not in p and not any(part in ("",".","..") or ":" in part for part in p.split("/")) and p.casefold() not in seen_zip,"Недопустимый объект base_library.zip")
            seen_zip.add(p.casefold())
        need(z.testzip() is None,"Повреждён base_library.zip")
        for x in entries:
            print("B4_BASE_LIBRARY",json.dumps({"path":x.filename,"bytes":x.file_size,"sha256":hashlib.sha256(z.read(x)).hexdigest()},ensure_ascii=True,sort_keys=True),flush=True)
    print("B4_BASE_LIBRARY_PASS",len(entries),flush=True)
    # Список вложенных Python-модулей PyInstaller отдельно от внешнего дерева.
    viewer=py.parent/"pyi-archive_viewer.exe"
    need(viewer.is_file(),"Нет инспектора PyInstaller")
    listing=run("archive-inventory",[viewer,"-l","-r",exe],root,buildenv,timeout=180,capture=False)
    need(0<len(listing)<=8*1024**2,"Нет полного списка вложенных объектов")
    need(not re.search(r"(?i)PySide6\.(?:QtPdf(?:Widgets)?|QtVirtualKeyboard|QtQml\w*|QtQuick\w*)",listing.decode("utf-8",errors="strict")),"Вложенный Python-модуль с исключённой Qt-зависимостью")
    print("B4_ARCHIVE_LIST_BEGIN",flush=True)
    print(listing.decode("utf-8",errors="strict"),flush=True)
    print("B4_ARCHIVE_LIST_END",flush=True)
    frozen_content_audit(root,src,py,exe,buildenv)
    need(inventory_payload(payload,toc_path,name)==(records,total),"Проверка содержимого изменила поставку")
    for record in records:
        print("B4_FILE",json.dumps(record,ensure_ascii=True,sort_keys=True),flush=True)
    for n in names:
        evidence=inspect(mapping[n],wheelhouse/mapping[n]["filename"])
        print("B4_WHEEL_LICENSE",json.dumps(evidence,ensure_ascii=True,sort_keys=True),flush=True)
    print("B4_BUILD_PROBE",json.dumps({"files":len(records),"bytes":total,"native":sum(x["native"] for x in records),"exe_sha256":next(x["sha256"] for x in records if x["path"]==name+".exe"),"readme_pdf_sha256":hashlib.sha256(readme_pdf.read_bytes()).hexdigest(),"core":SOURCES["core"][0],"desktop":SOURCES["desktop"][0],"build_wheels":names},sort_keys=True),flush=True)

    # Проверка заменяемости Qt на отдельной копии. Оригинальный комплект не меняется.
    replace_test=root/"qt-replacement-test"
    shutil.copytree(payload,replace_test)
    dll=replace_test/"_internal"/"PySide6"/"Qt6Core.dll"
    original=dll.read_bytes()
    with dll.open("ab") as f: f.write(b"PII-Shield-LGPL-replacement-probe")
    need(hashlib.sha256(dll.read_bytes()).digest()!=hashlib.sha256(original).digest(),"Тестовая DLL не изменилась")
    run("qt-replacement-same-abi",[replace_test/(name+".exe"),"--self-test"],isolated,windows_env,timeout=180,capture=False)
    shutil.rmtree(replace_test)
    print("QT_REPLACEMENT_SAME_ABI_PASS_NOT_FULL_LGPL_APPROVAL",flush=True)
    # Берём упаковщик и данные из точного публичного коммита.
    bundle=root/"package-inputs";bundle.mkdir()
    git=["git","-c","credential.helper=","-c","core.autocrlf=false","-c","core.hooksPath="+str(root/"hooks"),"-c","protocol.file.allow=never"]
    repo=root/"package-git";repo.mkdir()
    run("package-git-init",[*git,"init","--object-format=sha256",repo],root,env)
    commit=os.environ["GITHUB_SHA"]
    need(re.fullmatch(r"[0-9a-f]{64}",commit) is not None,"Неверный SHA упаковщика")
    run("package-git-fetch",[*git,"-C",repo,"fetch","--depth","1","https://github.com/Herurg123/pii-shield-releases.git",commit],root,env,timeout=180)
    need(run("package-git-commit",[*git,"-C",repo,"rev-parse","FETCH_HEAD"],root,env,capture=False).decode("ascii").strip()==commit,"Неверный снимок упаковщика")
    for filename in ("build_candidate_bootstrap.py","validate_release_plan.py","package_candidate.py","evidence.json","source-inputs.json","source-audit-result.json","candidate-README.md","candidate-BUILD.md","candidate-UPDATE_WINDOWS.txt","candidate-THIRD_PARTY_NOTICES.md","collect_source_catalog.py","native-source-inputs.json","source-catalog-result.json","build_component_inventory.py","prepare_licensing.py","build_candidate_runtime.py","plan.json","native-provenance-result.json","verify_candidate_zip.py","msvc-rights.json","msvc-provenance-result.json","MICROSOFT-RUNTIME.md","verify_native_notices.py","final-native-evidence.json","qt-platform-bom-result.json","mupdf-source-scope-result.json","release_review.py","release_handoff.py","distribution_inventory.py","relink_lxml.py","relink-result.json","release-review.json"):
        raw=run("package-file:"+filename,[*git,"-C",repo,"show",commit+":release/windows/"+filename],root,env,capture=False)
        need(raw and len(raw)<8*1024**2,"Неверный файл упаковщика")
        (bundle/filename).write_bytes(raw)
    license_bundle=root/"license-bundle"
    inputs=root/"pack-inputs.json"
    inputs.write_text(json.dumps({"observed":records,"native":native,"archive_inventory":listing.decode("utf-8"),"payload":str(payload),"desktop":str(src),"wheelhouse":str(wheelhouse),"python_root":str(python_root),"bundle":str(bundle),"license_bundle":str(license_bundle),"orchestrator_commit":commit,"output":str(root/"packaged-candidate")},ensure_ascii=False),encoding="utf-8")
    # Получение публичных материалов отдельно от исполнения EXE; Git только здесь.
    license_code="import sys,json; from pathlib import Path; sys.path.insert(0,sys.argv[1]); from prepare_licensing import prepare; a=json.loads(Path(sys.argv[2]).read_text(encoding='utf-8')); prepare(Path(a['license_bundle']),a['observed'],a['native'])"
    liclog=run("prepare-checked-license-bundle",[py,"-I","-c",license_code,bundle,inputs],root,env,timeout=1200,capture=False)
    for line in liclog.decode("utf-8",errors="strict").splitlines():
        if line.startswith(("SOURCE_CATALOG_PASS ","LICENSE_CATALOG_BYTES_PASS ","COMPONENT_INVENTORY_PASS ","LICENSE_PACKAGING_INPUTS_PASS")):
            print(line,flush=True)
    need(b"LICENSE_PACKAGING_INPUTS_PASS" in liclog,"Нет проверенного лицензионного комплекта")
    driver=bundle/"driver.py"
    driver.write_text((bundle/"package_candidate.py").read_text(encoding="utf-8")+"\nif __name__ == '__main__':\n    a=read(Path(sys.argv[1]))\n    for key in ('payload','desktop','wheelhouse','python_root','bundle','license_bundle','output'): a[key]=Path(a[key])\n    assemble(**a)\n",encoding="utf-8")
    run("assemble-checked-candidate",[py,"-I",driver,inputs],root,buildenv,timeout=600)
    run("independent-final-zip",[py,"-I",bundle/"verify_candidate_zip.py",root/"packaged-candidate"/"PII-Shield-windows-x64.CANDIDATE.zip",root/"packaged-candidate"/"manifest.json"],root,buildenv,timeout=240)
    manifest=json.loads((root/"packaged-candidate"/"manifest.json").read_text(encoding="utf-8"))
    digest=manifest["archive_sha256"]
    need(re.fullmatch(r"[0-9a-f]{64}",digest) is not None,"Неверный SHA архива")
    with open(os.environ["GITHUB_OUTPUT"],"a",encoding="utf-8") as f:
        f.write("archive_sha256="+digest+"\n")
    with open(os.environ["GITHUB_STEP_SUMMARY"],"a",encoding="utf-8") as f:
        f.write("## Пробная сборка Windows\n\nSHA-256: "+digest+"\n\nФайлов: "+str(len(manifest["files"]))+"\n\nАрхив не опубликован: окончательное подтверждение владельцем обязательно.\n")
    sys.path.insert(0,str(bundle))
    from release_review import load
    plan,review=load(bundle)
    folder=os.environ.get("PII_HANDOFF_DIR")
    if review is not None:
        need(bool(folder),"Принятый план требует защищённой передачи")
        from release_handoff import handoff
        h,m=handoff(root/"packaged-candidate"/"PII-Shield-windows-x64.CANDIDATE.zip",root/"packaged-candidate"/"manifest.json",Path(folder),plan,review,(bundle/"plan.json").read_bytes(),commit)
        need(h==digest,"Передача изменила ZIP")
        print("PROTECTED_LOCAL_HANDOFF_PASS",h,m,flush=True)
    else:
        need(not folder,"Кандидат не может сохраняться для публикации")
        print("PACKAGING_TEST_ONLY_NO_UPLOAD",flush=True)
    print("B4_PROBE_PASS; не бинарный допуск",flush=True)

CSV_PREFLIGHT_SCRIPT = "import hashlib, sys, types, unittest\nfrom pathlib import Path\nsrc=Path(sys.argv[1]).resolve()\nimport pii_shield, pii_shield_windows\nassert Path(pii_shield.__file__).resolve().is_relative_to(src/\"src\")\nassert Path(pii_shield_windows.__file__).resolve().is_relative_to(src/\"src\")\npath=src/\"tests\"/\"test_v5_gui.py\"\nraw=path.read_bytes()\ncode=raw.decode(\"utf-8\")\nold='            report = self.window.engine.restore(current[\"id\"], after, after[\"masked\"], mode=\"original\")'\nnew='''            # Диагностика контракта, а не исправление приложения.\n            rejected = self.window.engine.restore(current[\"id\"], after, after[\"masked\"], mode=\"original\")\n            self.assertFalse(rejected[\"substitutions_ok\"])\n            self.assertIn(\"Нет эталона исходного текста для посимвольной проверки.\", rejected[\"issues\"])\n            self.assertEqual(rejected[\"restored\"], project_before[\"source\"][\"text\"])\n            report = self.window.engine.restore(current[\"id\"], {**after, \"source_text\": project_before[\"source\"][\"text\"]}, after[\"masked\"], mode=\"original\")\n            self.assertEqual(report[\"issues\"], [], report[\"issues\"])\n            print(\"CSV_ORIGINAL_RESTORE_WITH_REFERENCE_PASS\", len(value), flush=True)'''\nassert code.count(old)==1\n# Отдельная временная копия теста только в памяти. Все прежние утверждения сохранены.\ncandidate=code.replace(old,new)\nold_coords=\"                first, last = qt_text_span(area.toPlainText(), a, len(full))\"\nnew_coords=\"                from pii_shield_windows.text_coordinates import project_review_spans, raw_selection\\n                mapped = project_review_spans(effective[\\\"masked\\\"], area.toPlainText(), [\\n                    {\\\"position\\\": a, \\\"length\\\": len(full), \\\"value\\\": full}\\n                ])\\n                _, first, last = mapped[0]\\n                self.assertEqual(raw_selection(effective[\\\"masked\\\"], area.toPlainText(), first, last), full)\"\nassert candidate.count(old_coords)==1\ncandidate=candidate.replace(old_coords,new_coords)\nmodule=types.ModuleType(\"csv_preflight_candidate\")\nmodule.__file__=str(path)\nsys.modules[module.__name__]=module\nexec(compile(candidate,str(path)+\" (диагностическая копия)\", \"exec\"),module.__dict__)\nname=\"test_csv_review_only_org_hint_is_visible_without_replacement\"\nsuite=unittest.TestSuite([module.MatchAndHighlightTests(name)])\nresult=unittest.TextTestRunner(verbosity=2).run(suite)\nassert path.read_bytes()==raw, \"Исходный тест изменился на диске\"\nassert result.testsRun==1 and result.wasSuccessful() and not result.skipped and not result.expectedFailures and not result.unexpectedSuccesses\nprint(\"CSV_PREFLIGHT_COMPLETE_PASS\",flush=True)\n"
def main():
    need(os.environ.get("GITHUB_REF")=="refs/heads/test/windows-020014-csv-preflight" and os.environ.get("GITHUB_REPOSITORY")=="Herurg123/pii-shield-releases" and os.environ.get("RUNNER_OS")=="Windows" and os.environ.get("RUNNER_ARCH")=="X64" and not os.environ.get("PII_HANDOFF_DIR"), "Только отдельная публичная диагностика")
    need(sys.version_info[:3]==(3,12,16) and sys.platform=="win32" and struct.calcsize("P")==8,"Неверный Python")
    need(len(ROWS)==36 and len({x["name"] for x in ROWS})==36 and sum(x["bytes"] for x in ROWS)==293020649,"Неверный lock")
    with tempfile.TemporaryDirectory(prefix="pii-csv-preflight-") as tmp:
        root=Path(tmp);env=git_env(root)
        srcs={role:clone(role,root,env) for role in SOURCES}
        coremods={p.name:p.read_bytes() for p in (srcs["core"]/"pii_shield").glob("*.py")}
        guimods={p.name:p.read_bytes() for p in (srcs["desktop"]/"src/pii_shield").glob("*.py")}
        need(len(coremods)==25 and coremods==guimods,"Различие Core/Desktop")
        src=srcs["desktop"]
        wheelhouse=root/"wheels";wheelhouse.mkdir()
        for row in ROWS:
            download(row,wheelhouse/row["filename"])
        mapping=requirements_map(wheelhouse)
        meta=tomllib.loads((src/"pyproject.toml").read_text(encoding="utf-8"))
        need(meta["project"]["version"]=="0.20.014","Неверная версия")
        names=closure(mapping,meta["project"]["dependencies"]+meta["build-system"]["requires"]+["pyinstaller==6.22.3","pytest==9.2.0"])
        need(set(names)==set(mapping),"Неполный lock")
        py=env_install("csv-preflight",root,wheelhouse,mapping,names,env)
        run("install:desktop-source",[py,"-m","pip","--isolated","--disable-pip-version-check","install","--no-index","--no-deps","--no-build-isolation","-e","."],src,env)
        run("pip-check:desktop",[py,"-m","pip","check"],src,env)
        script=root/"csv-preflight.py";script.write_text(CSV_PREFLIGHT_SCRIPT,encoding="utf-8")
        result=run("csv-preflight",[py,"-I",script,src],src,env,timeout=300).decode("utf-8",errors="replace")
        need("CSV_PREFLIGHT_COMPLETE_PASS" in result and result.count("CSV_ORIGINAL_RESTORE_WITH_REFERENCE_PASS")==2,"Не подтверждён весь сценарий")
        print("CSV_DIAGNOSTIC_ONLY_NOT_RELEASE_APPROVAL",flush=True)
if __name__=="__main__":
    main()
