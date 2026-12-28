"""Обязательные регрессии RC6 и Desktop; без API записи."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import xml.etree.ElementTree as ET

HEX = re.compile(r"[0-9a-f]{64}")
def need(ok, message):
    if not ok:
        raise ValueError(message)
def sha(path):
    with Path(path).open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()
def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))
def save_new(path, data):
    with Path(path).open("x", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, sort_keys=True, indent=2)
def pytest_summary(log):
    # Принимаем ровно одну завершающую строку штатной сводки pytest.
    pattern = re.compile(r"(\d+ [a-z]+(?: [a-z]+)*(?:, \d+ [a-z]+(?: [a-z]+)*)*) in \d+(?:\.\d+)?s(?: \(\d+:\d{2}:\d{2}\))?")
    lines = [line.strip().strip("= ") for line in log.splitlines() if line.strip()]
    matches = [(i, m) for i, line in enumerate(lines) if (m := pattern.fullmatch(line))]
    need(len(matches) == 1 and matches[0][0] == len(lines)-1, "Missing or ambiguous pytest summary")
    counts = {}
    for item in matches[0][1][1].split(", "):
        value, label = item.split(" ", 1)
        need(label in {"passed", "subtests passed", "warning", "warnings"} and label not in counts and int(value) > 0, "Incomplete or invalid pytest summary")
        counts[label] = int(value)
    need(counts.get("passed", 0) > 0 and not {"warning", "warnings"} <= counts.keys(), "No ordinary tests or ambiguous warnings")
    return counts["passed"], counts.get("subtests passed", 0)


def junit(path, files=(), methods=(), *, summary=None):
    raw = Path(path).read_bytes()
    root = ET.fromstring(raw)
    need(root.tag in {"testsuite", "testsuites"}, "Invalid JUnit root")
    suites = [root] if root.tag == "testsuite" else list(root.findall("testsuite"))
    need(bool(suites) and len(list(root.iter("testsuite"))) == len(suites), "No or nested JUnit suite")
    if summary is not None:
        need(len(suites) == 1, "Expected one pytest JUnit suite")
        passed, subtests = summary
        need(type(passed) is int and passed > 0 and type(subtests) is int and subtests >= 0, "Invalid pytest counts")
    cases = []
    total = 0
    for suite in suites:
        count = int(suite.attrib["tests"])
        rows = suite.findall("testcase")
        need(count > 0 and 0 < len(rows) <= count, "Empty or inconsistent JUnit")
        if summary is None:
            need(count == len(rows), "Unconfirmed JUnit subtests")
        need(all(int(suite.attrib[k]) == 0 for k in ("failures", "errors", "skipped")), "FAIL/ERROR/SKIP")
        cases.extend(rows)
        total += count
    if root.tag == "testsuites":
        need(all(node.tag == "testsuite" for node in root), "Unexpected JUnit wrapper child")
        for key, expected in (("tests", total), ("failures", 0), ("errors", 0), ("skipped", 0)):
            need(key not in root.attrib or int(root.attrib[key]) == expected, "Inconsistent JUnit wrapper")
    need(len(list(root.iter("testcase"))) == len(cases), "Unexpected JUnit case location")
    need(not any(node.tag in {"failure", "error", "skipped"} for node in root.iter()), "Failed case")
    if summary is None:
        passed, subtests = len(cases), 0
    need(len(cases) == passed and total == passed + subtests, "JUnit/pytest count mismatch")
    identities = [(c.attrib.get("classname", ""), c.attrib["name"]) for c in cases]
    need(all(name.strip() for _, name in identities) and len(set(identities)) == len(identities), "Empty or duplicate JUnit case")
    names = [name.split("[", 1)[0] for _, name in identities]
    classes = [classname for classname, _ in identities]
    for test_file in files:
        stem = Path(test_file).stem
        need(any(stem in name.split(".") for name in classes), "Missing module: " + stem)
    for method in methods:
        need(method in names, "Missing method: " + method)
    return {"tests": passed, "subtests": subtests, "junit_tests": total, "failures": 0, "errors": 0, "skipped": 0, "sha256": hashlib.sha256(raw).hexdigest()}


def checked_junit(report, files=(), methods=(), *, summary=None):
    return junit(report, files, methods, summary=summary)


def test_env(env):
    result = {k:v for k,v in env.items() if not re.search(r"TOKEN|SECRET|PASSWORD|CREDENTIAL",k,re.I)}
    for key in ("PYTHONPATH", "PYTHONHOME", "PYTEST_ADDOPTS", "PYTEST_PLUGINS"):
        result.pop(key, None)
    result.update(CI="true", PYTHONUTF8="1", PYTHONIOENCODING="utf-8", PYTEST_DISABLE_PLUGIN_AUTOLOAD="1")
    return result

def command(py, args, cwd, env, timeout=3600):
    subprocess.run([str(py), *map(str,args)], cwd=cwd, env=env, check=True, timeout=timeout)


def validate_pytest_result(report, log, returncode, files=(), methods=()):
    need(returncode==0 and not re.search(r"\b[1-9]\d* (?:skipped|xfailed|xpassed|deselected)\b",log),"Incomplete pytest suite")
    return checked_junit(report, files, methods, summary=pytest_summary(log))


def pytest_report(py, src, files, report, env, methods=(), isolated=False):
    report = Path(report).resolve()
    need(not report.exists() and bool(files), "Report exists or empty suite")
    args = (["-I"] if isolated else []) + ["-m","pytest","-p","pytest_timeout","--timeout=180","-q","-rs","--color=no","--junitxml="+str(report)] + (["--import-mode=importlib"] if isolated else []) + list(map(str,files))
    result=subprocess.run([str(py),*map(str,args)],cwd=src,env=env,timeout=3600,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    log=result.stdout.decode("utf-8","replace")
    print(log[-12000:] if result.returncode else log[-4000:],flush=True)
    result = validate_pytest_result(report, log, result.returncode, files, methods)
    print("STRICT_JUNIT_PASS", report.name, json.dumps(result, sort_keys=True), flush=True)
    return result


# Синтетическая проверка формата на том же закреплённом pytest до Core.
SUBTEST_PROBE = '''import unittest
import pytest
class Cases(unittest.TestCase):
    def test_unittest(self):
        for i in range(3):
            with self.subTest(i=i):
                self.assertLess(i, 3)
def test_native(subtests):
    for i in range(2):
        with subtests.test(i=i):
            assert i < 2
'''


def pytest_subtest_probe(py, out, env):
    probe = Path(out)/"junit-format-probe"
    probe.mkdir(exist_ok=False)
    command(py,["-I","-c","import pytest; assert pytest.__version__ == '9.2.0', pytest.__version__; print('PYTEST_PINNED_VERSION_PASS', pytest.__version__, flush=True)"],probe,env)
    for label, code, marker in (
        ("pass", SUBTEST_PROBE, None),
        ("native_fail", SUBTEST_PROBE.replace("assert i < 2", "assert i < 1"), "failure"),
        ("native_skip", SUBTEST_PROBE.replace("assert i < 2", "if i == 1: pytest.skip('synthetic')"), "skipped"),
        ("unittest_fail", SUBTEST_PROBE.replace("self.assertLess(i, 3)", "self.assertLess(i, 2)"), "failure"),
        ("unittest_skip", SUBTEST_PROBE.replace("self.assertLess(i, 3)", "if i == 2: self.skipTest('synthetic')"), "skipped"),
    ):
        print("JUNIT_FORMAT_PROBE", label, flush=True)
        name = "test_probe_"+label+".py"
        (probe/name).write_text(code, encoding="utf-8")
        report = probe/(label+".xml")
        if marker is None:
            result = pytest_report(py,probe,[name],report,env,["test_unittest","test_native"],True)
            need((result["tests"],result["subtests"],result["junit_tests"])==(2,5,7), "Wrong pytest subtest probe counts")
        else:
            try:
                pytest_report(py,probe,[name],report,env,isolated=True)
            except ValueError:
                # Не считать ошибку запуска или отсутствие отчёта успешной отрицательной проверкой.
                root = ET.parse(report).getroot()
                need(any(node.tag == marker for node in root.iter()), "Missing expected negative probe marker")
                try:
                    checked_junit(report, summary=(2,5))
                except ValueError:
                    pass
                else:
                    raise ValueError("JUnit accepted failed/skipped subtest")
                print("EXPECTED_NEGATIVE_SUBTEST_REJECTED", label, flush=True)
            else:
                raise ValueError("Pytest accepted failed/skipped subtest")
    print("PINNED_PYTEST_SUBTEST_FORMAT_PASS", flush=True)

def core_gate(py, src, out, env, contract):
    src, out = Path(src).resolve(), Path(out).resolve()
    out.mkdir(parents=True, exist_ok=False)
    env = test_env(env)
    pytest_subtest_probe(py,out,env)
    need(sorted(p.name for p in src.glob("test_stage*.py")) == contract["stage_files"], "Wrong Core stage set")
    # These are the exact reviewed public equivalents of the private gates.
    for script in ("scripts/check_repository.py", "scripts/verify_snapshot.py", "samples/make_samples.py"):
        need((src/script).is_file(), "Missing gate input: "+script)
        command(py,[script],src,env)
    for name in ("cases.tsv","holdout.tsv"):
        row = next(r for r in contract["embedded_artifacts"] if r["path"].endswith("/"+name))
        need(sha(src/"docs"/"kz02a"/name) == row["sha256"], "KZ fixture changed")
    command(py,["-I","-X","utf8","-c","import importlib.metadata as m,pathlib,sys,pii_shield; assert m.version('pii-shield-core')=='0.1.0rc6'; assert pathlib.Path(pii_shield.__file__).resolve().is_relative_to(pathlib.Path(sys.prefix).resolve())"],out,env)
    a = pytest_report(py,src,contract["stage_files"],out/"core-stage.xml",env,contract["stage32_methods"])
    b = pytest_report(py,src,contract["legacy_files"],out/"core-legacy.xml",env)
    # Explicit separate isolated check of installed wheel, not Desktop's vendored Core.
    c = pytest_report(py,out,[str(src/"test_stage32_release_vault.py")],out/"core-installed-stage32.xml",env,contract["stage32_methods"],True)
    result = {"core-stage":a,"core-legacy":b,"core-installed-stage32":c}
    print("STRICT_CORE_PASS",json.dumps(result,sort_keys=True),flush=True)
    save_new(out/"core-results.json",result)
    return result

# PAYLOAD-PROBE-01: фиксированный синтетический вход, не README выпуска.
PAYLOAD_DRAFT = "# Обезличиватель (PII Shield) @DESKTOP_VERSION@\n\nСинтетический тест.\n\n- [Ссылка 1](https://forms.yandex.ru/u/6b27582f902902cb4eab7445)\n- [Ссылка 2](https://github.com/Herurg123/pii-shield-core)\n- [Ссылка 3](https://github.com/Herurg123/pii-shield-desktop)\n- [Ссылка 4](https://github.com/Herurg123/pii-shield-releases/releases)\n- [Ссылка 5](https://github.com/kpshinnik/docs_masked)\n- [Ссылка 6](https://rybalka.one/)\n".encode("utf-8")
PAYLOAD_DRAFT_SHA256 = "639b1eaa36eeee1a872e1e0880110e9a922d6d0f7a17c4e075f699d4b31dcd66"
PAYLOAD_SOURCE_BLOBS = {
    "scripts/test_release_payload_gate.py": "c6f5b385fab0fd02a0894d1373430a6007d24977bf8128092e0a9eef3085be4e",
    "scripts/release_payload_gate.py": "90502bf05f9acd215d57e4e1b91c3448f33a5c8f872b3334402a06f3dad74a39",
    "scripts/release_evidence.py": "ee552dd42bb6f51447d3f3db2a05d87b74363c4dd1b64fbfb7cada26a7328272",
    "scripts/build_readme_pdf.py": "ad0528c3a6e3239bd8884a4d13542782074bdb302d8f33630f72566a2b54734b",
}
PAYLOAD_CASES = (
    "complete synthetic structure", "unlisted file", "forbidden .env",
    "forbidden document", "missing license", "missing SBOM", "empty EXE",
    "symlink", "reserved path", "traversal", "wrong ZIP SHA", "wrong manifest SHA",
    "changed README", "changed member", "unexpected empty dir", "case collision",
)
# Машинный результат передаётся отдельным файлом, независимо от stdout.
PAYLOAD_ADAPTER = '''import json
from pathlib import Path
import runpy
import sys
script, draft, result = map(Path, sys.argv[1:])
sys.path.insert(0, str(script.parent))
rows = runpy.run_path(str(script), run_name="payload_probe_source")["probe"](draft)
with result.open("x", encoding="utf-8", newline="\\n") as f:
    json.dump(rows, f, ensure_ascii=True, indent=2, allow_nan=False)
raise SystemExit(0 if all(r["matches"] for r in rows) else 1)
'''


def payload_sources(src):
    result = {}
    for name, expected in PAYLOAD_SOURCE_BLOBS.items():
        path = Path(src)/name
        need(path.is_file() and not path.is_symlink() and path.resolve().is_relative_to(Path(src).resolve()),
             "Invalid payload source: " + name)
        raw = path.read_bytes()
        blob = hashlib.sha256(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()
        need(blob == expected, "Payload source changed: " + name)
        result[name] = {"git_sha256_blob": blob, "sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)}
    return result


def validate_payload_result(machine, stderr, returncode):
    need(type(returncode) is int and returncode == 0 and stderr == b"", "Payload process failed or wrote stderr")
    need(0 < len(machine) <= 65536, "Payload JSON size")
    def unique_keys(pairs):
        obj = {}
        for key, value in pairs:
            need(key not in obj, "Duplicate payload JSON key")
            obj[key] = value
        return obj
    rows = json.loads(machine.decode("utf-8", "strict"), object_pairs_hook=unique_keys)
    need(type(rows) is list and len(rows) == len(PAYLOAD_CASES) == 16, "Incomplete payload scenarios")
    for i, (row, name) in enumerate(zip(rows, PAYLOAD_CASES)):
        need(type(row) is dict and set(row) == {"case", "expected", "observed", "matches"}, "Invalid payload row")
        expected = i == 0
        need(row["case"] == name and type(row["case"]) is str and
             row["expected"] is expected and row["observed"] is expected and row["matches"] is True,
             "Wrong payload scenario: " + name)
    return rows


PAYLOAD_FILES = ("desktop-payload.stdout", "desktop-payload.stderr", "desktop-payload-machine.json")
PAYLOAD_DRAFT_NAME = "payload-probe-01-synthetic-readme.md"
PAYLOAD_RECEIPT = "desktop-payload-results.json"


def payload_diagnostics(out, phase, exc, returncode):
    # В публичный журнал попадают только размеры, хеши и фрагменты из закрытого списка.
    allowed = {"README PDF verified: exact source digest, version, Russian text and public links",
               "README PDF unreadable", "README source checksum mismatch",
               "README version or Russian text missing", "README PDF text differs from Markdown",
               "Incorrect README PDF link annotations", "Empty README PDF page",
               "README title must match current app version", "README links must match the approved public destinations"}
    safe_lines = allowed | {"ValueError: " + x for x in allowed} | {
        "ModuleNotFoundError: No module named '" + name + "'" for name in ("fitz", "markdown_it", "bs4")}
    reason = str(exc)
    safe_reasons = {"Payload process failed or wrote stderr", "Payload JSON size", "Duplicate payload JSON key",
                    "Incomplete payload scenarios", "Invalid payload row", "Missing or invalid payload output",
                    "Payload synthetic draft changed", "Payload process wrote stderr", "Payload sources changed during probe",
                    "Incomplete or stale early payload evidence", "Early payload receipt changed", "Payload output must be fresh"}
    safe_reasons.update("Wrong payload scenario: " + name for name in PAYLOAD_CASES)
    safe_reasons.update(prefix + name for prefix in ("Invalid payload source: ", "Payload source changed: ")
                        for name in PAYLOAD_SOURCE_BLOBS)
    data = {"phase": phase, "exception": type(exc).__name__, "exit": returncode, "files": {},
            "reason": reason if reason in safe_reasons else "[redacted]"}
    for name in PAYLOAD_FILES:
        path = Path(out)/name
        try:
            if not path.is_file() or path.is_symlink():
                data["files"][name] = {"status": "missing_or_invalid"}
                continue
            size = path.stat().st_size
            with path.open("rb") as f:
                sample = f.read(1024)
                f.seek(max(len(sample), size - 1024))
                tail = f.read(1024)
            lines = sample.decode("utf-8", "replace").splitlines()[:4]
            lines += (tail or sample).decode("utf-8", "replace").splitlines()[-4:]
            preview = [line if line in safe_lines else "[redacted line]" for line in lines]
            data["files"][name] = {"bytes": size, "sha256": sha(path),
                                   "preview": preview, "sample_crlf": sample.count(b"\r\n"),
                                   "sample_lf": sample.count(b"\n"), "sample_bom": sample.startswith(b"\xef\xbb\xbf")}
        except OSError:
            data["files"][name] = {"status": "unreadable"}
    # При ненулевом exit показываем известные имена и bool, но не принимаем их за результат.
    data["machine_diagnostic"] = {"status": "unavailable"}
    try:
        machine = Path(out)/PAYLOAD_FILES[2]
        if machine.is_file() and not machine.is_symlink():
            with machine.open("rb") as f:
                raw = f.read(65537)
            need(0 < len(raw) <= 65536, "Payload JSON size")
            def unique_keys(pairs):
                obj = {}
                for key, value in pairs:
                    need(key not in obj, "Duplicate payload JSON key")
                    obj[key] = value
                return obj
            rows = json.loads(raw.decode("utf-8", "strict"), object_pairs_hook=unique_keys)
            if type(rows) is list:
                safe_rows = []
                for row in rows[:16]:
                    if type(row) is not dict:
                        safe_rows.append({"case": "[invalid row]"})
                        continue
                    case = row.get("case")
                    safe_rows.append({"case": case if type(case) is str and case in PAYLOAD_CASES else "[redacted case]",
                                      **{key: row.get(key) if type(row.get(key)) is bool else None
                                         for key in ("expected", "observed", "matches")}})
                data["machine_diagnostic"] = {"status": "diagnostic_only", "count": len(rows), "rows": safe_rows}
            else:
                data["machine_diagnostic"] = {"status": "invalid_root"}
    except (OSError, ValueError, UnicodeError, RecursionError):
        data["machine_diagnostic"] = {"status": "invalid_or_unreadable"}
    return data


def payload_receipt_data(src, out, returncode):
    src, out = Path(src), Path(out)
    draft = out/PAYLOAD_DRAFT_NAME
    log, errors, machine = (out/name for name in PAYLOAD_FILES)
    for path in (draft, log, errors, machine):
        need(path.is_file() and not path.is_symlink(), "Missing or invalid payload output")
    need(sha(draft) == PAYLOAD_DRAFT_SHA256, "Payload synthetic draft changed")
    need(errors.stat().st_size == 0, "Payload process wrote stderr")
    with machine.open("rb") as f:
        raw = f.read(65537)
    rows = validate_payload_result(raw, b"", returncode)
    return {"tests": len(rows), "positive": 1, "negative": 15, "failures": 0, "errors": 0, "skipped": 0,
            "exit": returncode, "sha256": sha(log), "stdout_bytes": log.stat().st_size,
            "stderr_bytes": 0, "stderr_sha256": sha(errors), "machine_bytes": len(raw),
            "machine_sha256": hashlib.sha256(raw).hexdigest(), "draft_sha256": sha(draft),
            "source_files": payload_sources(src), "cases": rows}


def payload_probe(py, src, out, env):
    src, out = Path(src).resolve(), Path(out).resolve()
    # Каталог создан единожды специально для раннего обязательного probe.
    phase, returncode = "inputs", None
    success = out/PAYLOAD_RECEIPT
    try:
        need(out.is_dir() and not any(out.iterdir()), "Payload output must be fresh")
        sources = payload_sources(src)
        draft = out/PAYLOAD_DRAFT_NAME
        with draft.open("xb") as f:
            f.write(PAYLOAD_DRAFT)
        need(sha(draft) == PAYLOAD_DRAFT_SHA256, "Payload synthetic draft changed")
        phase = "process"
        log, errors, machine = (out/name for name in PAYLOAD_FILES)
        # -I исключает PYTHONPATH/user site, явный путь указывает на проверенные соседние модули.
        with log.open("xb") as stdout, errors.open("xb") as stderr:
            proc = subprocess.run([str(py), "-I", "-B", "-X", "utf8", "-u", "-c", PAYLOAD_ADAPTER,
                                   str(src/"scripts/test_release_payload_gate.py"), str(draft), str(machine)],
                                  cwd=src, env=test_env(env), timeout=300, stdout=stdout, stderr=stderr)
        returncode = proc.returncode
        phase = "validation"
        result = payload_receipt_data(src, out, returncode)
        need(result["source_files"] == sources, "Payload sources changed during probe")
        phase = "receipt"
        save_new(success, result)
        print("STRICT_PAYLOAD_PROBE_PASS", json.dumps(result, sort_keys=True), flush=True)
        return result
    except Exception as exc:
        # Сохраняем ограниченную безопасную диагностику даже при timeout/ошибке запуска/JSON.
        # Raw-файлы остаются в рабочем каталоге, JSON в CI log переживает его очистку.
        payload_failure(out, phase, exc, returncode)


def payload_failure(out, phase, exc, returncode):
    data = payload_diagnostics(out, phase, exc, returncode)
    try:
        (out/PAYLOAD_RECEIPT).unlink(missing_ok=True)
        data["success_receipt_removed"] = True
    except OSError:
        data["success_receipt_removed"] = False
    print("STRICT_PAYLOAD_PROBE_FAIL", json.dumps(data, ensure_ascii=True, sort_keys=True), flush=True)
    try:
        save_new(out/"desktop-payload-failure.json", data)
    except OSError:
        print("PAYLOAD_FAILURE_RECEIPT_WRITE_FAILED", flush=True)
    raise ValueError("PAYLOAD-PROBE-01 failed at " + phase) from None


def require_early_payload(src, out, receipt):
    out = Path(out)
    try:
        need({p.name for p in out.iterdir()} == set(PAYLOAD_FILES) | {PAYLOAD_DRAFT_NAME, PAYLOAD_RECEIPT},
             "Incomplete or stale early payload evidence")
        saved = out/PAYLOAD_RECEIPT
        exact = json.dumps(receipt, ensure_ascii=False, sort_keys=True, indent=2)
        need(saved.is_file() and not saved.is_symlink() and saved.read_text(encoding="utf-8") == exact and
             json.dumps(payload_receipt_data(src, out, 0), ensure_ascii=False, sort_keys=True, indent=2) == exact,
             "Early payload receipt changed")
        return receipt
    except Exception as exc:
        payload_failure(out, "early-recheck", exc, None)


def gui_gate(py, src, out, env, contract, public_core, payload):
    src, out = Path(src).resolve(), Path(out).resolve()
    payload = require_early_payload(src, out, payload)
    env = test_env(env)
    env["QT_QPA_PLATFORM"]="offscreen"
    manifest=load(src/"docs/ENGINE_SNAPSHOT.json")
    need(manifest["public_core_tree"] == contract["public_sources"]["core"]["tree"] and public_core == contract["public_sources"]["core"]["commit"] and bool(HEX.fullmatch(public_core)), "Wrong Core binding")
    need(sorted(p.relative_to(src).as_posix() for p in (src/"tests").glob("test_v*.py"))==contract["gui_files"], "Wrong GUI test set")
    for row in contract["embedded_artifacts"]:
        p=src/row["path"]
        need(p.stat().st_size==row["bytes"] and sha(p)==row["sha256"],"Embedded artifact changed: "+row["path"])
    for script in ("scripts/check_tracked_safety.py","scripts/verify_engine_snapshot.py","tests/engine28/samples/make_samples.py"):
        command(py,[script],src,env)
    reports=[]
    for i, path in enumerate(contract["embedded_files"]):
        if path.endswith("test_stage32_release_vault.py"):
            continue # executed on installed Core above
        reports.append(pytest_report(py,src,[path],out/("embedded-%02d.xml"%i),env))
    base=pytest_report(py,src,["tests/test_core.py","tests/test_gui.py","tests/test_source_preview_identity.py"],out/"desktop-base.xml",env)
    scripts=pytest_report(py,src,["scripts/test_check_tracked_safety.py"],out/"desktop-scripts.xml",env)
    p=subprocess.run([str(py),"-u","scripts/run_gui_ci.py"],cwd=src,env=env,timeout=3600,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    log=out/"desktop-gui.log"
    with log.open("xb") as f: f.write(p.stdout)
    s=p.stdout.decode("utf-8","replace")
    print(s[-12000:] if p.returncode else s[-5000:], flush=True)
    need(p.returncode==0,"GUI regression failed")
    matches=re.findall(r"(?m)^GUI gate: tests=(\d+), failures=0, errors=0, skipped=0\r?$",s)
    need(len(matches)==1 and int(matches[0])>0 and re.search(r"(?m)^OK\r?$",s) is not None,"GUI not fully passed")
    need(not re.search(r"(?mi)^.*(?:\.\.\. skipped|expected failure|unexpected success).*$",s),"GUI incomplete")
    result={"desktop-embedded":reports,"desktop-base":base,"desktop-scripts":scripts,"desktop-payload":payload,"desktop-gui":{"tests":int(matches[0]),"failures":0,"errors":0,"skipped":0,"sha256":sha(log)}}
    print("STRICT_GUI_PASS",json.dumps(result,sort_keys=True),flush=True)
    save_new(out/"desktop-results.json",result)
    return result

def lock_check(src, mapping, names, expected):
    rows={}
    for line in (src/"requirements/windows-cp312-x64.txt").read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.startswith(("#","--")):
            continue
        m=re.fullmatch(r"([a-z0-9-]+)==([^ ]+) --hash=sha256:([a-f0-9]{64})",line)
        need(m is not None and m[1] not in rows,"Invalid requirements line")
        rows[m[1]]=(m[2],m[3])
    need(len(rows)==expected and set(rows)==set(names),"Lock closure mismatch")
    need(all(rows[n]==(mapping[n]["version"],mapping[n]["sha256"]) for n in names),"Lock bytes mismatch")
    print("SOURCE_REQUIREMENTS_LOCK_PASS",len(rows),flush=True)

def previous_release_migration(root, py, exe, buildenv, exe_env, windows_env, run, contract):
    import shutil
    import urllib.parse
    import urllib.request
    import zipfile
    from verify_candidate_zip import zip_rows
    old = contract["old_release"]
    need(old["tag"]=="v0.20.014" and old["asset_id"]==855092026 and old["release_id"]==475087093,"Wrong migration baseline")
    class Redirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,req,fp,code,msg,headers,newurl):
            u=urllib.parse.urlsplit(newurl)
            need(u.scheme=="https" and u.netloc in {"release-assets.githubusercontent.com","objects.githubusercontent.com"} and not u.fragment,"Unexpected redirect")
            return super().redirect_request(req,fp,code,msg,headers,newurl)
    archive=root/"previous-release.zip"
    url="https://github.com/Herurg123/pii-shield-releases/releases/download/"+old["tag"]+"/PII-Shield-windows-x64.zip"
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),Redirect())
    digest=hashlib.sha256(); size=0
    with opener.open(urllib.request.Request(url,headers={"User-Agent":"PII-Shield-migration"}),timeout=180) as response, archive.open("xb") as f:
        need(response.status==200,"Old ZIP unavailable")
        while chunk:=response.read(1024*1024):
            size+=len(chunk); need(size<=old["bytes"],"Old ZIP too large")
            digest.update(chunk); f.write(chunk)
    need(size==old["bytes"] and digest.hexdigest()==old["sha256"],"Old ZIP mismatch")
    payload=root/"previous-payload"; payload.mkdir()
    with zipfile.ZipFile(archive) as z:
        records=zip_rows(z)
        for name,(n,h) in records.items():
            dest=payload.joinpath(*name.split("/"))
            need(dest.resolve().is_relative_to(payload.resolve()),"Old ZIP path")
            dest.parent.mkdir(parents=True,exist_ok=True)
            with z.open(name) as a,dest.open("xb") as b: shutil.copyfileobj(a,b)
            need(dest.stat().st_size==n and sha(dest)==h,"Extracted bytes mismatch")
    old_exe=payload/"PII-Shield-v0.20.014.exe"
    need(old_exe.is_file(),"Old EXE absent")
    isolated=root/"previous-exe-test"; isolated.mkdir()
    run("previous-packaged-selftest",[old_exe,"--self-test"],isolated,exe_env,timeout=180)
    run("previous-packaged-selftest-windows",[old_exe,"--self-test"],isolated,windows_env,timeout=180)
    need(sha(old_exe)==records[old_exe.name][1],"Old EXE changed")
    scenario=Path(__file__).with_name("migration_frozen.py")
    work=root/"migration-fixture"
    run("old-frozen-create",[py,"-I",scenario,"old",old_exe,work],root,buildenv,timeout=300)
    run("new-frozen-migration",[py,"-I",scenario,"new",exe,work],root,buildenv,timeout=300)
    need(sha(archive)==old["sha256"],"Old archive changed")
    print("PREVIOUS_RELEASE_MIGRATION_PASS",old["sha256"],flush=True)

def verify_timeout_wheel(path, row, facts):
    import base64
    import csv
    import io
    import zipfile
    need(row["groups"]==["test"] and facts["native_files"]==0 and
         (facts["license_expression"]=="MIT" or facts["license_field"]=="MIT") and
         facts["declared_license_files"] and not facts["missing_declared_license_files"] and facts["license_files"],
         "Не подтверждён MIT test-only wheel")
    need(path.stat().st_size==row["bytes"] and sha(path)==row["sha256"],"Timeout wheel bytes changed")
    with zipfile.ZipFile(path) as z:
        names=z.namelist()
        need(len(names)==len(set(names)) and all(not n.endswith("/") for n in names),"Необычный состав timeout wheel")
        records=[n for n in names if n.endswith(".dist-info/RECORD")]
        need(len(records)==1,"Нет RECORD timeout wheel")
        record=records[0]
        rows=list(csv.reader(io.StringIO(z.read(record).decode("utf-8"))))
        need(len(rows)==len(names) and {r[0] for r in rows}==set(names),"Неполный RECORD timeout wheel")
        for p,h,size in rows:
            if p==record:
                need(not h and not size,"Неверная запись RECORD")
                continue
            raw=z.read(p)
            digest=base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).decode("ascii").rstrip("=")
            need(h=="sha256="+digest and size==str(len(raw)),"Неверный RECORD timeout wheel")
        need(any(b"Permission is hereby granted" in z.read(x["path"]) for x in facts["license_files"]),"Нет текста MIT")
    print("TEST_ONLY_TIMEOUT_WHEEL_LICENSE_RECORD_PASS",json.dumps(facts,ensure_ascii=True,sort_keys=True),flush=True)
