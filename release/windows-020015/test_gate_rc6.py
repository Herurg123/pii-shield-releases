"""Автономные проверки stdlib; реальный pytest только в режиме --real-pytest."""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from gate_rc6 import checked_junit, lock_check, pytest_summary, validate_pytest_result, test_env as gate_test_env, SUBTEST_PROBE
from gate_rc6 import PAYLOAD_CASES, PAYLOAD_DIAGNOSTIC, PAYLOAD_DRAFT, PAYLOAD_DRAFT_SHA256, validate_payload_result, payload_sources

class GateTests(unittest.TestCase):
    def run_xml(self, text, files=(), methods=(), **kwargs):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"report.xml";p.write_text(text,encoding="utf-8")
            return checked_junit(p,files,methods,**kwargs)
    def test_pass(self):
        r=self.run_xml('<testsuite tests="1" failures="0" errors="0" skipped="0"><testcase classname="test_stage32_release_vault.Tests" name="test_x"/></testsuite>',["test_stage32_release_vault.py"],["test_x"])
        self.assertEqual(r["tests"],1)
        self.assertEqual(len(r["sha256"]),64)
    def test_skipped(self):
        with self.assertRaises(ValueError):
            self.run_xml('<testsuite tests="1" failures="0" errors="0" skipped="1"><testcase name="test_x"><skipped/></testcase></testsuite>')
    def test_false_counts(self):
        with self.assertRaises(ValueError):
            self.run_xml('<testsuite tests="2" failures="0" errors="0" skipped="0"><testcase name="test_x"/></testsuite>')
    def test_missing_method(self):
        with self.assertRaises(ValueError):
            self.run_xml('<testsuite tests="1" failures="0" errors="0" skipped="0"><testcase name="test_x"/></testsuite>',methods=["test_y"])
    def test_hidden_error(self):
        with self.assertRaises(ValueError):
            self.run_xml('<testsuite tests="1" failures="0" errors="0" skipped="0"><testcase name="test_x"><error/></testcase></testsuite>')
    def test_missing_module(self):
        with self.assertRaises(ValueError):
            self.run_xml('<testsuite tests="1" failures="0" errors="0" skipped="0"><testcase classname="other.Tests" name="test_x"/></testsuite>',files=["test_stage32_release_vault.py"])
    def test_lock(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d); (p/"requirements").mkdir()
            f=p/"requirements/windows-cp312-x64.txt"
            mapping={"demo":{"version":"1.0","sha256":"a"*64}}
            f.write_text("demo==1.0 --hash=sha256:"+"a"*64+"\n",encoding="utf-8")
            lock_check(p,mapping,["demo"],1)
            for raw in ("demo==1.0 --hash=sha256:"+"b"*64+"\n", f.read_text(encoding="utf-8")*2,"demo>=1.0\n"):
                f.write_text(raw,encoding="utf-8")
                with self.assertRaises(ValueError): lock_check(p,mapping,["demo"],1)

    def test_summary(self):
        self.assertEqual(pytest_summary("1177 passed, 72 subtests passed in 252.25s (0:04:12)\r\n"),(1177,72))
        self.assertEqual(pytest_summary("=== 2 passed, 1 warning in 0.02s ===\n"),(2,0))
        self.assertEqual(pytest_summary("2 passed, 5 subtests passed in 0.02s\n"),(2,5))
    def test_bad_summary(self):
        for log in ("", "2 passed", "2 passed in 0.02s\ntrailing", "2 passed in 0.02s\n2 passed in 0.02s", "0 passed in 0.02s", "5 subtests passed in 0.02s", "2 passed, 0 subtests passed in 0.02s", "2 passed, 3 passed in 0.02s", "2 passed, 1 subtests failed in 0.02s", "2 passed, 1 warning, 2 warnings in 0.02s", "2 passed, 1 unknown in 0.02s"):
            with self.subTest(log=log), self.assertRaises(ValueError):
                pytest_summary(log)
        for label in ("failed", "error", "errors", "skipped", "xfailed", "xpassed", "deselected", "subtests failed", "subtests skipped"):
            with self.subTest(label=label), self.assertRaises(ValueError):
                pytest_summary("2 passed, 1 "+label+" in 0.02s")
    def test_subtest_counts(self):
        xml='<testsuite tests="7" failures="0" errors="0" skipped="0"><testcase classname="test_a.C" name="test_x"/><testcase classname="test_a" name="test_y"/></testsuite>'
        r=self.run_xml(xml,["test_a.py"],["test_x","test_y"],summary=(2,5))
        self.assertEqual((r["tests"],r["subtests"],r["junit_tests"]),(2,5,7))
        self.assertEqual(r["sha256"],hashlib.sha256(xml.encode()).hexdigest())
        for summary in (None,(1,6),(2,4),(2,6),(3,4),(0,7),(2,-1),(True,6)):
            with self.subTest(summary=summary), self.assertRaises(ValueError):
                self.run_xml(xml,summary=summary)
        for files, methods in ((["missing.py"],()),((),["missing"])):
            with self.subTest(files=files,methods=methods), self.assertRaises(ValueError):
                self.run_xml(xml,files,methods,summary=(2,5))
    def test_corrupt_xml(self):
        row='<testcase classname="test_a.C" name="test_x"/>'
        suite='<testsuite tests="7" failures="0" errors="0" skipped="0">'+row+row.replace('test_x','test_y')+'</testsuite>'
        for xml in ("",suite[:-4],"<wrong>"+suite+"</wrong>",suite.replace(row,"",1),suite.replace('test_y','test_x'),suite.replace('tests="7"','tests="1"'),suite.replace('tests="7"','tests="0"'),suite.replace('skipped="0"','skipped="1"'),suite.replace('errors="0"','errors="1"'),suite.replace('failures="0"','failures="1"'),"<testsuites>"+suite+row+"</testsuites>","<testsuites>"+suite+suite+"</testsuites>",suite.replace(row,"<other>"+row+"</other>"),suite.replace('name="test_y"','name=""')):
            with self.subTest(xml=xml), self.assertRaises((ValueError,ET.ParseError)):
                self.run_xml(xml,summary=(2,5))
        for marker in ("failure","error","skipped"):
            xml=suite.replace(row,row[:-2]+"><"+marker+"/></testcase>")
            with self.subTest(marker=marker), self.assertRaises(ValueError):
                self.run_xml(xml,summary=(2,5))
    def test_synthetic_windows_counts(self):
        rows="".join('<testcase classname="test_a.C" name="test_%d"/>'%i for i in range(1177))
        suite='<testsuite tests="1249" failures="0" errors="0" skipped="0">'+rows+'</testsuite>'
        result=self.run_xml('<testsuites tests="1249">'+suite+'</testsuites>',summary=pytest_summary("1177 passed, 72 subtests passed in 252.25s (0:04:12)"))
        self.assertEqual((result["tests"],result["subtests"],result["junit_tests"]),(1177,72,1249))
        for key, value in (("tests",1248),("errors",1),("failures",1),("skipped",1)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.run_xml('<testsuites %s="%d">'%(key,value)+suite+'</testsuites>',summary=(1177,72))

    def test_process_gate(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"report.xml"
            p.write_text('<testsuite tests="7" failures="0" errors="0" skipped="0"><testcase name="test_x"/><testcase name="test_y"/></testsuite>',encoding="utf-8")
            for log, rc in (("2 passed, 5 subtests passed in 0.02s",1),("2 passed, 5 subtests passed in 0.02s",5),("2 passed, 4 subtests passed in 0.02s",0),("1 passed, 6 subtests passed in 0.02s",0),("2 passed, 1 skipped, 4 subtests passed in 0.02s",0),("1 deselected\n2 passed, 5 subtests passed in 0.02s",0)):
                with self.subTest(log=log,rc=rc), self.assertRaises(ValueError):
                    validate_pytest_result(p,log,rc)
            p.unlink()
            with self.assertRaises(FileNotFoundError):
                validate_pytest_result(p,"2 passed, 5 subtests passed in 0.02s",0)

    def test_payload_real_stdout_fixture(self):
        # Воспроизводим сохранённый stdout независимого настоящего CLI; это проверка парсера.
        rows = [{"case": name, "expected": i == 0, "observed": i == 0, "matches": True}
                for i, name in enumerate(PAYLOAD_CASES)]
        raw = (PAYLOAD_DIAGNOSTIC * 2 + json.dumps(rows, indent=2) + "\n").encode("utf-8")
        self.assertEqual(len(raw), 1850)
        self.assertEqual(hashlib.sha256(raw).hexdigest(), "419dd46195ea228f9f21135d72298643e13a70e525eacd21a479bdeced82d1a1")
        self.assertEqual(validate_payload_result(raw, b"", 0), rows)
        self.assertEqual(validate_payload_result(raw.replace(b"\n", b"\r\n"), b"", 0), rows)
        self.assertEqual(hashlib.sha256(PAYLOAD_DRAFT).hexdigest(), PAYLOAD_DRAFT_SHA256)
        self.assertEqual(PAYLOAD_DRAFT.count(b"@DESKTOP_VERSION@"), 1)

    def test_payload_reject_invalid_results(self):
        rows = [{"case": name, "expected": i == 0, "observed": i == 0, "matches": True}
                for i, name in enumerate(PAYLOAD_CASES)]
        prefix = (PAYLOAD_DIAGNOSTIC * 2).encode("utf-8")
        def output(value):
            return prefix + json.dumps(value).encode("utf-8") + b"\n"
        good = output(rows)
        for label, raw, stderr, rc in (
            ("exit", good, b"", 1), ("stderr", good, b"unexpected", 0),
            ("missing", b"", b"", 0), ("truncated", good[:-3], b"", 0),
            ("missing diagnostic", good[len(PAYLOAD_DIAGNOSTIC):], b"", 0),
            ("extra diagnostic", PAYLOAD_DIAGNOSTIC.encode() + good, b"", 0),
            ("trailing text", good + b"unexpected", b"", 0),
            ("second JSON", good + b"[]", b"", 0),
            ("invalid UTF8", good + b"\xff", b"", 0),
            ("duplicate key", good.replace(b'"matches": true', b'"matches": false, "matches": true', 1), b"", 0),
            ("missing case", output(rows[:-1]), b"", 0),
            ("duplicate case", output(rows[:-1] + [rows[0]]), b"", 0),
            ("extra case", output(rows + [rows[0]]), b"", 0),
            ("wrong order", output(rows[::-1]), b"", 0),
            ("wrong root", output({"cases": rows}), b"", 0),
        ):
            with self.subTest(label=label), self.assertRaises((ValueError, UnicodeError)):
                validate_payload_result(raw, stderr, rc)
        for i, key, value in ((0,"expected",1),(1,"observed",0),(0,"matches",1),
                              (0,"observed",False),(1,"expected",True),(1,"observed",True),
                              (0,"matches",False),(0,"case","invented"),(1,"extra",True)):
            bad = [dict(row) for row in rows]
            bad[i][key] = value
            with self.subTest(i=i,key=key,value=value), self.assertRaises(ValueError):
                validate_payload_result(output(bad), b"", 0)
        bad = [dict(row) for row in rows]
        del bad[0]["observed"]
        with self.assertRaises(ValueError):
            validate_payload_result(output(bad), b"", 0)

    def test_payload_source_binding(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            with self.assertRaises(FileNotFoundError):
                payload_sources(root)
            (root/"scripts").mkdir()
            (root/"scripts/test_release_payload_gate.py").write_bytes(b"not approved")
            with self.assertRaises(ValueError):
                payload_sources(root)

    def check_real_pytest_reports(self):
        # Реальный локальный pytest; версия фиксируется в выводе, не выдаётся за 9.2.0.
        import pytest
        print("LOCAL_PYTEST_VERSION",pytest.__version__,flush=True)
        cases=(
            ("pass",SUBTEST_PROBE,None),
            ("native_fail",SUBTEST_PROBE.replace("assert i < 2","assert i < 1"),"failure"),
            ("native_skip",SUBTEST_PROBE.replace("assert i < 2","if i == 1: pytest.skip('synthetic')"),"skipped"),
            ("unittest_fail",SUBTEST_PROBE.replace("self.assertLess(i, 3)","self.assertLess(i, 2)"),"failure"),
            ("unittest_skip",SUBTEST_PROBE.replace("self.assertLess(i, 3)","if i == 2: self.skipTest('synthetic')"),"skipped"),
        )
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            for label, code, marker in cases:
                with self.subTest(label=label):
                    name="test_probe_"+label+".py"
                    (root/name).write_text(code,encoding="utf-8")
                    report=root/(label+".xml")
                    proc=subprocess.run([sys.executable,"-I","-m","pytest","-q","-rs","--color=no","--import-mode=importlib","--junitxml="+str(report),name],cwd=root,env=gate_test_env(os.environ),stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=60)
                    log=proc.stdout.decode("utf-8","replace")
                    print("LOCAL_REAL_PYTEST",label,proc.returncode,log.strip().splitlines()[-1],flush=True)
                    if marker is None:
                        r=validate_pytest_result(report,log,proc.returncode,[name],["test_unittest","test_native"])
                        self.assertEqual((r["tests"],r["subtests"],r["junit_tests"]),(2,5,7))
                    else:
                        self.assertTrue(any(node.tag==marker for node in ET.parse(report).getroot().iter()))
                        with self.assertRaises(ValueError):
                            validate_pytest_result(report,log,proc.returncode)
                        with self.assertRaises(ValueError):
                            checked_junit(report,summary=(2,5))
if __name__=="__main__":
    if sys.argv[1:] == ["--real-pytest"]:
        unittest.main(argv=[sys.argv[0], "GateTests.check_real_pytest_reports"])
    else:
        print("LOCAL_REAL_PYTEST_NOT_RUN (use --real-pytest)", flush=True)
        unittest.main()
