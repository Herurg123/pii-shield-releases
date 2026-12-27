"""Локальные синтетические отрицательные проверки, без сети."""
import tempfile
import unittest
from pathlib import Path
from gate_rc6 import checked_junit, lock_check

class GateTests(unittest.TestCase):
    def run_xml(self, text, files=(), methods=()):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"report.xml";p.write_text(text,encoding="utf-8")
            return checked_junit(p,files,methods)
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
if __name__=="__main__":
    unittest.main()
