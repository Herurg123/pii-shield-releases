"""Migration test using exact frozen application modules, not mocked old metadata.
Call in separate clean processes with the approved PyInstaller environment.
The caller must verify the old release ZIP by fixed size/SHA256 and the new EXE
against the independent build manifest before extracting/importing either.
"""
import hashlib
import importlib.abc
import importlib.util
import json
from pathlib import Path
import sys
from unittest.mock import patch
from PyInstaller.archive.readers import CArchiveReader

OLD_TEXT="Почта: sample@example.test. альфа бета"
def need(ok,msg):
    if not ok: raise ValueError(msg)
def hashes(root):
    return {p.relative_to(root).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in root.rglob("*") if p.is_file()}
def is_app(n):
    return n=="pii_shield" or n.startswith("pii_shield.") or n=="pii_shield_windows" or n.startswith("pii_shield_windows.")
class FrozenApp(importlib.abc.MetaPathFinder,importlib.abc.Loader):
    def __init__(self,exe):
        self.payload=exe.parent
        self.archive=CArchiveReader(str(exe)).open_embedded_archive("PYZ.pyz")
    def find_spec(self,fullname,path=None,target=None):
        if not is_app(fullname): return None
        need(fullname in self.archive.toc,"Fallback to source prohibited")
        spec=importlib.util.spec_from_loader(fullname,self,is_package=self.archive.toc[fullname][0]==1)
        spec.origin=str(self.payload/"_internal"/Path(*fullname.split(".")))
        return spec
    def create_module(self,spec): return None
    def exec_module(self,module):
        module.__file__=module.__spec__.origin
        exec(self.archive.extract(module.__name__),module.__dict__)
def main():
    mode,exe,workspace=sys.argv[1:]
    exe,root=Path(exe).resolve(),Path(workspace).resolve()
    need(not any(is_app(n) for n in sys.modules),"Application already loaded")
    sys.meta_path.insert(0,FrozenApp(exe))
    from pii_shield_windows.engine import ScopedDocsMaskedProbe, fingerprint
    from pii_shield_windows.portable import PortableStore, StorageError, recover_missing_primary
    from pii_shield_windows import __version__
    need(__version__==("0.20.014" if mode=="old" else "0.20.015"),"Wrong frozen version")
    if mode=="old":
        root.mkdir(exist_ok=False)
        store=PortableStore(root/"old","old-password")
        key=store.add_project("Synthetic migration")
        source={"format":".paste","path":"","text":OLD_TEXT,"sha256":fingerprint(OLD_TEXT.encode("utf-8"))}
        analysis=ScopedDocsMaskedProbe().scan(key,source)
        store.mutate(lambda s:s["projects"][0].update(source=source,analysis=analysis,review_decisions=[{"kind":"manual:selection","value":"альфа","action":"mask"}]))
        store.backup(root/"migration.pii")
        from pii_shield_windows.manual_review import effective_analysis
        a,_=effective_analysis(store.state["projects"][0])
        (root/"expected.json").write_text(json.dumps({"masked":a["masked"],"vault":a["vault"],"project":key,"backup_sha256":hashlib.sha256((root/"migration.pii").read_bytes()).hexdigest()},ensure_ascii=False),encoding="utf-8")
        (root/"old-hashes.json").write_text(json.dumps(hashes(root/"old"),sort_keys=True),encoding="utf-8")
        print("OLD_FROZEN_ENCRYPTED_FIXTURE_CREATED")
    elif mode=="new":
        before=hashes(root/"old")
        need(before==json.loads((root/"old-hashes.json").read_text(encoding="utf-8")),"Old fixture changed")
        expected=json.loads((root/"expected.json").read_text(encoding="utf-8"))
        archive=root/"migration.pii"; backup_hash=hashlib.sha256(archive.read_bytes()).hexdigest()
        need(backup_hash==expected["backup_sha256"],"Backup changed before migration")
        from pii_shield_windows.manual_review import effective_analysis
        with patch.object(ScopedDocsMaskedProbe,"scan",side_effect=AssertionError("Unexpected rescan")):
            new=PortableStore(root/"new","new-password")
            new.restore_backup(archive,archive_password="old-password")
            project=new.state["projects"][0]
            a,_=effective_analysis(project)
            need(project["id"]==expected["project"] and a["masked"]==expected["masked"] and a["vault"]==expected["vault"],"Migration changed tags or vault")
            restored=ScopedDocsMaskedProbe().restore(project["id"],dict(a,source_text=project["source"]["text"]),a["masked"],mode="original")
            need(restored["substitutions_ok"] and restored["restored"]==OLD_TEXT,"Original not restored exactly")
            snapshot=new.snapshot()
            need(PortableStore(root/"new","new-password").snapshot()==snapshot,"Reopen changed state")
            new.backup(root/"new-backup.pii")
            recovery=PortableStore(root/"recovered","recovery-password")
            recovery.restore_backup(root/"new-backup.pii",archive_password="new-password")
            need(effective_analysis(recovery.current())[0]["masked"]==expected["masked"],"New backup not recoverable")
            recovery.rename(recovery.current()["id"],"Synthetic renamed")
            previous=recovery.backup_path.read_bytes()
            recovery.path.unlink()
            try:
                recover_missing_primary(recovery.root,"wrong-password")
            except StorageError:
                pass
            else:
                raise ValueError("Wrong password accepted")
            need(not recovery.path.exists() and recovery.backup_path.read_bytes()==previous,"Wrong password modified store")
            recover_missing_primary(recovery.root,"recovery-password")
            reopened=PortableStore(recovery.root,"recovery-password")
            need(effective_analysis(reopened.current())[0]["masked"]==expected["masked"] and recovery.backup_path.read_bytes()==previous,"Recovery changed tags or backup")
            need(hashes(root/"old")==before and hashlib.sha256(archive.read_bytes()).hexdigest()==backup_hash,"Migration modified old input")
        print("OLD_TO_NEW_FROZEN_MIGRATION_PASS")
    else:
        raise ValueError("Invalid mode")
if __name__=="__main__": main()
