"""Synthetic-only tests; never inspect a real agent or private process."""
import ctypes as C
import errno
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import processaftercare as core

BOOT="aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa"
OTHER_BOOT="bbbbbbbb-bbbb-4bbb-bbbb-bbbbbbbbbbbb"
UID=501
PID=12345

def raw(pid=PID,unique=987654321,parent=100,state="sleeping",version=1,**changes):
    row=dict(pid=pid,uid=UID,unique_id=unique,start_sec=1234567,start_usec=123,
             parent_pid=parent,parent_unique_id=111,state=state,image_version=version)
    row.update(changes)
    return row

def stored(pid=PID,unique=987654321,parent=100,state="sleeping",rss=10_000_000,**changes):
    row=raw(pid,unique,parent,state,**changes)
    row.pop("image_version")
    row["rss_bytes"]=rss
    return row

class Fake:
    def __init__(self, observations, boot=BOOT):
        self.observations=observations
        self.boot=boot
    def boot_id(self): return self.boot
    def observe(self,pid,uid):
        return self.observations[pid]

class Logic(unittest.TestCase):
    def test_stable_identity_gets_rss(self):
        data=core.observe_pair(PID,UID,lambda pid:raw(),lambda pid:123456)
        self.assertEqual(data,("observed",stored(rss=123456),None))

    def test_double_esrch_not_live_observed(self):
        def gone(pid): raise core.Gone()
        self.assertEqual(core.observe_pair(PID,UID,gone,lambda pid:None),
                         ("not-live",None,None))

    def test_disappearance_during_sample_unknown(self):
        calls=iter([raw(),core.Gone()])
        def reader(pid):
            result=next(calls)
            if isinstance(result,Exception): raise result
            return result
        self.assertEqual(core.observe_pair(PID,UID,reader,lambda pid:None)[0],"unknown")

    def test_pid_reuse_during_sample_unknown(self):
        calls=iter([raw(),raw(unique=112)])
        self.assertEqual(core.observe_pair(PID,UID,lambda pid:next(calls),lambda pid:None)[0],"unknown")

    def test_exec_during_sample_unknown(self):
        calls=iter([raw(version=1),raw(version=2)])
        self.assertEqual(core.observe_pair(PID,UID,lambda pid:next(calls),lambda pid:None)[0],"unknown")

    def test_explicit_different_owner_unknown(self):
        asked=[]
        def task(pid):
            asked.append(pid)
            return 123
        self.assertEqual(core.observe_pair(PID,UID,lambda pid:raw(uid=99),task)[0],"unknown")
        self.assertEqual(asked,[])

    def test_task_unavailable_lifetime_still_observed(self):
        def task(pid): raise core.Fault("resource-unavailable")
        out=core.observe_pair(PID,UID,lambda pid:raw(),task)
        self.assertEqual(out,("observed",stored(rss=None),None))

    def test_identity_permission_failure_unknown(self):
        def denied(pid): raise core.Fault("metadata-unavailable")
        self.assertEqual(core.observe_pair(PID,UID,denied,lambda pid:None),
                         ("unknown",None,"metadata-unavailable"))

    def test_capture_requires_every_sample_live(self):
        code,report,receipt=core.capture_data(Fake({PID:("not-live",None,None)}),[PID],UID)
        self.assertEqual(code,2)
        self.assertIsNone(receipt)
        self.assertEqual(report["findings"][0]["ordinal"],1)

    def test_capture_and_same_lifetime(self):
        code,report,receipt=core.capture_data(Fake({PID:("observed",stored(),None)}),[PID],UID)
        self.assertEqual(code,0)
        self.assertEqual(report["status"],"captured")
        code,report=core.compare_data(Fake({PID:("observed",stored(parent=1),None)}),receipt,UID)
        self.assertEqual(code,1)
        row=report["results"][0]
        self.assertEqual(row["outcome"],"same-live")
        self.assertTrue(row["parent_changed"])
        self.assertTrue(row["ppid_one"])
        self.assertNotIn(str(PID),json.dumps(report))
        self.assertNotIn(BOOT,json.dumps(report))

    def test_pid_reused_same_boot(self):
        receipt=core.make_receipt(BOOT,UID,[stored()])
        code,report=core.compare_data(Fake({PID:("observed",stored(unique=123),None)}),receipt,UID)
        self.assertEqual((code,report["results"][0]["outcome"]),(0,"pid-reused"))

    def test_same_unique_inconsistent_start_unknown(self):
        receipt=core.make_receipt(BOOT,UID,[stored()])
        code,report=core.compare_data(Fake({PID:("observed",stored(start_usec=999),None)}),receipt,UID)
        self.assertEqual((code,report["results"][0]["outcome"]),(2,"unknown"))

    def test_not_live_does_not_claim_reaped(self):
        receipt=core.make_receipt(BOOT,UID,[stored()])
        code,report=core.compare_data(Fake({PID:("not-live",None,None)}),receipt,UID)
        self.assertEqual((code,report["results"][0]["outcome"]),(0,"not-live-observed"))
        self.assertNotIn("reaped",json.dumps(report))

    def test_unknown_has_precedence(self):
        receipt=core.make_receipt(BOOT,UID,[stored(),stored(pid=PID+1,unique=987654322)])
        f=Fake({PID:("observed",stored(),None),PID+1:("unknown",None,"metadata-unavailable")})
        code,report=core.compare_data(f,receipt,UID)
        self.assertEqual(code,2)

    def test_wrong_boot_and_owner_rejected(self):
        receipt=core.make_receipt(BOOT,UID,[stored()])
        for backend,uid in [(Fake({},OTHER_BOOT),UID),(Fake({}),UID+1)]:
            with self.assertRaises(core.Fault):
                core.compare_data(backend,receipt,uid)

    def test_receipt_checksum_detects_edit(self):
        receipt=core.make_receipt(BOOT,UID,[stored()])
        receipt["samples"][0]["pid"]=PID+7
        with self.assertRaises(core.Fault):
            core.parse_receipt(core.canonical(receipt))

    def test_receipt_strict_duplicate_keys_and_numbers(self):
        for data in (b'{"schema_version":1,"schema_version":1}',b'{"x":NaN}',b'{"x":1e99}',b'not-json'):
            with self.assertRaises(core.Fault):
                core.parse_receipt(data)

    def test_receipt_invalid_sample_and_duplicate_pid(self):
        for samples in ([stored(pid=True)],[stored(start_usec=1000000)],
                        [stored(),stored()],[stored(uid=UID+1)]):
            with self.assertRaises(core.Fault):
                core.make_receipt(BOOT,UID,samples)

    def test_boot_changed_during_observation_unknown(self):
        class BootFlip(Fake):
            def __init__(self):
                super().__init__({PID:("observed",stored(),None)})
                self.calls=0
            def boot_id(self):
                self.calls+=1
                return BOOT if self.calls==1 else OTHER_BOOT
        with self.assertRaises(core.Fault):
            core.capture_data(BootFlip(),[PID],UID)

    def test_zombie_is_not_capture_eligible(self):
        code,report,receipt=core.capture_data(Fake({PID:("observed",stored(state="zombie",rss=None),None)}),[PID],UID)
        self.assertEqual(code,2)
        self.assertIsNone(receipt)

    def test_zombie_visible_in_kernel_not_live_rss(self):
        receipt=core.make_receipt(BOOT,UID,[stored()])
        code,report=core.compare_data(Fake({PID:("observed",stored(state="zombie",rss=None),None)}),receipt,UID)
        self.assertEqual((code,report["results"][0]["outcome"]),(1,"same-zombie"))

    def test_bounds_rejected_before_observing(self):
        for pids in ([],[1],[True],[2**31],list(range(2,132)),[PID,PID]):
            with self.assertRaises(core.Fault):
                core.capture_data(Fake({}),pids,UID)
        with self.assertRaises(core.Fault):
            core.parse_receipt(b"x"*(core.MAX_RECEIPT+1))

    def test_native_metadata_abi_offsets(self):
        self.assertEqual(core.BsdInfo.words.offset,0)
        self.assertEqual(core.BsdInfo.start_sec.offset,120)
        self.assertEqual(core.BsdInfo.start_usec.offset,128)
        self.assertEqual(core.UniqueInfo.unique_id.offset,16)
        self.assertEqual(core.UniqueInfo.parent_unique_id.offset,24)
        self.assertEqual(core.UniqueInfo.idversion.offset,32)
        self.assertEqual(core.CombinedInfo.unique.offset,136)
        self.assertEqual(C.sizeof(core.TaskInfo),96)

    def test_native_short_or_errno_is_not_disappearance(self):
        backend=core.Darwin.__new__(core.Darwin)
        for result,err in ((0,errno.EPERM),(0,errno.EINVAL),(1,errno.ESRCH)):
            def proc(*args, result=result,err=err):
                C.set_errno(err)
                return result
            backend.proc=proc
            with self.assertRaises(core.Fault):
                backend.query(PID,18,core.CombinedInfo)
        def gone(*args):
            C.set_errno(errno.ESRCH)
            return 0
        backend.proc=gone
        with self.assertRaises(core.Gone):
            backend.query(PID,18,core.CombinedInfo)


    def test_duplicate_kernel_identity_and_self_parent_rejected(self):
        for samples in (
            [stored(), stored(pid=PID+1)],
            [stored(parent=PID)],
            [stored(parent_unique_id=987654321)],
        ):
            with self.assertRaises(core.Fault):
                core.make_receipt(BOOT,UID,samples)

    def test_duplicate_current_unique_ids_fail_closed(self):
        receipt=core.make_receipt(BOOT,UID,[stored(),stored(pid=PID+1,unique=987654322)])
        f=Fake({PID:("observed",stored(unique=99),None),
                PID+1:("observed",stored(pid=PID+1,unique=99),None)})
        with self.assertRaises(core.Fault):
            core.compare_data(f,receipt,UID)

    def test_information_options_cannot_skip_capture_or_verify(self):
        for args in (
            ["--version","capture","--pid","12345","--receipt","/synthetic/path"],
            ["capture","--help","--pid","12345","--receipt","/synthetic/path"],
            ["capture","-hh","--pid","12345","--receipt","/synthetic/path"],
            ["verify","-hfoo","--receipt","/synthetic/path"],
        ):
            proc=subprocess.run([sys.executable,"-B",str(Path(core.__file__).resolve()),*args],
                                capture_output=True,text=True,timeout=3)
            self.assertEqual(proc.returncode,2,args)
            self.assertNotIn("/synthetic/path",proc.stderr+proc.stdout)

    def test_cli_invalid_selection_does_not_touch_native_api(self):
        from contextlib import redirect_stdout,redirect_stderr
        for args in (
            ["capture","--p","12345","--receipt","/synthetic/path"],
            ["capture","--pid","1_234","--receipt","/synthetic/path"],
            ["capture","--pid","+12345","--receipt","/synthetic/path"],
            ["capture","--pid","12345","--receipt","/synthetic/path","--receipt","/synthetic/path2"],
        ):
            with patch("processaftercare.Darwin") as native, redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as exit_code:
                    core.main(args)
                self.assertEqual(exit_code.exception.code,2)
                native.assert_not_called()

@unittest.skipUnless(sys.platform=="darwin" and os.uname().machine=="arm64" and os.getuid()!=0,"Arm64 macOS only")
class NativeAndFiles(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="aftercare-fixture-")
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name).resolve()
        self.receipt=self.root/"receipt.json"

    def test_atomic_no_overwrite_and_private(self):
        data=core.canonical(core.make_receipt(BOOT,UID,[stored()]))
        core.write_receipt(self.receipt,data)
        self.assertEqual(self.receipt.stat().st_mode&0o777,0o600)
        self.assertEqual(self.receipt.stat().st_nlink,1)
        actual,stamp=core.read_receipt(self.receipt)
        self.assertEqual(actual["checksum"],json.loads(data)["checksum"])
        with self.assertRaises((core.Fault,OSError)):
            core.write_receipt(self.receipt,core.canonical(core.make_receipt(BOOT,UID,[stored(unique=123)])))
        self.assertEqual(self.receipt.read_bytes(),data)

    def test_invalid_receipt_bytes_are_not_published(self):
        for data in (b"not-json", b"{}", b'{"schema_version":1}'):
            with self.assertRaises(core.Fault):
                core.write_receipt(self.receipt,data)
            self.assertFalse(self.receipt.exists())
            self.assertEqual(list(self.root.iterdir()),[])

    def test_symlink_fifo_and_hardlink_refused(self):
        self.receipt.symlink_to(self.root/"absent")
        with self.assertRaises((core.Fault,OSError)): core.write_receipt(self.receipt,core.canonical(core.make_receipt(BOOT,UID,[stored(unique=123)])))
        self.receipt.unlink()
        os.mkfifo(self.receipt,0o600)
        with self.assertRaises((core.Fault,OSError)): core.read_receipt(self.receipt)
        self.receipt.unlink()
        self.receipt.write_text("synthetic"); self.receipt.chmod(0o600)
        os.link(self.receipt,self.root/"alias")
        with self.assertRaises((core.Fault,OSError)): core.read_receipt(self.receipt)

    def test_acl_private_parent_rejected(self):
        subprocess.run(["/bin/chmod","+a","everyone allow read,file_inherit",str(self.root)],check=True)
        try:
            with self.assertRaises(core.Fault): core.write_receipt(self.receipt,core.canonical(core.make_receipt(BOOT,UID,[stored()])))
            self.assertFalse(self.receipt.exists())
        finally:
            subprocess.run(["/bin/chmod","-N",str(self.root)],check=True)

    def test_receipt_acl_rejected_even_0600(self):
        data=core.canonical(core.make_receipt(BOOT,UID,[stored()]))
        core.write_receipt(self.receipt,data)
        subprocess.run(["/bin/chmod","+a","everyone allow read",str(self.receipt)],check=True)
        self.assertEqual(self.receipt.stat().st_mode&0o777,0o600)
        with self.assertRaises(core.Fault): core.read_receipt(self.receipt)

    def test_receipt_replacement_detected(self):
        data=core.canonical(core.make_receipt(BOOT,UID,[stored()]))
        core.write_receipt(self.receipt,data)
        _,stamp=core.read_receipt(self.receipt)
        self.receipt.rename(self.root/"old")
        core.write_receipt(self.receipt,data)
        with self.assertRaises(core.Fault): core.check_stamp(self.receipt,stamp)

    def test_atomic_failure_leaves_no_published_path(self):
        data=core.canonical(core.make_receipt(BOOT,UID,[stored()]))
        with patch("processaftercare.os.fsync",side_effect=OSError(errno.EIO,"synthetic")):
            with self.assertRaises(OSError):
                core.write_receipt(self.receipt,data)
        self.assertFalse(self.receipt.exists())
        self.assertEqual(list(self.root.iterdir()),[])

    def test_parent_symlink_and_public_mode_rejected(self):
        alias=self.root/"link"
        alias.symlink_to(self.root,target_is_directory=True)
        data=core.canonical(core.make_receipt(BOOT,UID,[stored()]))
        with self.assertRaises((core.Fault,OSError)):
            core.write_receipt(alias/"receipt",data)
        self.root.chmod(0o755)
        try:
            with self.assertRaises(core.Fault): core.write_receipt(self.receipt,data)
        finally:
            self.root.chmod(0o700)

    def test_unreaped_fixture_never_claimed_reaped(self):
        child=subprocess.Popen([sys.executable,"-c",
                                "import select,sys; select.select([sys.stdin],[],[],5)"],
                               stdin=subprocess.PIPE,stdout=subprocess.PIPE)
        try:
            native=core.Darwin()
            code,report,receipt=core.capture_data(native,[child.pid],os.getuid())
            self.assertEqual(code,0,report)
            child.stdin.close()
            child.stdout.read()  # EOF means child stopped writing, no wait/reap yet.
            code,report=core.compare_data(native,receipt,os.getuid())
            self.assertIn(code,(0,1),report)
            self.assertIn(report["results"][0]["outcome"],("not-live-observed","same-zombie","same-exiting"))
            self.assertNotIn("reaped",json.dumps(report))
        finally:
            if not child.stdin.closed: child.stdin.close()
            child.stdout.close()
            child.wait(timeout=7)

    def test_explicit_controlled_child_lifetime(self):
        child=subprocess.Popen([sys.executable,"-c","import time; time.sleep(2)"])
        try:
            native=core.Darwin()
            code,report,receipt=core.capture_data(native,[child.pid],os.getuid())
            self.assertEqual(code,0,report)
            self.assertEqual(core.compare_data(native,receipt,os.getuid())[0],1)
            child.wait(timeout=5)
            code,report=core.compare_data(native,receipt,os.getuid())
            self.assertEqual(code,0,report)
            self.assertEqual(report["results"][0]["outcome"],"not-live-observed")
        finally:
            child.wait(timeout=5)

if __name__=="__main__":
    unittest.main()
