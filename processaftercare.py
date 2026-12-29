"""Explicit-PID, same-boot process lifetime evidence on Apple silicon macOS."""
import argparse
from contextlib import contextmanager
import ctypes as C
import errno
import hashlib
import hmac
import json
import os
import secrets
import stat
import sys
import time
import uuid

VERSION = "0.1.0"
MAX_PID = 2**31-1
MAX_U64 = 2**64-1
MAX_PIDS = 128
MAX_RECEIPT = 128*1024
LIVE_STATES = ("running", "sleeping", "stopped")
STATES = LIVE_STATES + ("exiting", "zombie")
RAW_FIELDS = ("pid", "uid", "unique_id", "start_sec", "start_usec", "parent_pid",
              "parent_unique_id", "state", "image_version")
SAMPLE_FIELDS = tuple(x for x in RAW_FIELDS if x!="image_version") + ("rss_bytes",)


class Fault(Exception):
    """A static, redaction-safe failure code."""
    def __init__(self, code):
        self.code=code


class Gone(Exception):
    """Explicit ESRCH from the native live-process query."""


def require(ok,code):
    if not ok:
        raise Fault(code)


def integer(value,low=0,high=MAX_U64):
    return type(value) is int and low<=value<=high


def boot_valid(value):
    if not isinstance(value,str):
        return False
    try:
        ident=uuid.UUID(value)
        return str(ident)==value and ident.int!=0
    except (ValueError,AttributeError):
        return False


def valid_pids(pids):
    require(isinstance(pids,list) and 0<len(pids)<=MAX_PIDS and
            all(integer(pid,2,MAX_PID) for pid in pids), "invalid-pids")
    require(len(set(pids))==len(pids),"duplicate-pid")


def validate_identity(row,*,raw=False):
    require(isinstance(row,dict) and set(row)==set(RAW_FIELDS if raw else SAMPLE_FIELDS),
            "invalid-identity")
    require(integer(row["pid"],2,MAX_PID) and integer(row["uid"],1,2**32-1)
            and integer(row["unique_id"],1,MAX_U64) and integer(row["start_sec"],1,MAX_U64)
            and integer(row["start_usec"],0,999999) and integer(row["parent_pid"],0,MAX_PID)
            and integer(row["parent_unique_id"]) and row["state"] in STATES
            and row["parent_pid"]!=row["pid"] and row["parent_unique_id"]!=row["unique_id"],
            "invalid-identity")
    if raw:
        require(integer(row["image_version"],-2**31,2**31-1),"invalid-identity")
    else:
        require(row["rss_bytes"] is None or integer(row["rss_bytes"]),"invalid-resource")
        require(row["state"] not in ("exiting","zombie") or row["rss_bytes"] is None,
                "invalid-resource")
    return row


def lifetime(row):
    return tuple(row[field] for field in ("pid","uid","unique_id","start_sec","start_usec"))


def observe_pair(pid,uid,read_identity,read_task):
    """Bracket optional RSS with two explicit same-lifetime native observations."""
    try:
        first=read_identity(pid)
    except Gone:
        try:
            read_identity(pid)
        except Gone:
            return "not-live",None,None
        except Fault as exc:
            return "unknown",None,exc.code
        return "unknown",None,"identity-changing"
    except Fault as exc:
        return "unknown",None,exc.code
    try:
        validate_identity(first,raw=True)
        require(first["pid"]==pid and first["uid"]==uid,"identity-not-owned")
        rss=None
        if first["state"] in LIVE_STATES:
            try:
                rss=read_task(pid)
                if not integer(rss):
                    rss=None
            except (Fault,Gone):
                pass
        try:
            second=read_identity(pid)
        except Gone:
            raise Fault("identity-changing") from None
        validate_identity(second,raw=True)
        require(second["pid"]==pid and second["uid"]==uid,"identity-not-owned")
        require(lifetime(first)==lifetime(second) and
                first["image_version"]==second["image_version"],"identity-changing")
        sample={k:second[k] for k in SAMPLE_FIELDS if k!="rss_bytes"}
        sample["rss_bytes"]=rss if second["state"] in LIVE_STATES and first["state"] in LIVE_STATES else None
        validate_identity(sample)
        return "observed",sample,None
    except Fault as exc:
        return "unknown",None,exc.code


# XNU proc_info.h and proc_info_private.h. Only explicit requested PIDs.
# The combined BSD structure includes fixed process names and executable UUID;
# these fields are never extracted, retained, or printed. It contains no argv/env.
class BsdInfo(C.Structure):
    _fields_=[("words",C.c_uint32*12),("comm",C.c_char*16),("name",C.c_char*32),
              ("tail",C.c_uint32*6),("start_sec",C.c_uint64),("start_usec",C.c_uint64)]

class UniqueInfo(C.Structure):
    _fields_=[("uuid",C.c_uint8*16),("unique_id",C.c_uint64),("parent_unique_id",C.c_uint64),
              ("idversion",C.c_int32),("original_parent_version",C.c_int32),
              ("reserved",C.c_uint64*2)]

class CombinedInfo(C.Structure):
    _fields_=[("bsd",BsdInfo),("unique",UniqueInfo)]

class TaskInfo(C.Structure):
    _fields_=[("times",C.c_uint64*6),("counts",C.c_int32*12)]


class Darwin:
    """Known-layout Apple silicon macOS adapter; unknown ABI fails closed."""
    def __init__(self):
        require(sys.platform=="darwin" and os.uname().machine=="arm64" and
                C.sizeof(C.c_void_p)==8 and C.sizeof(BsdInfo)==136 and
                C.sizeof(UniqueInfo)==56 and C.sizeof(CombinedInfo)==192 and
                C.sizeof(TaskInfo)==96 and BsdInfo.words.offset==0 and
                BsdInfo.start_sec.offset==120 and BsdInfo.start_usec.offset==128 and
                UniqueInfo.unique_id.offset==16 and UniqueInfo.parent_unique_id.offset==24 and
                UniqueInfo.idversion.offset==32 and CombinedInfo.unique.offset==136,
                "unsupported-platform")
        require(os.getuid()!=0 and os.getuid()==os.geteuid(),"unprivileged-user-required")
        self.uid=os.getuid()
        try:
            lib=C.CDLL(None,use_errno=True)
            self.proc=lib.proc_pidinfo
            self.proc.argtypes=[C.c_int,C.c_int,C.c_uint64,C.c_void_p,C.c_int]
            self.proc.restype=C.c_int
            self.ctl=lib.sysctlbyname
            self.ctl.argtypes=[C.c_char_p,C.c_void_p,C.POINTER(C.c_size_t),C.c_void_p,C.c_size_t]
            self.ctl.restype=C.c_int
        except (OSError,AttributeError):
            raise Fault("metadata-api-unavailable") from None

    def boot_id(self):
        buf=C.create_string_buffer(37)
        size=C.c_size_t(len(buf))
        require(self.ctl(b"kern.bootsessionuuid",buf,C.byref(size),None,0)==0 and
                size.value==37 and buf.raw[-1:]==b"\0","boot-identity-unavailable")
        try:
            value=buf.value.decode("ascii").lower()
        except UnicodeError:
            raise Fault("boot-identity-unavailable") from None
        require(boot_valid(value),"boot-identity-unavailable")
        return value

    def query(self,pid,flavor,layout):
        require(integer(pid,2,MAX_PID),"invalid-pids")
        value=layout()
        C.set_errno(0)
        result=self.proc(pid,flavor,0,C.byref(value),C.sizeof(value))
        error=C.get_errno()
        if result<=0 and error==errno.ESRCH:
            raise Gone()
        require(result==C.sizeof(value),"metadata-unavailable")
        return value

    def identity(self,pid):
        # Flavor 18 is XNU's combined BSD + unique-ID metadata snapshot.
        value=self.query(pid,18,CombinedInfo)
        bsd,un=value.bsd,value.unique
        flags,status,returned,ppid,uid,ruid,suid=(bsd.words[i] for i in (0,1,3,4,5,7,9))
        require(returned==pid and uid==ruid==suid==self.uid and not flags&1,"identity-not-owned")
        state={2:"running",3:"sleeping",4:"stopped",5:"zombie"}.get(status)
        require(state is not None,"metadata-unavailable")
        if flags&4 and state!="zombie":
            state="exiting"
        row=dict(pid=returned,uid=uid,unique_id=un.unique_id,start_sec=bsd.start_sec,
                 start_usec=bsd.start_usec,parent_pid=ppid,parent_unique_id=un.parent_unique_id,
                 state=state,image_version=un.idversion)
        return validate_identity(row,raw=True)

    def task(self,pid):
        # Flavor 4 contains resident size and other numeric counters only.
        return self.query(pid,4,TaskInfo).times[1]

    def observe(self,pid,uid):
        require(uid==self.uid,"identity-not-owned")
        return observe_pair(pid,uid,self.identity,self.task)


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def unique_keys(pairs):
    result={}
    for k,v in pairs:
        require(k not in result,"duplicate-json-key")
        result[k]=v
    return result


def bad_number(_):
    raise Fault("invalid-json-number")


def parse_int(raw):
    require(len(raw)<=21,"invalid-json-number")
    return int(raw)


def body_valid(body):
    require(isinstance(body,dict) and set(body)=={"schema_version","boot_id","uid","captured_at_unix_ns","samples"}
            and type(body["schema_version"]) is int and body["schema_version"]==1
            and boot_valid(body["boot_id"]) and integer(body["uid"],1,2**32-1)
            and integer(body["captured_at_unix_ns"],1,MAX_U64)
            and isinstance(body["samples"],list) and 0<len(body["samples"])<=MAX_PIDS,
            "invalid-receipt")
    pids=[]
    unique_ids=set()
    for row in body["samples"]:
        validate_identity(row)
        require(row["uid"]==body["uid"] and row["state"] in LIVE_STATES,"invalid-receipt")
        pids.append(row["pid"])
        require(row["unique_id"] not in unique_ids,"duplicate-process-identity")
        unique_ids.add(row["unique_id"])
    valid_pids(pids)


def make_receipt(boot,uid,samples):
    body=dict(schema_version=1,boot_id=boot,uid=uid,captured_at_unix_ns=time.time_ns(),samples=samples)
    body_valid(body)
    return dict(body,checksum=hashlib.sha256(canonical(body)).hexdigest())


def parse_receipt(data):
    require(isinstance(data,bytes) and 0<len(data)<=MAX_RECEIPT,"invalid-receipt-size")
    try:
        value=json.loads(data.decode("utf-8"),object_pairs_hook=unique_keys,parse_int=parse_int,
                         parse_float=bad_number,parse_constant=bad_number)
    except (ValueError,UnicodeError,RecursionError):
        raise Fault("invalid-json") from None
    require(isinstance(value,dict) and set(value)=={"schema_version","boot_id","uid",
              "captured_at_unix_ns","samples","checksum"},"invalid-receipt")
    checksum=value["checksum"]
    require(isinstance(checksum,str) and len(checksum)==64 and
            all(c in "0123456789abcdef" for c in checksum),"invalid-receipt")
    body={k:v for k,v in value.items() if k!="checksum"}
    body_valid(body)
    require(hmac.compare_digest(checksum,hashlib.sha256(canonical(body)).hexdigest()),"checksum-mismatch")
    return value


def report(status,**fields):
    return dict(schema_version=1,status=status,**fields)


def stable_boot(native,expected=None):
    value=native.boot_id()
    require(boot_valid(value),"boot-identity-unavailable")
    if expected is not None:
        require(value==expected,"boot-mismatch")
    return value


def capture_data(native,pids,uid):
    valid_pids(pids)
    require(integer(uid,1,2**32-1),"unprivileged-user-required")
    boot=stable_boot(native)
    samples=[]
    issues=[]
    for ordinal,pid in enumerate(pids,1):
        status,sample,reason=native.observe(pid,uid)
        if status!="observed":
            issues.append(dict(ordinal=ordinal,code=reason or "not-live-at-capture"))
        else:
            validate_identity(sample)
            require(sample["pid"]==pid and sample["uid"]==uid,"identity-not-owned")
            if sample["state"] not in LIVE_STATES:
                issues.append(dict(ordinal=ordinal,code="not-live-at-capture"))
            else:
                samples.append(sample)
    stable_boot(native,boot)
    if issues:
        return 2,report("incomplete",checked=len(pids),findings=issues),None
    return 0,report("captured",checked=len(pids),findings=[]),make_receipt(boot,uid,samples)


def compare_data(native,receipt,uid):
    # Also validate callers invoking the pure comparison API directly.
    receipt=parse_receipt(canonical(receipt))
    require(receipt["uid"]==uid,"receipt-owner-mismatch")
    boot=stable_boot(native,receipt["boot_id"])
    rows=[]
    current_unique_ids=set()
    for ordinal,old in enumerate(receipt["samples"],1):
        status,current,reason=native.observe(old["pid"],uid)
        row=dict(ordinal=ordinal,captured_rss_bytes=old["rss_bytes"])
        if status=="not-live":
            row["outcome"]="not-live-observed"
        elif status!="observed":
            row.update(outcome="unknown",issue=reason or "metadata-unavailable")
        else:
            validate_identity(current)
            require(current["pid"]==old["pid"] and current["uid"]==uid,"identity-not-owned")
            require(current["unique_id"] not in current_unique_ids,"duplicate-process-identity")
            current_unique_ids.add(current["unique_id"])
            if current["unique_id"]!=old["unique_id"]:
                row["outcome"]="pid-reused"
            elif lifetime(old)!=lifetime(current):
                row.update(outcome="unknown",issue="identity-inconsistent")
            else:
                row["outcome"]=("same-zombie" if current["state"]=="zombie" else
                                "same-exiting" if current["state"]=="exiting" else "same-live")
                row["parent_changed"]=(old["parent_pid"],old["parent_unique_id"])!=(
                                         current["parent_pid"],current["parent_unique_id"])
                row["ppid_one"]=current["parent_pid"]==1
                row["current_rss_bytes"]=current["rss_bytes"]
        rows.append(row)
    stable_boot(native,boot)
    outcomes={row["outcome"] for row in rows}
    code=2 if "unknown" in outcomes else 1 if outcomes&{"same-live","same-zombie","same-exiting"} else 0
    return code,report(("no-same-live-observed","same-instance-present","incomplete")[code],
                       checked=len(rows),results=rows)


# Private receipt IO. No process configuration/log/env/files are opened.
def mark(st):
    return (st.st_dev,st.st_ino,st.st_mode,st.st_uid,st.st_nlink,st.st_size,st.st_mtime_ns,st.st_ctime_ns)


@contextmanager
def parent_file(path):
    path=os.fspath(path)
    require(isinstance(path,str) and path.startswith("/") and len(os.fsencode(path))<=1023
            and "\0" not in path,"invalid-receipt-path")
    parts=path[1:].split("/")
    require(2<=len(parts)<=64 and all(p not in ("",".","..") and len(os.fsencode(p))<=255 for p in parts),
            "invalid-receipt-path")
    flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_NONBLOCK
    fd=os.open("/",flags)
    try:
        for part in parts[:-1]:
            nxt=os.open(part,flags,dir_fd=fd)
            os.close(fd)
            fd=nxt
        private_check(fd,directory=True)
        yield fd,parts[-1]
    finally:
        os.close(fd)


def private_check(fd,*,directory=False):
    record=os.fstat(fd)
    allowed=(0o500,0o700) if directory else (0o400,0o600)
    require((stat.S_ISDIR(record.st_mode) if directory else stat.S_ISREG(record.st_mode))
            and record.st_uid==os.getuid() and stat.S_IMODE(record.st_mode) in allowed,
            "receipt-permissions")
    if not directory:
        require(record.st_nlink==1,"receipt-linked")
    # macOS ACLs can grant access despite 0600. Refuse any extended ACL.
    try:
        lib=C.CDLL(None,use_errno=True)
        get_acl=lib.acl_get_fd_np
        get_acl.argtypes=[C.c_int,C.c_int]
        get_acl.restype=C.c_void_p
        free_acl=lib.acl_free
        free_acl.argtypes=[C.c_void_p]
        free_acl.restype=C.c_int
        C.set_errno(0)
        acl=get_acl(fd,0x00000100)
        error=C.get_errno()
    except (OSError,AttributeError,TypeError,ValueError):
        raise Fault("receipt-acl-unavailable") from None
    if acl:
        try:
            raise Fault("receipt-acl-present")
        finally:
            free_acl(acl)
    require(error==errno.ENOENT,"receipt-acl-unavailable")
    return record


def read_bytes(fd,limit):
    data=bytearray()
    while len(data)<=limit:
        part=os.read(fd,min(16384,limit+1-len(data)))
        if not part:
            break
        data.extend(part)
    require(len(data)<=limit,"invalid-receipt-size")
    return bytes(data)


def read_receipt(path):
    with parent_file(path) as (parent,name):
        before=os.stat(name,dir_fd=parent,follow_symlinks=False)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and
                0<before.st_size<=MAX_RECEIPT,"invalid-receipt-file")
        fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent)
        try:
            first=private_check(fd)
            require(mark(first)==mark(before),"receipt-changed")
            data=read_bytes(fd,MAX_RECEIPT)
            require(len(data)==first.st_size and mark(private_check(fd))==mark(first)
                    and mark(os.stat(name,dir_fd=parent,follow_symlinks=False))==mark(first),
                    "receipt-changed")
            stamp=(mark(os.fstat(parent))[:2],mark(first))
            with parent_file(path) as (reopened,entry):
                require(mark(os.fstat(reopened))[:2]==stamp[0] and
                        mark(os.stat(entry,dir_fd=reopened,follow_symlinks=False))==stamp[1],
                        "receipt-changed")
        finally:
            os.close(fd)
    return parse_receipt(data),stamp


def check_stamp(path,expected):
    _,actual=read_receipt(path)
    require(actual==expected,"receipt-changed")


def write_receipt(path,data):
    # The low-level writer, not only the CLI, must reject malformed evidence
    # before any temp file or destination is created.
    parse_receipt(data)
    with parent_file(path) as (parent,name):
        parent_id=mark(os.fstat(parent))[:2]
        temp=".processaftercare-"+secrets.token_hex(16)+".tmp"
        fd=os.open(temp,os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=parent)
        created=mark(os.fstat(fd))[:2]
        temp_present=True
        try:
            os.fchmod(fd,0o600)
            private_check(fd)
            pending=memoryview(data)
            while pending:
                n=os.write(fd,pending)
                require(n>0,"receipt-output-failed")
                pending=pending[n:]
            os.fsync(fd)
            os.lseek(fd,0,os.SEEK_SET)
            require(hmac.compare_digest(read_bytes(fd,MAX_RECEIPT),data),"receipt-output-changed")
            require(mark(os.stat(temp,dir_fd=parent,follow_symlinks=False))==mark(private_check(fd)),
                    "receipt-output-changed")
            # Publish a complete inode without overwriting an existing path.
            os.link(temp,name,src_dir_fd=parent,dst_dir_fd=parent,follow_symlinks=False)
            require(mark(os.stat(name,dir_fd=parent,follow_symlinks=False))[:2]==created and
                    mark(os.stat(temp,dir_fd=parent,follow_symlinks=False))[:2]==created,
                    "receipt-output-changed")
            os.unlink(temp,dir_fd=parent)
            temp_present=False
            os.fsync(parent)
            finished=private_check(fd)
            os.lseek(fd,0,os.SEEK_SET)
            require(hmac.compare_digest(read_bytes(fd,MAX_RECEIPT),data) and
                    mark(private_check(fd))==mark(finished)
                    and mark(os.stat(name,dir_fd=parent,follow_symlinks=False))==mark(finished),
                    "receipt-output-changed")
            with parent_file(path) as (reopened,entry):
                require(mark(os.fstat(reopened))[:2]==parent_id and
                        mark(os.stat(entry,dir_fd=reopened,follow_symlinks=False))==mark(finished),
                        "receipt-output-changed")
        finally:
            os.close(fd)
            if temp_present:
                try:
                    if mark(os.stat(temp,dir_fd=parent,follow_symlinks=False))[:2]==created:
                        os.unlink(temp,dir_fd=parent)
                except OSError:
                    pass


class SafeParser(argparse.ArgumentParser):
    def error(self,message):
        self.exit(2,"ProcessAftercare: invalid arguments; use --help.\n")


class OneReceipt(argparse.Action):
    def __call__(self,parser,namespace,values,option_string=None):
        if getattr(namespace,self.dest,None) is not None:
            parser.error("duplicate receipt option")
        setattr(namespace,self.dest,values)


def pid_argument(value):
    if not (1<=len(value)<=10 and all("0"<=ch<="9" for ch in value) and
            integer(int(value),2,MAX_PID)):
        raise argparse.ArgumentTypeError("invalid PID")
    return int(value)


def main(argv=None):
    argv=list(sys.argv[1:] if argv is None else argv)
    # Argparse informational actions exit before parsing other options.
    # Explicit standalone help/version cannot accidentally mask a scan.
    parser=SafeParser(prog="processaftercare",description=__doc__,
                      allow_abbrev=False,add_help=False)
    parser.add_argument("-h","--help",action="store_true",dest="help_requested",
                        help="show help (standalone only)")
    parser.add_argument("--version",action="store_true",help="show version (standalone only)")
    commands=parser.add_subparsers(dest="command",required=True)
    capture=commands.add_parser("capture",help="Record nominated currently live process identities.",
                                allow_abbrev=False,add_help=False)
    capture.add_argument("-h","--help",action="store_true",dest="sub_help",help="show command help")
    capture.add_argument("--pid",type=pid_argument,action="append",required=True)
    capture.add_argument("--receipt",action=OneReceipt,required=True)
    verify=commands.add_parser("verify",help="Check the same nominated lifetimes after session close.",
                               allow_abbrev=False,add_help=False)
    verify.add_argument("-h","--help",action="store_true",dest="sub_help",help="show command help")
    verify.add_argument("--receipt",action=OneReceipt,required=True)
    if argv==["--version"]:
        print(VERSION)
        return 0
    if argv in (["-h"],["--help"]):
        parser.print_help()
        return 0
    if argv in (["capture","-h"],["capture","--help"]):
        capture.print_help()
        return 0
    if argv in (["verify","-h"],["verify","--help"]):
        verify.print_help()
        return 0
    args=parser.parse_args(argv)
    if args.help_requested or args.version or args.sub_help:
        parser.error("mixed informational and inspection arguments")
    try:
        backend=Darwin()
        uid=os.getuid()
        if args.command=="capture":
            code,result,receipt=capture_data(backend,args.pid,uid)
            if code==0:
                write_receipt(args.receipt,canonical(receipt))
        else:
            receipt,stamp=read_receipt(args.receipt)
            code,result=compare_data(backend,receipt,uid)
            check_stamp(args.receipt,stamp)
        print(canonical(result).decode("ascii"))
        return code
    except Fault as exc:
        print(canonical(report("incomplete",findings=[{"code":exc.code}])).decode("ascii"))
    except (OSError,ValueError,TypeError,UnicodeError,OverflowError,RecursionError):
        print(canonical(report("incomplete",findings=[{"code":"input-or-output-unavailable"}])).decode("ascii"))
    except KeyboardInterrupt:
        print(canonical(report("incomplete",findings=[{"code":"interrupted"}])).decode("ascii"))
    return 2


if __name__=="__main__":
    raise SystemExit(main())
