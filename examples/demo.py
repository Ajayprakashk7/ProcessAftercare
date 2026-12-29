"""Original synthetic controlled-child lifetime demo; no real process scan."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[1]

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli",type=Path,help="installed console executable")
    args=parser.parse_args()
    cli=[str(args.cli.resolve())] if args.cli else [sys.executable,str(ROOT/"processaftercare.py")]
    with tempfile.TemporaryDirectory(prefix="aftercare-demo-") as work:
        root=Path(work).resolve()
        receipt=root/"synthetic.receipt.json"
        # Natural deadline protects the test if the parent fails before close.
        child=subprocess.Popen([sys.executable,"-c",
                                "import select,sys; select.select([sys.stdin],[],[],5)"],
                               stdin=subprocess.PIPE)
        def run(cmd,expected):
            p=subprocess.run(cli+cmd,cwd=root,capture_output=True,text=True,timeout=10)
            if p.returncode!=expected or p.stderr:
                raise RuntimeError("unexpected synthetic demo result")
            value=json.loads(p.stdout)
            if str(root) in p.stdout or '"pid":' in p.stdout or '"boot_id":' in p.stdout:
                raise RuntimeError("unexpected sensitive output")
            return value
        try:
            print("capture:",json.dumps(run(["capture","--pid",str(child.pid),
                                            "--receipt",str(receipt)],0),sort_keys=True))
            print("while alive:",json.dumps(run(["verify","--receipt",str(receipt)],1),sort_keys=True))
            child.stdin.close()
            child.wait(timeout=7)
            print("after natural exit:",json.dumps(run(["verify","--receipt",str(receipt)],0),sort_keys=True))
            receipt.write_text("invalid synthetic receipt")
            print("malformed:",json.dumps(run(["verify","--receipt",str(receipt)],2),sort_keys=True))
            print("Synthetic demo PASS: capture=0; same instance=1; not-live-observed=0; invalid=2")
        finally:
            if not child.stdin.closed:
                child.stdin.close()
            child.wait(timeout=7)

if __name__=="__main__":
    main()
