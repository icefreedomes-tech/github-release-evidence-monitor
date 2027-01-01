"""Build a reproducible local source ZIP from an explicit publication allowlist."""
from pathlib import Path
import argparse
import hashlib
import zipfile
from tempfile import TemporaryDirectory

ROOT=Path(__file__).resolve().parents[1]
FILES=(
    "README.md","LICENSE","watchlist.json","start-monitor.ps1",
    "release_monitor/__init__.py","release_monitor/__main__.py","release_monitor/domain.py",
    "release_monitor/github.py","release_monitor/storage.py","release_monitor/verify.py",
    "release_monitor/budget.py","release_monitor/limits.json",
    "release_monitor/upgrade.sql","release_monitor/downgrade.sql",
    "tests/test_acceptance.py",
    "web/index.html","web/app.js","web/style.css",
    "tests/test_evidence.py","tests/test_completion.py","tests/test_package.py","tests/test_final_audit.py","tests/test_premerge_audit.py","tests/test_proof_binding.py","tests/test_neo_audit.py","tests/test_frontend.cjs","tests/mutation_check.py",
    "scripts/package_release.py",
)
def build(root,output):
    root=Path(root).resolve()
    output=Path(output).resolve()
    output.parent.mkdir(parents=True,exist_ok=True)
    with TemporaryDirectory(dir=output.parent) as temp:
        staged = Path(temp) / "release.zip"
        write_zip(root, staged)
        with zipfile.ZipFile(staged) as archive:
            if archive.testzip() is not None or archive.namelist() != sorted(FILES):
                raise ValueError("Incomplete release archive")
        with staged.open("rb") as f:
            digest = hashlib.file_digest(f, "sha256").hexdigest()
        staged.replace(output)
        return digest


def write_zip(root, output):
    with zipfile.ZipFile(output,"w",compression=zipfile.ZIP_STORED) as z:
        for name in sorted(FILES):
            f=root/name
            if not f.is_file() or f.is_symlink() or f.resolve()!=f:
                raise ValueError("Unexpected source layout: "+name)
            info=zipfile.ZipInfo(name,date_time=(1980,1,1,0,0,0))
            info.create_system=3
            info.external_attr=0o100644<<16
            z.writestr(info,f.read_bytes(),compress_type=zipfile.ZIP_STORED)
if __name__=="__main__":
    a=argparse.ArgumentParser()
    a.add_argument("output")
    args=a.parse_args()
    print(build(ROOT,args.output),Path(args.output).name)
