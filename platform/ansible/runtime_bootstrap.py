"""Read the controller pins and verify the installed runtime without changing it."""
import email.parser
import hashlib
import importlib.metadata
import json
from pathlib import Path, PurePosixPath
import re
import sys
import tarfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
REQUIREMENTS = ROOT / "ansible/requirements.lock"


def checksum(blob):
    return hashlib.sha256(blob).hexdigest()


def check_lock(isolated=True):
    lock = json.loads((ROOT / "kvm/toolchain.lock.json").read_bytes())["ansible_core"]
    lower, upper = (tuple(map(int, bound.split("."))) for bound in lock["controller_python"].split("-"))
    if not lower <= sys.version_info[:2] <= upper or (isolated and sys.prefix == sys.base_prefix):
        raise ValueError("use isolated controller Python " + lock["controller_python"])
    content = REQUIREMENTS.read_bytes()
    if checksum(content) != lock["requirements_sha256"]:
        raise ValueError("controller requirements checksum mismatch")
    packages = dict(line.split()[0].split("==") for line in content.decode().splitlines())
    artifacts = {"source": f"ansible_core-{lock['version']}.tar.gz",
                 "wheel": f"ansible_core-{lock['version']}-py3-none-any.whl"}
    for kind, filename in artifacts.items():
        pin = lock[kind]
        if (pin["filename"] != filename or not pin["url"].startswith("https://files.pythonhosted.org/")
                or not pin["url"].endswith("/" + filename) or not re.fullmatch(r"[a-f0-9]{64}", pin["sha256"])):
            raise ValueError("controller artifact differs from the version lock")
    if "ansible-core" in packages or lock["index"] != "https://pypi.org/simple":
        raise ValueError("controller dependency index differs from the lock")
    return lock, packages


def pinned_wheels(directory, packages):
    allowed = {}
    for line in REQUIREMENTS.read_text().splitlines():
        package, *hashes = line.split()
        allowed[package.split("==")[0]] = {item.removeprefix("--hash=sha256:") for item in hashes}
    wheels = {}
    for path in directory.glob("*.whl"):
        if path.is_symlink():
            raise ValueError("controller wheel cache contains a symbolic link")
        archive_hash = checksum(path.read_bytes())
        candidates = [name for name, hashes in allowed.items() if archive_hash in hashes]
        if len(candidates) != 1:
            raise ValueError("wheel checksum differs from the controller lock")
        name = candidates[0]
        with zipfile.ZipFile(path) as archive:
            member, = [n for n in archive.namelist() if n.endswith(".dist-info/METADATA") and n.count("/") == 1]
            metadata = email.parser.BytesParser().parsebytes(archive.read(member))
        canonical = lambda value: re.sub(r"[-_.]+", "-", value).lower()
        if (name in wheels or canonical(metadata["Name"]) != canonical(name)
                or metadata["Version"] != packages[name]):
            raise ValueError("wheel identity differs from the controller lock")
        wheels[name] = path
    if set(wheels) != set(packages):
        raise ValueError("controller wheel cache is incomplete")
    return wheels


def verify_install(wheels, packages):
    for name, path in wheels.items():
        distribution = importlib.metadata.distribution(name)
        if distribution.version != packages[name]:
            raise ValueError("controller package differs from lock: " + name)
        with zipfile.ZipFile(path) as archive:
            for member in archive.infolist():
                if member.is_dir() or member.filename.endswith(".dist-info/RECORD"):
                    continue
                relative = PurePosixPath(member.filename)
                if relative.is_absolute() or ".." in relative.parts or ".data" in relative.parts[0]:
                    raise ValueError("unsupported wheel layout: " + name)
                installed = Path(distribution.locate_file(str(relative)))
                if installed.is_symlink() or installed.read_bytes() != archive.read(member):
                    raise ValueError("installed controller file differs from locked wheel: " + name)


def verify_core(path, lock):
    distribution = importlib.metadata.distribution("ansible-core")
    if distribution.version != lock["version"]:
        raise ValueError("installed Ansible Core version differs from the tarball lock")
    root = Path(distribution.locate_file("ansible"))
    prefix = f"ansible_core-{lock['version']}/lib/ansible/"
    with tarfile.open(path, "r:gz") as archive:
        files = {}
        for member in archive:
            if member.isfile() and member.name.startswith(prefix):
                rel = member.name.removeprefix(prefix)
                files[rel] = hashlib.sha256(archive.extractfile(member).read()).hexdigest()
        installed = {str(f.relative_to(root)): f for f in root.rglob("*")
                     if f.is_file() and "__pycache__" not in f.parts}
        missing = {name for name in files if name.endswith(".py")} - installed.keys()
        if missing or any(p.is_symlink() or checksum(p.read_bytes()) != files.get(name)
                          for name, p in installed.items()):
            raise ValueError("installed Ansible Core files differ from the verified tarball")


def main():
    args = sys.argv[1:]
    lock, packages = check_lock(isolated=args == ["verify"])
    if len(args) == 2 and args[0] == "wheels":
        pinned_wheels(Path(args[1]), packages)
    elif args == ["verify"]:
        cache = Path(sys.prefix).resolve() / "share/homelab"
        deps = cache / lock["requirements_sha256"]
        if deps.is_symlink():
            raise ValueError("controller wheel cache must be a private directory")
        source = cache / lock["source"]["filename"]
        if source.is_symlink() or checksum(source.read_bytes()) != lock["source"]["sha256"]:
            raise ValueError("cached Ansible Core tarball SHA-256 differs from the lock")
        verify_install(pinned_wheels(deps, packages), packages)
        verify_core(source, lock)
        print(f"Verified {source.name} with Python {sys.version.split()[0]}.", flush=True)
    else:
        raise ValueError("unexpected runtime verification argument")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, importlib.metadata.PackageNotFoundError, zipfile.BadZipFile, tarfile.TarError) as exc:
        sys.exit("Controller dependency refused: " + str(exc))
