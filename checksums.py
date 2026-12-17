"""Rebuild the manifest of tracked files, including newly staged paths."""
import hashlib
import subprocess
from pathlib import Path


def main():
    names = subprocess.check_output(["git", "ls-files", "-z"]).decode("utf-8").split("\0")
    lines = []
    for name in sorted(filter(None, names)):
        if name == "SHA256SUMS.txt":
            continue
        path = Path(name)
        if path.is_symlink() or not path.is_file() or any(c in name for c in "\n\r\\"):
            raise ValueError("Expected regular tracked files with simple paths")
        lines.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {name}\n")
    Path("SHA256SUMS.txt").write_text("".join(lines), encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
