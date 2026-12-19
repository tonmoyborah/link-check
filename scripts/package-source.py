#!/usr/bin/env python3
"""Package the project without local tooling, generated files or signing keys."""
from pathlib import Path
import sys
import zipfile

root = Path(__file__).resolve().parents[1]
target = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else root.parent / "LinkCheck-source.zip"
excluded_dirs = {
    ".git", ".gradle", ".idea", ".vscode", "build", "out", "__pycache__",
    ".classes", "node_modules", "test-results", "playwright-report", ".aws",
    ".ssh", ".gnupg", ".secrets",
}
excluded_names = {
    "local.properties", ".DS_Store", ".npmrc", ".pypirc", ".netrc",
    "credentials.json", "service-account.json", "id_rsa", "id_ed25519",
}
excluded_suffixes = {
    ".apk", ".aab", ".apks", ".jks", ".keystore", ".p12", ".pfx", ".pem",
    ".key", ".class", ".iml", ".pyc",
}
files = []
for file in root.rglob("*"):
    relative = file.relative_to(root)
    if file.is_symlink() or not file.is_file() or file.resolve() == target:
        continue
    if any(part in excluded_dirs for part in relative.parts):
        continue
    if file.name in excluded_names or file.suffix.lower() in excluded_suffixes:
        continue
    if file.name.startswith(".env") and file.name != ".env.example":
        continue
    files.append((file, "LinkCheck/" + relative.as_posix()))

with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
    for file, name in sorted(files, key=lambda item: item[1]):
        info = zipfile.ZipInfo(name, date_time=(2026, 12, 19, 0, 0, 0))
        info.compress_type = zipfile.ZIP_DEFLATED
        info.external_attr = (0o100755 if file.suffix == ".sh" else 0o100644) << 16
        archive.writestr(info, file.read_bytes())
with zipfile.ZipFile(target) as archive:
    if archive.testzip() is not None:
        raise SystemExit("ZIP validation failed")
print(f"Source archive: {target} ({len(files)} files)")
