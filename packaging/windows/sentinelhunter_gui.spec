# -*- mode: python ; coding: utf-8 -*-

from pathlib import Path

import rich._unicode_data
from PyInstaller.utils.hooks import collect_all

ROOT = Path(SPECPATH).parents[1]

REQUESTS_HIDDENIMPORTS = [
    "requests",
    "requests.adapters",
    "requests.sessions",
    "requests.models",
    "urllib3",
    "urllib3.util",
    "charset_normalizer",
    "certifi",
]


def collect_files(source_root, destination):
    source_root = Path(source_root)
    if not source_root.exists():
        return []

    collected = []
    for path in source_root.rglob("*"):
        if path.is_file():
            collected.append((str(path), str(Path(destination) / path.relative_to(source_root).parent)))

    return collected


def collect_tree(relative_source, destination):
    return collect_files(ROOT / relative_source, destination)


datas = []
binaries = []
hiddenimports = list(REQUESTS_HIDDENIMPORTS)

for package_name in ("requests", "urllib3", "charset_normalizer", "certifi"):
    package_datas, package_binaries, package_hiddenimports = collect_all(package_name)
    datas += package_datas
    binaries += package_binaries
    hiddenimports += package_hiddenimports

hiddenimports = sorted(set(hiddenimports))

datas += collect_tree(Path("core") / "wordlists", Path("core") / "wordlists")
datas += collect_tree("configs", "configs")
datas += collect_tree("docs", "docs")
datas += collect_files(Path(rich._unicode_data.__file__).parent, Path("rich") / "_unicode_data")

for document in (
    "README.md",
    "PRIVATE_INSTALL.md",
    "PRIVATE_RELEASE.md",
    "PAID_RELEASE_CHECKLIST.md",
):
    path = ROOT / document
    if path.exists():
        datas.append((str(path), "."))

a = Analysis(
    [str(ROOT / "sentinelhunter" / "gui" / "__main__.py")],
    pathex=[str(ROOT)],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        "tests",
        "build",
        "dist",
        "pytest",
        "matplotlib",
        "numpy",
        "PIL",
        "PyQt5",
        "reportlab",
        "scipy",
        "sklearn",
    ],
    noarchive=False,
    optimize=0,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="sentinelhunter-gui",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name="sentinelhunter-gui",
)
