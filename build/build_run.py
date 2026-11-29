#!/usr/bin/env python3
"""
MeowGate .run 离线自解压安装包打包器（纯 Python，Windows/Linux 通用）
将 rootfs/ + assets/xray.bin + scripts/install.sh 打包为单文件 SHA256 自校验 .run 安装包。
"""
import hashlib
import io
import os
import tarfile
from pathlib import Path

VERSION = os.environ.get("MEOWGATE_VERSION", "1.1.0").lstrip("v")
PROJ_DIR = Path(__file__).resolve().parent.parent
ROOTFS_DIR = PROJ_DIR / "rootfs"
XRAY_BIN = PROJ_DIR / "assets" / "xray.bin"
INSTALL_SH = PROJ_DIR / "scripts" / "install.sh"
OUT_FILE = PROJ_DIR / f"MeowGate_{VERSION}_mt3000_aarch64.run"

EXEC_PATHS = {
    "etc/init.d/meowgate",
    "etc/hotplug.d/iface/99-meowgate",
    "usr/bin/meowgate",
    "usr/lib/meowgate/rules.sh",
    "usr/lib/meowgate/dns.sh",
    "usr/lib/meowgate/watchdog.sh",
    "usr/lib/meowgate/uninstall.sh",
}

TEXT_EXTS = {".sh", ".lua", ".htm", ".txt", ".conf", ".json"}


def is_text_file(rel_posix: str, path: Path) -> bool:
    if path.suffix.lower() in TEXT_EXTS:
        return True
    if rel_posix in {
        "etc/config/meowgate",
        "etc/init.d/meowgate",
        "etc/hotplug.d/iface/99-meowgate",
        "usr/bin/meowgate",
    }:
        return True
    return False


def build_rootfs_targz() -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", compresslevel=9) as tf:
        for path in sorted(ROOTFS_DIR.rglob("*")):
            rel = path.relative_to(ROOTFS_DIR).as_posix()
            ti = tarfile.TarInfo(name="./" + rel)
            ti.uid = 0
            ti.gid = 0
            ti.uname = "root"
            ti.gname = "root"
            ti.mtime = int(path.stat().st_mtime)
            if path.is_dir():
                ti.type = tarfile.DIRTYPE
                ti.mode = 0o755
                tf.addfile(ti)
            else:
                data = path.read_bytes()
                if is_text_file(rel, path):
                    # 强制统一为 Unix LF，杜绝 Windows CRLF 导致 ash 报错
                    data = data.replace(b"\r\n", b"\n")
                ti.size = len(data)
                ti.mode = 0o755 if rel in EXEC_PATHS else 0o644
                tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def build_payload_targz(rootfs_tgz: bytes) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", compresslevel=6) as tf:
        # install.sh (LF + 动态对齐 VERSION)
        inst_text = INSTALL_SH.read_text(encoding="utf-8").replace("\r\n", "\n")
        inst_lines = []
        for line in inst_text.splitlines(keepends=True):
            if line.startswith('VERSION="'):
                inst_lines.append(f'VERSION="{VERSION}"\n')
            else:
                inst_lines.append(line)
        inst_data = "".join(inst_lines).encode("utf-8")
        ti = tarfile.TarInfo(name="./install.sh")
        ti.size = len(inst_data)
        ti.mode = 0o755
        ti.uid = ti.gid = 0
        tf.addfile(ti, io.BytesIO(inst_data))

        # rootfs.tar.gz
        ti = tarfile.TarInfo(name="./rootfs.tar.gz")
        ti.size = len(rootfs_tgz)
        ti.mode = 0o644
        ti.uid = ti.gid = 0
        tf.addfile(ti, io.BytesIO(rootfs_tgz))

        # xray.bin
        xray_data = XRAY_BIN.read_bytes()
        ti = tarfile.TarInfo(name="./xray.bin")
        ti.size = len(xray_data)
        ti.mode = 0o755
        ti.uid = ti.gid = 0
        tf.addfile(ti, io.BytesIO(xray_data))
    return buf.getvalue()


def main() -> None:
    if not XRAY_BIN.is_file():
        raise FileNotFoundError(f"Missing xray binary: {XRAY_BIN}")

    rootfs_tgz = build_rootfs_targz()
    payload = build_payload_targz(rootfs_tgz)
    sha256 = hashlib.sha256(payload).hexdigest()

    header = f"""#!/bin/sh
# MeowGate v{VERSION} Self-Extracting Installer for GL-MT3000 (aarch64)
set -e

PAYLOAD_SHA256="{sha256}"
PAYLOAD_SIZE="{len(payload)}"

if [ "$1" = "--info" ]; then
    echo "MeowGate v{VERSION} (GL-MT3000 aarch64, embedded Xray)"
    echo "Payload size  : ${{PAYLOAD_SIZE}} bytes"
    echo "Payload SHA256: ${{PAYLOAD_SHA256}}"
    exit 0
fi

if [ "$1" = "--uninstall" ] || [ "$1" = "--purge" ]; then
    if [ -x /usr/lib/meowgate/uninstall.sh ]; then
        exec /usr/lib/meowgate/uninstall.sh "$1"
    else
        echo "MeowGate 尚未安装。"
        exit 0
    fi
fi

MARKER_LINE=$(awk '/^__MEOWGATE_ARCHIVE_BELOW__$/{{print NR + 1; exit 0;}}' "$0")
if [ -z "$MARKER_LINE" ]; then
    echo "错误：安装包损坏（未找到归档标记）。" >&2
    exit 1
fi

TMPDIR="/tmp/meowgate_inst_$$"
cleanup() {{ rm -rf "$TMPDIR"; }}
trap cleanup EXIT INT TERM
mkdir -p "$TMPDIR"

echo "正在校验并解压 MeowGate v{VERSION}..."
tail -n +"$MARKER_LINE" "$0" > "${{TMPDIR}}/payload.tar.gz"

if command -v sha256sum >/dev/null 2>&1; then
    ACTUAL_SHA="$(sha256sum "${{TMPDIR}}/payload.tar.gz" | awk '{{print $1}}')"
    if [ "$ACTUAL_SHA" != "$PAYLOAD_SHA256" ]; then
        echo "错误：SHA256 校验失败！" >&2
        echo "  期望: $PAYLOAD_SHA256" >&2
        echo "  实际: $ACTUAL_SHA" >&2
        exit 1
    fi
fi

if [ "$1" = "--check" ]; then
    echo "SHA256 校验通过: $PAYLOAD_SHA256"
    exit 0
fi

tar -xzf "${{TMPDIR}}/payload.tar.gz" -C "$TMPDIR"
rm -f "${{TMPDIR}}/payload.tar.gz"
sh "${{TMPDIR}}/install.sh" "$@"
exit $?
__MEOWGATE_ARCHIVE_BELOW__
""".replace("\r\n", "\n").encode("utf-8")

    OUT_FILE.write_bytes(header + payload)
    print(f"Built: {OUT_FILE}")
    print(f"  rootfs.tar.gz : {len(rootfs_tgz):,} bytes")
    print(f"  payload.tar.gz: {len(payload):,} bytes")
    print(f"  total .run    : {OUT_FILE.stat().st_size:,} bytes ({OUT_FILE.stat().st_size / 1024 / 1024:.2f} MB)")
    print(f"  payload sha256: {sha256}")


if __name__ == "__main__":
    main()
