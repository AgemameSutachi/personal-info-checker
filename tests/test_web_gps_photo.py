"""画面の1ファイルの行（/api/jobs/{id}/file）の gps_photo の試験。

撮影場所（GPS）だけの写真に「対処する（撮影場所などの写真の情報を消す）…」を出すかを決める。
情報を消せるのは JPEG・PNG・WebP・TIFF・HEIC・AVIF だけなので、拡張子がそれ以外のもの（中身が AVIF でも）には立てない。
"""

from __future__ import annotations

import io
import sys
from pathlib import Path

from PIL import Image

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from pii_checker.engine import scan_file  # noqa: E402
from pii_checker.models import GPS_NOTE_MARK, ScanOptions  # noqa: E402
from pii_checker.web.server import create_app  # noqa: E402
from test_remediate_photo import _pattern, gps_only_photo  # noqa: E402


def _gps_image(fmt: str) -> bytes:
    """撮影場所（GPS）だけを持つ、PIL で作った fmt（WEBP・TIFF・AVIF）の画像。"""
    exif = Image.Exif()
    g = exif.get_ifd(0x8825)
    g[1], g[2], g[3], g[4] = "N", (35.0, 40.0, 50.0), "E", (139.0, 46.0, 1.0)
    buf = io.BytesIO()
    _pattern().save(buf, fmt, exif=exif.tobytes())
    return buf.getvalue()


def test_gps_photo_only_for_strippable_formats(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    files = {
        "gps.jpg": gps_only_photo("jpeg"),
        "gps.png": gps_only_photo("png"),
        "plain.jpg": gps_only_photo("jpeg", gps=False),
        "gps.webp": _gps_image("WEBP"),
        "gps.tif": _gps_image("TIFF"),
        "gps.avif": _gps_image("AVIF"),
        "gps.bin": _gps_image("AVIF"),  # 中身は AVIF・拡張子は消せる形式のものでない
    }
    for name, data in files.items():
        (src / name).write_bytes(data)
    app = create_app(db=str(tmp_path / "jobs.sqlite3"), token="t")
    store = app.state.store
    opts = ScanOptions(temp_dir=str(tmp_path), ocr=False)
    paths = [src / n for n in files]
    job = store.create_job([str(src)], opts)
    store.add_files(job, [(str(p), p.stat().st_size, p.stat().st_mtime) for p in paths])
    for p in paths:
        store.save_result(job, scan_file(str(p), opts))
    detail = next(r.endpoint for r in app.routes if getattr(r, "path", "") == "/api/jobs/{job_id}/file")
    got = {p.name: detail(job, str(p))["gps_photo"] for p in paths}
    assert got == {
        "gps.jpg": True,
        "gps.png": True,
        "plain.jpg": False,
        "gps.webp": True,
        "gps.tif": True,
        "gps.avif": True,
        "gps.bin": False,
    }
    # 拡張子の違うファイルにも撮影場所の補足は付く（拡張子で絞らなければボタンが出てしまう＝陽性対照）
    notes = store.query("SELECT notes FROM items WHERE job_id=? AND path=?", (job, str(src / "gps.bin")))
    assert GPS_NOTE_MARK in notes[0][0]
