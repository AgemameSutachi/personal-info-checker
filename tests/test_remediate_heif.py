"""HEIF（HEIC・AVIF）の写真の情報の検査と、それを消す対処（heif・remedy_photo.strip_heif）の試験。

守ること: 箱の作りをたどって EXIF・XMP の項目を読む（Windows が書く「Exif\\0\\0」の印の無い EXIF も読む）・
消すときは項目の中身だけを同じ長さで空にし、それ以外のバイト（画像のデータ・箱の作り）は元のまま・
撮影場所（GPS）は残らない・読めない作りや画像のデータと重なる置き場は書き換えずに断る。
検体はすべて pytest の tmp_path に作る。本物のごみ箱へは送らない（送る関数を差し替える）。画面は開かない。
"""

from __future__ import annotations

import io
import struct
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from PIL import Image

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from pii_checker import heif, ocr, remediate, remedy_photo  # noqa: E402
from pii_checker.engine import scan_file  # noqa: E402
from pii_checker.formats import misc  # noqa: E402
from pii_checker.models import ScanOptions  # noqa: E402
from pii_checker.remedy_write import RemedyError  # noqa: E402
from test_remediate import FakeTrash, analyze, make_service, run  # noqa: E402

AUTHOR = "氏名 山田太郎"
PHONE = "090-1234-5678"
NEEDLES = [AUTHOR.encode("utf-8"), AUTHOR.encode("utf-16-le"), PHONE.encode(), PHONE.encode("utf-16-le")]


@pytest.fixture(autouse=True)
def trash(tmp_path, monkeypatch):
    """どの試験でも、ごみ箱へ送る関数を差し替える（本物のごみ箱へ送らない）。ごみ箱のある場所として扱う。"""
    t = FakeTrash(tmp_path / "_trash")
    monkeypatch.setattr(remediate, "send_to_recycle_bin", t)
    monkeypatch.setattr(remediate, "has_recycle_bin", lambda path: True)
    return t


def assert_no_needles(data: bytes) -> None:
    for needle in NEEDLES:
        assert needle not in data, needle


def windows_heic() -> bytes:
    """Windows の HEIF の符号器で、作成者・コメント・撮影場所の段（EXIF と XMP）を持つ HEIC を作る。作れなければ試験を飛ばす。

    この符号器は緯度・経度の値を EXIF に書かない（2026-12 に確かめた）ので、撮影場所の段は向き（N）だけを持つ。
    前の試験（Access の部品など）が主のスレッドを STA にしていると WinRT の待ち（get）が断られるので、
    ocr と同じく別のスレッドで作る。
    """
    with ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(_windows_heic).result()


def _windows_heic() -> bytes:
    try:
        import winrt.windows.foundation as wf
        import winrt.windows.graphics.imaging as wimaging
        import winrt.windows.storage.streams as wstreams
    except ImportError as e:
        pytest.skip(f"WinRT の部品が無い: {e}")
    img = Image.new("RGBA", (128, 96), "white")
    stream = wstreams.InMemoryRandomAccessStream()
    try:
        enc = wimaging.BitmapEncoder.create_async(wimaging.BitmapEncoder.heif_encoder_id, stream).get()
        enc.set_pixel_data(
            wimaging.BitmapPixelFormat.RGBA8, wimaging.BitmapAlphaMode.IGNORE, 128, 96, 96, 96, img.tobytes()
        )
        for key, value in (
            ("System.Author", AUTHOR),
            ("System.Comment", f"電話 {PHONE}"),
            ("System.GPS.LatitudeRef", "N"),
        ):
            typed = wimaging.BitmapTypedValue(wf.PropertyValue.create_string(value), wf.PropertyType.STRING)
            enc.bitmap_properties.set_properties_async({key: typed}).get()
        enc.flush_async().get()
    except OSError as e:
        pytest.skip(f"この PC では HEIC を作れない（Windows の HEIF・HEVC の拡張が無い）: {e}")
    reader = wstreams.DataReader(stream.get_input_stream_at(0))
    n = reader.load_async(stream.size).get()
    return bytes(memoryview(reader.read_buffer(n)))


def pil_avif() -> bytes:
    """PIL で、作成者・撮影場所（EXIF）と電話番号（XMP）を持つ AVIF を作る。"""
    exif = Image.Exif()
    exif[0x9C9D] = AUTHOR.encode("utf-16-le") + b"\x00\x00"
    g = exif.get_ifd(0x8825)
    g[1], g[2], g[3], g[4] = "N", (35.0, 40.0, 50.0), "E", (139.0, 46.0, 1.0)
    xmp = (
        '<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
        '<rdf:Description xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:description><rdf:Alt>'
        f'<rdf:li xml:lang="x-default">連絡先 電話 {PHONE}</rdf:li></rdf:Alt></dc:description>'
        "</rdf:Description></rdf:RDF></x:xmpmeta>"
    ).encode()
    buf = io.BytesIO()
    Image.new("RGB", (64, 48), "white").save(buf, "AVIF", exif=exif.tobytes(), xmp=xmp)
    return buf.getvalue()


# ---------------------------------------------------------------- 手で組む HEIF（崩れた形の試験用）


def _box(typ: bytes, body: bytes) -> bytes:
    return struct.pack(">I", 8 + len(body)) + typ + body


def _full(typ: bytes, version: int, body: bytes) -> bytes:
    return _box(typ, bytes([version, 0, 0, 0]) + body)


def _infe(item_id: int, item_type: bytes, content_type: bytes = b"") -> bytes:
    body = struct.pack(">HH", item_id, 0) + item_type + b"\x00"
    if item_type == b"mime":
        body += content_type + b"\x00"
    return _full(b"infe", 2, body)


def build_heif(
    exif: bytes,
    xmp: bytes,
    method: int = 0,
    split: bool = False,
    data_ref: int = 0,
    overlap: bool = False,
    exif_at: tuple[int, int] | None = None,
    extra: bytes = b"",
):
    """画像の項目（1）・EXIF（2）・XMP（3）を持つ HEIF を組む。method=1 なら EXIF・XMP を meta の中（idat）に置く。

    split なら EXIF を 2 つの置き場に分ける。overlap なら XMP の置き場を画像のデータと重ねる。
    exif_at なら EXIF の置き場をその（位置, 長さ）にする。extra は mdat の終わりに足す、どの項目も指さないバイト。
    """
    image = b"IMAGEDATA" * 8
    exif_item = struct.pack(">I", 6) + b"Exif\x00\x00" + exif
    iinf = _full(
        b"iinf", 0, struct.pack(">H", 3) + _infe(1, b"hvc1") + _infe(2, b"Exif") + _infe(3, b"mime", heif.XMP_MIME)
    )
    ftyp = _box(b"ftyp", b"heic" + b"\x00\x00\x00\x00" + b"mif1heic")

    def assemble(offsets: dict) -> bytes:
        entries = b""
        for item_id, extents, m in offsets["items"]:
            entries += struct.pack(">HHH", item_id, m, data_ref if item_id != 1 else 0)
            entries += struct.pack(">H", len(extents))
            entries += b"".join(struct.pack(">II", o, n) for o, n in extents)
        iloc = _full(b"iloc", 1, bytes([0x44, 0x00]) + struct.pack(">H", len(offsets["items"])) + entries)
        children = _full(b"hdlr", 0, b"\x00" * 4 + b"pict" + b"\x00" * 13) + iinf + iloc
        if method == 1:
            children += _box(b"idat", exif_item + xmp)
        meta = _full(b"meta", 0, children)
        mdat_body = (image if method == 1 else image + exif_item + xmp) + extra
        return ftyp + meta + _box(b"mdat", mdat_body)

    def layout(mdat_start: int) -> dict:
        img = (mdat_start, len(image))
        if method == 1:
            exif_ext = [(0, len(exif_item))]
            xmp_ext = [(len(exif_item), len(xmp))]
        else:
            e0 = mdat_start + len(image)
            exif_ext = [(e0, len(exif_item))]
            if split:
                half = len(exif_item) // 2
                exif_ext = [(e0, half), (e0 + half, len(exif_item) - half)]
            xmp_ext = [(e0 + len(exif_item), len(xmp))]
        if overlap:
            xmp_ext = [(mdat_start + 4, len(xmp))]
        if exif_at:
            exif_ext = [exif_at]
        return {"items": [(1, [img], 0), (2, exif_ext, method), (3, xmp_ext, method)]}

    # 置き場の表の大きさは位置の値によらないので、一度組んで mdat の始まりを測り、組み直す
    draft = assemble(layout(0))
    mdat_start = draft.rfind(b"mdat") + 4
    data = assemble(layout(mdat_start))
    assert data[mdat_start : mdat_start + len(image)] == image
    return data


def _exif_tiff() -> bytes:
    exif = Image.Exif()
    exif[0x9C9D] = AUTHOR.encode("utf-16-le") + b"\x00\x00"
    exif[0x0112] = 6
    g = exif.get_ifd(0x8825)
    g[1], g[2], g[3], g[4] = "N", (35.0, 40.0, 50.0), "E", (139.0, 46.0, 1.0)
    return exif.tobytes()[6:]  # 「Exif\0\0」を除いた TIFF


def _xmp() -> bytes:
    return (
        b'<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?><x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF '
        b'xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"><rdf:Description '
        b'xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:description><rdf:Alt><rdf:li xml:lang="x-default">'
        + f"連絡先 電話 {PHONE}".encode()
        + b"</rdf:li></rdf:Alt></dc:description></rdf:Description></rdf:RDF></x:xmpmeta>"
        + b" " * 200
        + b'<?xpacket end="w"?>'
    )


# ---------------------------------------------------------------- 検査


def test_windows_heic_exif_without_mark_is_scanned(tmp_path):
    """Windows が書く HEIC の EXIF は「Exif\\0\\0」の印を持たない（印探しでは読めなかった）。箱をたどって読み、対処の位置を付ける。"""
    data = windows_heic()
    assert misc.exif_from_raw(data) is None  # 印探しでは見つからない形であること（陽性対照）
    p = tmp_path / "IMG_0001.HEIC"
    p.write_bytes(data)
    item = scan_file(str(p), ScanOptions(temp_dir=str(tmp_path), ocr=False)).items[0]
    assert dict(item.finding_counts).get("phone") and dict(item.finding_counts).get("name"), item.finding_counts
    assert {f.location for f in item.findings} >= {"EXIF コメント", "EXIF 撮影者"}, {f.location for f in item.findings}
    assert remedy_photo._has_gps(data)
    got = remediate.collect_task({"path": str(p), "options": ScanOptions(temp_dir=str(tmp_path))})
    assert got["layout"] == "photo" and {k[0] for k in got["positions"]} == {"写真の情報"}, got["layout"]


def test_layout_of_real_files():
    """本物の HEIC・AVIF から、EXIF と XMP の項目の置き場を引ける。"""
    for data in (pil_avif(), windows_heic()):
        layout = heif.read_layout(io.BytesIO(data), len(data))
        assert [m.kind for m in layout.items] == ["exif", "xmp"], layout.items
        f = io.BytesIO(data)
        tiff = heif.exif_tiff(heif.read_payload(f, layout.items[0]))
        assert tiff[:4] in (b"II*\x00", b"MM\x00*")
        assert b"x:xmpmeta" in heif.read_payload(f, layout.items[1])


@pytest.mark.parametrize("method,split", [(0, False), (0, True), (1, False)])
def test_built_heif_is_scanned(tmp_path, method, split):
    """手で組んだ HEIF（mdat に置く・置き場を分ける・meta の中の idat に置く）の EXIF・XMP を読む。"""
    p = tmp_path / "photo.heic"
    p.write_bytes(build_heif(_exif_tiff(), _xmp(), method=method, split=split))
    item = scan_file(str(p), ScanOptions(temp_dir=str(tmp_path), ocr=False)).items[0]
    assert dict(item.finding_counts).get("phone"), item.finding_counts
    assert misc.GPS_NOTE in item.notes
    got = remediate.collect_task({"path": str(p), "options": ScanOptions(temp_dir=str(tmp_path))})
    assert got["layout"] == "photo", got["layout"]


def test_broken_heif_falls_back_to_mark_search(tmp_path):
    """箱の作りが読めない HEIC は、前からの印探しで読む（対処の位置は付けない）。"""
    tiff = Image.Exif()
    tiff[0x9C9D] = AUTHOR.encode("utf-16-le") + b"\x00\x00"
    data = b"\x00\x00\x00\x18ftypheic" + b"\x00" * 200 + b"\x00\x00\x00\x06" + tiff.tobytes() + b"\x00" * 100
    p = tmp_path / "broken.heic"
    p.write_bytes(data)
    item = scan_file(str(p), ScanOptions(temp_dir=str(tmp_path), ocr=False)).items[0]
    assert dict(item.finding_counts).get("name"), item.finding_counts
    got = remediate.collect_task({"path": str(p), "options": ScanOptions(temp_dir=str(tmp_path))})
    assert got["layout"] != "photo", got["layout"]


# ---------------------------------------------------------------- 消す


def _check_stripped(old: bytes, new: bytes) -> None:
    """大きさが同じ・写真の情報の置き場の外は元のまま・文字と撮影場所が残らない。"""
    assert len(new) == len(old)
    layout = heif.read_layout(io.BytesIO(old), len(old))
    blanked = [e for m in layout.items for e in m.extents]
    assert remedy_photo._same_outside(old, new, blanked)
    assert old != new
    assert_no_needles(new)
    assert not remedy_photo._has_gps(new)


def test_strip_windows_heic_keeps_image():
    """Windows の HEIC: 消したあとも Windows の部品で開けて、画素が元と同じ。"""
    data = windows_heic()
    new, stats = remedy_photo.strip_heif(data)
    assert stats["meta_blocks"] == 2
    _check_stripped(data, new)
    if ocr.is_available():
        assert ocr.open_with_wic(new).tobytes() == ocr.open_with_wic(data).tobytes()


def test_strip_avif_keeps_pixels():
    """AVIF: PIL で開いた画素が元と同じ。XMP は空になる。"""
    data = pil_avif()
    new, _stats = remedy_photo.strip_heif(data)
    _check_stripped(data, new)
    with Image.open(io.BytesIO(new)) as a, Image.open(io.BytesIO(data)) as b:
        assert a.tobytes() == b.tobytes()
        assert b"xmpmeta" not in (a.info.get("xmp") or b"") or b"rdf" not in a.info["xmp"]


@pytest.mark.parametrize("method,split", [(0, False), (0, True), (1, False)])
def test_strip_built_heif_keeps_orientation(method, split):
    """手で組んだ HEIF: 置き場の外は元のまま・EXIF は向きだけ残る・XMP は空の塊になる。"""
    data = build_heif(_exif_tiff(), _xmp(), method=method, split=split)
    assert remedy_photo._orientation(data) == 6
    new, stats = remedy_photo.strip_heif(data, remedy_photo._orientation(data))
    _check_stripped(data, new)
    assert remedy_photo._orientation(new) == 6
    exifs = remedy_photo._heif_exifs(new)
    assert len(exifs) == 1 and dict(exifs[0]) == {0x0112: 6}
    layout = heif.read_layout(io.BytesIO(new), len(new))
    xmp = heif.read_payload(io.BytesIO(new), layout.items[1])
    assert xmp.startswith(b"<?xpacket begin=") and xmp.endswith(b'<?xpacket end="w"?>') and len(xmp) == len(_xmp())


def test_strip_tiny_items_are_filled():
    """空の情報が入りきらない小さな項目は、全部を 0・空白で埋める。"""
    data = build_heif(b"II*\x00\x08\x00\x00\x00", b"<x:xmpmeta/>")
    new, _stats = remedy_photo.strip_heif(data)
    layout = heif.read_layout(io.BytesIO(new), len(new))
    f = io.BytesIO(new)
    assert heif.read_payload(f, layout.items[1]) == b" " * len(b"<x:xmpmeta/>")


@pytest.mark.parametrize(
    "kind,message",
    [
        ("overlap", "画像のデータと重なっている"),
        ("data_ref", "別のファイル"),
        ("truncated", "大きさが合いません"),
        ("no_meta", "meta の箱）がありません"),
        ("no_items", "消せる写真の情報"),
        ("at_ftyp", "データの箱（mdat・idat）の外"),
        ("past_end", "ファイルの外"),
        ("too_much", "多すぎるか大きすぎ"),
    ],
)
def test_strip_refuses_broken(kind, message, monkeypatch):
    """読めない作り・画像のデータと重なる置き場・外のファイルに置いた情報・情報の無い HEIF・箱の作り（ftyp）を指す置き場・
    ファイルの外を指す置き場・大きすぎる情報（同じ置き場を何度も指す細工で読む量が膨らむ）は、書き換えずに断る。"""
    if kind == "at_ftyp":
        data = build_heif(_exif_tiff(), _xmp(), exif_at=(0, 24))
    elif kind == "past_end":
        data = build_heif(_exif_tiff(), _xmp(), exif_at=(1_000_000, 0))  # 長さ 0（終わりまで）で始まりが外
    elif kind == "too_much":
        monkeypatch.setattr(heif, "MAX_PAYLOAD", 100)
        data = build_heif(_exif_tiff(), _xmp())
    elif kind == "overlap":
        data = build_heif(_exif_tiff(), _xmp(), overlap=True)
    elif kind == "data_ref":
        data = build_heif(_exif_tiff(), _xmp(), data_ref=1)
    elif kind == "truncated":
        data = build_heif(_exif_tiff(), _xmp())[:-10]
    elif kind == "no_meta":
        data = b"\x00\x00\x00\x18ftypheic\x00\x00\x00\x00mif1heic" + b"\x00\x00\x00\x10mdat" + b"\x00" * 8
    else:
        good = build_heif(_exif_tiff(), _xmp())
        data = good.replace(b"Exif\x00\x00\x00", b"hvc1\x00\x00\x00", 1).replace(b"mime\x00", b"hvc1\x00", 1)
        assert heif.read_layout(io.BytesIO(data), len(data)).items == []
    with pytest.raises(RemedyError, match=message):
        remedy_photo.strip_heif(data)


def test_overlaps_and_inside():
    """範囲の重なりの確かめ（並べてまとめた範囲を二分探索で引く）。"""
    regions = heif.merge_regions([(30, 40), (0, 10), (5, 12), (40, 50)])
    assert regions == [(0, 12), (30, 50)]
    assert heif.overlaps(regions, 11, 20) and heif.overlaps(regions, 20, 31) and heif.overlaps(regions, 45, 46)
    assert not heif.overlaps(regions, 12, 30) and not heif.overlaps(regions, 50, 60)
    assert heif._inside(regions, 30, 50) and not heif._inside(regions, 10, 13) and not heif._inside(regions, 12, 13)


def test_strip_tiny_exif_drops_orientation_note():
    """向きだけの EXIF が入りきらない小さな項目では、向きも消えるので「向きを残した」と言わない。"""
    data = build_heif(b"II*\x00\x08\x00\x00\x00", _xmp())
    _new, stats = remedy_photo.strip_heif(data, 6)
    assert stats["orientation_kept"] is False
    _new, stats = remedy_photo.strip_heif(build_heif(_exif_tiff(), _xmp()), 6)
    assert stats["orientation_kept"] is True


def test_rewrite_refuses_metadata_outside_items(tmp_path):
    """項目の一覧に無い置き方の EXIF（印探しで検査が読むもの）が残るなら、「消した」と言わずに断る。"""
    tiff = Image.Exif()  # tobytes() は「Exif\0\0」の印つき
    tiff[0x013B] = "Taro"
    data = build_heif(_exif_tiff(), _xmp(), extra=b"\x00\x00\x00\x06" + tiff.tobytes())
    assert misc.exif_from_raw(data) is not None
    src, dst = tmp_path / "a.heic", tmp_path / "b.heic"
    src.write_bytes(data)
    with pytest.raises(RemedyError, match="置き場の外にも"):
        remedy_photo.rewrite_photo_file(str(src), str(dst), "strip_photo_meta", None)
    assert not dst.exists()
    # 足したバイトが無ければ通る（陽性対照）
    src.write_bytes(build_heif(_exif_tiff(), _xmp()))
    res = remedy_photo.rewrite_photo_file(str(src), str(dst), "strip_photo_meta", None)
    assert res["meta_blocks"] == 2 and any("向きの情報だけは残しました" in n for n in res["notes"]), res


# ---------------------------------------------------------------- 分析 → 下見 → 実行


@pytest.mark.parametrize("kind", ["avif", "heic"])
def test_run_strip_photo_meta_heif(tmp_path, trash, kind):
    """HEIC・AVIF も、OCR を切った検査（要目視）から写真の情報を消せる。画像のデータは元のまま・元はごみ箱へ。"""
    src = tmp_path / "src"
    src.mkdir()
    data = pil_avif() if kind == "avif" else windows_heic()
    p = src / f"photo.{kind}"
    p.write_bytes(data)
    svc, _store, job = make_service(tmp_path, [p], ocr=False)
    a = analyze(svc, job, p)
    assert set(a.info["methods"]) == {"delete_file", "strip_photo_meta"}
    assert a.info["methods"]["strip_photo_meta"]["available"], a.info["methods"]
    assert a.info["gps"] == (kind == "avif")  # Windows の HEIC は緯度・経度の値を持たない
    pv = svc.preview(job, str(p), {"method": "strip_photo_meta"})
    assert pv["can_run"] and "検出" in pv["summary"], pv["summary"]
    res = run(svc, job, p, method="strip_photo_meta")
    assert res["state"] == "done", res
    assert "撮影場所（GPS）の情報も消しました" in str(res) and "ファイルの大きさは元のまま" in str(res), res
    new = p.read_bytes()
    _check_stripped(data, new)
    assert res["remaining"]["total"] == 0, res["remaining"]
    assert len(trash.files()) == 1 and trash.files()[0].read_bytes() == data
    item = scan_file(str(p), ScanOptions(temp_dir=str(tmp_path), ocr=False)).items[0]
    assert not dict(item.finding_counts) and misc.GPS_NOTE not in item.notes, (item.finding_counts, item.notes)
