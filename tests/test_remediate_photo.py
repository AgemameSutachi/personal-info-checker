"""写真（JPEG・PNG・WebP・TIFF）の情報を消す対処（remedy_photo）の試験。

守ること: EXIF・XMP・IPTC・コメント・PNG の文字の塊・画像の後ろのデータは消え、画素（JPEG の圧縮したデータ・PNG の IDAT）は
元のまま・向きと色（ICC）は残る・壊れた写真は書き換えずに断る・OCR を切った検査（要目視）でも対処できる・書庫の中の写真もできる。
検体はすべて pytest の tmp_path に作る。本物のごみ箱へは送らない（送る関数を差し替える）。画面は開かない。
"""

from __future__ import annotations

import io
import struct
import sys
import zipfile
from pathlib import Path

import pytest
from PIL import Image, ImageCms, PngImagePlugin, TiffImagePlugin

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from pii_checker import remediate, remedy_photo  # noqa: E402
from pii_checker.engine import scan_file  # noqa: E402
from pii_checker.models import ScanOptions  # noqa: E402
from pii_checker.remedy_write import RemedyError, select_positions  # noqa: E402
from test_photo_metadata import _jpeg_with_xmp, _xmp_packet  # noqa: E402
from test_remediate import FakeTrash, analyze, make_service, run  # noqa: E402
from test_remediate_archive import find_item, make_archive_service, run_inner  # noqa: E402

ARTIST = "氏名 山田太郎"
MAIL = "taro.yamada@example.jp"
PHONE = "090-1234-5678"
NEEDLES = [ARTIST.encode("utf-8"), MAIL.encode(), PHONE.encode(), "丸の内".encode("utf-8")]


@pytest.fixture(autouse=True)
def trash(tmp_path, monkeypatch):
    """どの試験でも、ごみ箱へ送る関数を差し替える（本物のごみ箱へ送らない）。ごみ箱のある場所として扱う。"""
    t = FakeTrash(tmp_path / "_trash")
    monkeypatch.setattr(remediate, "send_to_recycle_bin", t)
    monkeypatch.setattr(remediate, "has_recycle_bin", lambda path: True)
    return t


def _pattern(size=(96, 64)) -> Image.Image:
    """画素の比べに意味があるよう、色の変わる絵にする（一色だと違う画素でも同じに見えうる）。"""
    img = Image.new("RGB", size)
    img.putdata([((x * 7) % 256, (y * 11) % 256, (x * y) % 256) for y in range(size[1]) for x in range(size[0])])
    return img


def _exif(orientation: int | None = None) -> Image.Exif:
    exif = Image.Exif()
    exif[0x013B] = ARTIST.encode("utf-8")  # 撮影者（道具と同じく UTF-8 のバイト列で書く）
    exif[0x010E] = f"連絡先 {MAIL}"
    exif.get_ifd(0x8769)[0x9003] = "2026:11:18 10:00:00"  # 撮影日時
    g = exif.get_ifd(0x8825)
    g[1], g[2], g[3], g[4] = "N", (35.0, 40.0, 50.0), "E", (139.0, 46.0, 1.0)
    if orientation:
        exif[0x0112] = orientation
    return exif


def photo_jpeg(size=(96, 64), orientation=None, progressive=False, icc=True, comment=True) -> bytes:
    """撮影者・説明（EXIF）・作成者の連絡先（XMP）・IPTC・コメント・ICC の入った JPEG。"""
    buf = io.BytesIO()
    kw = {"exif": _exif(orientation).tobytes(), "quality": 90, "progressive": progressive}
    if icc:
        kw["icc_profile"] = ImageCms.ImageCmsProfile(ImageCms.createProfile("sRGB")).tobytes()
    if comment:
        kw["comment"] = f"memo {PHONE}".encode()
    _pattern(size).save(buf, "JPEG", **kw)
    data = buf.getvalue()
    iptc = b"Photoshop 3.0\x008BIM\x04\x04\x00\x00\x00\x00\x00\x10\x1c\x02P\x00\x0c" + ARTIST.encode("utf-8")[:12]
    app13 = b"\xff\xed" + (len(iptc) + 2).to_bytes(2, "big") + iptc
    body = b"http://ns.adobe.com/xap/1.0/\x00" + _xmp_packet()
    app1 = b"\xff\xe1" + (len(body) + 2).to_bytes(2, "big") + body
    return data[:2] + app1 + app13 + data[2:]


def photo_png(size=(96, 64), orientation=None) -> bytes:
    info = PngImagePlugin.PngInfo()
    info.add_text("Author", ARTIST)
    info.add_itxt("Comment", f"連絡先 {MAIL}", zip=True)
    info.add_text("XML:com.adobe.xmp", _xmp_packet().decode("utf-8"))
    buf = io.BytesIO()
    _pattern(size).save(buf, "PNG", pnginfo=info, exif=_exif(orientation).tobytes())
    return buf.getvalue()


def photo_webp(size=(96, 64), orientation=None, **kw) -> bytes:
    """撮影者・説明（EXIF）・作成者の連絡先（XMP）の入った WebP（kw は PIL の保存の引数・既定は圧縮あり）。"""
    buf = io.BytesIO()
    kw.setdefault("quality", 90)
    _pattern(size).save(buf, "WEBP", exif=_exif(orientation).tobytes(), xmp=_xmp_packet(), **kw)
    return buf.getvalue()


def photo_tiff(compression: str = "tiff_lzw", pages: int = 2) -> bytes:
    """説明・撮影者・道具の名前・XMP・向き（6）の入った TIFF（既定は LZW 圧縮の 2 ページ）。

    PIL は圧縮した TIFF へ exif= の EXIF の段を書けないため、IFD0 の項目として入れる（撮影場所は gps_only_photo）。
    """
    info = TiffImagePlugin.ImageFileDirectory_v2()
    info[270] = f"連絡先 {MAIL}"
    info[315] = ARTIST
    info[305] = f"memo {PHONE}"
    info[274] = 6
    info[700] = _xmp_packet()
    info.tagtype[700] = 1  # XMP は BYTE の並び
    img = _pattern()
    if compression == "group4":
        img = img.convert("1")
    buf = io.BytesIO()
    img.save(
        buf,
        "TIFF",
        tiffinfo=info,
        compression=compression,
        save_all=True,
        append_images=[img.rotate(90)] * (pages - 1),
    )
    return buf.getvalue()


def tiff_pages(data: bytes) -> list[tuple]:
    """TIFF の全部のページの（形, 大きさ, 画素）。"""
    out = []
    with Image.open(io.BytesIO(data)) as im:
        for i in range(im.n_frames):
            im.seek(i)
            im.load()
            out.append((im.mode, im.size, im.tobytes()))
    return out


def _be_entry(tag: int, typ: int, count: int, field: bytes) -> bytes:
    """ビッグエンディアンの IFD の項目（field は値か位置の 4 バイト）。"""
    return struct.pack(">HHI", tag, typ, count) + field.ljust(4, b"\x00")


def _be_ifd(entries: list[bytes]) -> bytes:
    """項目を番号の順に並べた IFD（次の IFD は無し）。"""
    return struct.pack(">H", len(entries)) + b"".join(sorted(entries)) + b"\x00\x00\x00\x00"


def tiled_tiff_be(sub_reduced: bool = True) -> bytes:
    """ビッグエンディアン・タイル（16×16 を 2 枚）・縮小版（SubIFDs）・説明の入った TIFF を手で組む（PIL は書けない形）。

    縮小版の画素は連絡先の文字のバイト列にする（別の画像に写った情報も消えることを確かめるため）。
    sub_reduced が偽なら、SubIFDs の画像に縮小版の印を付けない（DNG などの RAW の本体と同じ形）。
    """
    short = lambda v: struct.pack(">HH", v, 0)  # noqa: E731
    long_ = lambda v: struct.pack(">I", v)  # noqa: E731
    tiles = bytes((x * 7 + y) % 256 for y in range(16) for x in range(16))
    tiles += bytes((x * 3 + y * 5) % 256 for y in range(16) for x in range(16))
    desc = f"連絡先 {MAIL}".encode() + b"\x00"
    thumb = MAIL.encode()
    desc_at = 8 + len(tiles)
    thumb_at = desc_at + len(desc) + (len(desc) & 1)
    offsets_at = thumb_at + len(thumb) + (len(thumb) & 1)
    sub_at = offsets_at + 8
    gray = [_be_entry(258, 3, 1, short(8)), _be_entry(259, 3, 1, short(1)), _be_entry(262, 3, 1, short(1))]
    gray.append(_be_entry(277, 3, 1, short(1)))
    sub = _be_ifd(
        gray
        + [_be_entry(256, 3, 1, short(len(thumb))), _be_entry(257, 3, 1, short(1)), _be_entry(278, 3, 1, short(1))]
        + [_be_entry(273, 4, 1, long_(thumb_at)), _be_entry(279, 4, 1, long_(len(thumb)))]
        + [_be_entry(254, 4, 1, long_(1 if sub_reduced else 0))]
    )
    main_at = sub_at + len(sub)
    main = _be_ifd(
        gray
        + [
            _be_entry(256, 3, 1, short(32)),
            _be_entry(257, 3, 1, short(16)),
            _be_entry(270, 2, len(desc), long_(desc_at)),
        ]
        + [_be_entry(322, 3, 1, short(16)), _be_entry(323, 3, 1, short(16))]
        + [_be_entry(324, 4, 2, long_(offsets_at)), _be_entry(325, 3, 2, struct.pack(">HH", 256, 256))]
        + [_be_entry(330, 4, 1, long_(sub_at))]
    )
    body = tiles + desc + b"\x00" * (len(desc) & 1) + thumb + b"\x00" * (len(thumb) & 1)
    body += struct.pack(">II", 8, 8 + 256) + sub + main
    return b"MM\x00*" + long_(main_at) + body


def webp_chunks(data: bytes) -> list[bytes]:
    out, pos = [], 12
    while pos < len(data):
        length = int.from_bytes(data[pos + 4 : pos + 8], "little")
        out.append(data[pos : pos + 4])
        pos += 8 + length + (length & 1)
    return out


def pixels(data: bytes) -> tuple:
    with Image.open(io.BytesIO(data)) as im:
        im.load()
        return im.mode, im.size, im.tobytes()


def jpeg_markers(data: bytes) -> list[tuple[int, bytes]]:
    """SOS までの区切りの（印, 中身の頭 16 バイト）。"""
    out, pos = [], 2
    while data[pos + 1] != 0xDA:
        size = 2 + int.from_bytes(data[pos + 2 : pos + 4], "big")
        out.append((data[pos + 1], data[pos + 4 : pos + 20]))
        pos += size
    return out


def png_chunks(data: bytes) -> list[bytes]:
    out, pos = [], 8
    while pos < len(data):
        length = int.from_bytes(data[pos : pos + 4], "big")
        out.append(data[pos + 4 : pos + 8])
        pos += 12 + length
    return out


def assert_no_needles(data: bytes) -> None:
    for n in NEEDLES:
        assert n not in data, n
    assert b"<x:xmpmeta" not in data


# ---------------------------------------------------------------- 取り除く部品（単体）


def test_strip_jpeg_keeps_pixels_icc_and_jfif():
    data = photo_jpeg()
    new, stats = remedy_photo.strip_jpeg(data)
    assert_no_needles(new)
    assert b"Exif\x00\x00" not in new and b"Photoshop 3.0" not in new
    markers = [m for m, _ in jpeg_markers(new)]
    assert 0xE1 not in markers and 0xED not in markers and 0xFE not in markers
    assert markers[0] == 0xE0  # JFIF は先頭のまま
    assert any(m == 0xE2 and head.startswith(b"ICC_PROFILE") for m, head in jpeg_markers(new))
    assert stats["meta_blocks"] == 4  # XMP・IPTC・EXIF・コメント
    assert stats["trailer_bytes"] == 0
    assert pixels(new) == pixels(data)
    # 画像のデータ（SOS から終わりまで）はバイト列のまま
    assert new[new.index(b"\xff\xda") :] == data[data.index(b"\xff\xda") :]


def test_strip_jpeg_keeps_only_orientation():
    """向きが 1 以外なら、向きだけの EXIF を置き直す（撮影者・GPS・日時は残さない）。"""
    data = photo_jpeg(orientation=6)
    new, _ = remedy_photo.strip_jpeg(data, orientation=6)
    with Image.open(io.BytesIO(new)) as im:
        exif = im.getexif()
        assert dict(exif) == {0x0112: 6}
        assert not exif.get_ifd(0x8825) and not exif.get_ifd(0x8769)
    assert_no_needles(new)
    assert pixels(new) == pixels(data)


def test_strip_progressive_jpeg_and_trailer():
    """プログレッシブ（走査の間に表が入る）でも終わりを見つけ、後ろに付いた別の画像は取り除く。"""
    data = photo_jpeg(progressive=True)
    assert data.count(b"\xff\xda") > 1
    extra = photo_jpeg(size=(16, 16), icc=False)  # 連写・深度などの別の画像の代わり（写真の情報入り）
    new, stats = remedy_photo.strip_jpeg(data + extra)
    assert stats["trailer_bytes"] == len(extra)
    assert new.endswith(b"\xff\xd9") and new.count(b"\xff\xd8") == 1
    assert_no_needles(new)
    assert pixels(new) == pixels(data)


def _app(marker: int, body: bytes) -> bytes:
    return bytes([0xFF, marker]) + (len(body) + 2).to_bytes(2, "big") + body


def test_strip_jpeg_removes_thumbnails_in_app0():
    """JFXX（縮小版の画像）と縮小版を持つ JFIF は消し、縮小版の無い最初の JFIF だけ残す。"""
    data = photo_jpeg()
    assert data[2:4] == b"\xff\xe1"  # 検体は XMP が先頭。JFIF は後ろにある
    jfif_with_thumb = b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x01\x01" + b"SECRETTHUMB"
    jfxx = b"JFXX\x00\x10" + b"SECRETNAME-thumb"
    sos = data.index(b"\xff\xda")
    mixed = data[:sos] + _app(0xE0, jfif_with_thumb) + _app(0xE0, jfxx) + data[sos:]
    new, stats = remedy_photo.strip_jpeg(mixed)
    assert b"SECRET" not in new
    assert [m for m, _ in jpeg_markers(new)].count(0xE0) == 1  # 元の 0×0 の JFIF だけ
    assert pixels(new) == pixels(mixed)


def test_strip_progressive_jpeg_removes_segments_between_scans():
    """走査の間に置かれた APPn・コメントも消す（画素は変わらない）。"""
    data = photo_jpeg(progressive=True)
    second = data.index(b"\xff\xda", data.index(b"\xff\xda") + 2)
    between = _app(0xE1, b"Exif\x00\x00SECRET-between") + _app(0xFE, b"SECRET-comment")
    mixed = data[:second] + between + data[second:]
    new, _ = remedy_photo.strip_jpeg(mixed)
    assert b"SECRET" not in new
    assert pixels(new) == pixels(data)


@pytest.mark.parametrize(
    "broken",
    [
        b"\xff\xd8\xff\xe1\x00",  # 区切りの途中で切れている
        b"\xff\xd8\xff\xe1\x00\x50abc",  # 長さが残りより長い
        b"\xff\xd8\xff\xd9",  # 画像のデータが無い
        b"\x89PNG",  # JPEG でない
    ],
)
def test_strip_jpeg_refuses_broken(broken):
    with pytest.raises(RemedyError):
        remedy_photo.strip_jpeg(broken)


def test_strip_jpeg_refuses_truncated_image_data():
    data = photo_jpeg()
    with pytest.raises(RemedyError, match="終わりの印"):
        remedy_photo.strip_jpeg(data[: len(data) - 40])


def test_strip_png_keeps_idat_and_orientation():
    data = photo_png(orientation=8)
    new, stats = remedy_photo.strip_png(data, orientation=8)
    chunks = png_chunks(new)
    assert not {b"tEXt", b"zTXt", b"iTXt"} & set(chunks)
    assert chunks.count(b"eXIf") == 1 and chunks.index(b"eXIf") < chunks.index(b"IDAT")
    assert stats["meta_blocks"] >= 4  # tEXt・iTXt・XMP の iTXt（か tEXt）・元の eXIf
    assert_no_needles(new)
    with Image.open(io.BytesIO(new)) as im:
        assert dict(im.getexif()) == {0x0112: 8}
    assert pixels(new) == pixels(data)
    with pytest.raises(RemedyError, match="IEND"):
        remedy_photo.strip_png(data[:-12])


@pytest.mark.parametrize("kw", [{"quality": 90}, {"lossless": True}])
def test_strip_webp_keeps_image_and_orientation(kw):
    """EXIF・XMP の塊と RIFF の後ろのデータを消し、VP8X の旗を下ろす。画素と向きは残る。"""
    data = photo_webp(orientation=6, **kw) + b"TRAILER" + MAIL.encode()
    assert {b"EXIF", b"XMP "} <= set(webp_chunks(data[: len(data) - 7 - len(MAIL)]))  # 陽性対照
    new, stats = remedy_photo.strip_webp(data, orientation=6)
    assert webp_chunks(new)[-1] == b"EXIF" and b"XMP " not in webp_chunks(new)
    assert stats == {"meta_blocks": 2, "trailer_bytes": 7 + len(MAIL)}
    assert new[20] & 0x04 == 0 and new[20] & 0x08  # VP8X の旗: XMP は下ろし、向きだけの EXIF の分は立てる
    assert int.from_bytes(new[4:8], "little") == len(new) - 8
    assert_no_needles(new)
    with Image.open(io.BytesIO(new)) as im:
        assert dict(im.getexif()) == {0x0112: 6}
    assert pixels(new) == pixels(data)
    new1, _ = remedy_photo.strip_webp(data, orientation=1)  # 向きがそのままなら EXIF も置かない
    assert b"EXIF" not in webp_chunks(new1) and new1[20] & 0x0C == 0


def _inject_into_frames(data: bytes, ctype: bytes, payload: bytes) -> bytes:
    """動きのある WebP の各フレーム（ANMF）の最後に、塊を1つずつ足す（大きさの記録も直す）。"""
    out, pos = bytearray(data[:12]), 12
    extra = ctype + len(payload).to_bytes(4, "little") + payload + (b"\x00" if len(payload) & 1 else b"")
    while pos < len(data):
        length = int.from_bytes(data[pos + 4 : pos + 8], "little")
        body = data[pos + 8 : pos + 8 + length]
        if data[pos : pos + 4] == b"ANMF":
            body += extra
        out += data[pos : pos + 4] + len(body).to_bytes(4, "little") + body + (b"\x00" if len(body) & 1 else b"")
        pos += 8 + length + (length & 1)
    out[4:8] = (len(out) - 8).to_bytes(4, "little")
    return bytes(out)


def test_strip_webp_animation_and_plain():
    """動きのある WebP はフレームを残す。情報の無い単純な WebP はバイト列が変わらない。"""
    frames = [_pattern((20, 20)), _pattern((20, 20)).rotate(90)]
    buf = io.BytesIO()
    frames[0].save(buf, "WEBP", save_all=True, append_images=frames[1:], exif=_exif().tobytes(), lossless=True)
    data = buf.getvalue()
    new, stats = remedy_photo.strip_webp(data)
    assert stats["meta_blocks"] == 1 and b"ANMF" in webp_chunks(new)
    assert_no_needles(new)
    with Image.open(io.BytesIO(new)) as im:
        assert im.n_frames == 2
    # 決まりの上でフレーム（ANMF）の中にも知らない塊を置ける。そこに入った情報も消え、全フレームの画素は同じ
    inner = _inject_into_frames(new, b"ZZZZ", MAIL.encode())
    assert MAIL.encode() in inner and pixels(inner) == pixels(new)  # 陽性対照（PIL は開ける）
    new2, stats2 = remedy_photo.strip_webp(inner)
    assert MAIL.encode() not in new2 and stats2["meta_blocks"] == 2
    assert remedy_photo._pixel_digest(new2, all_frames=True) == remedy_photo._pixel_digest(inner, all_frames=True)
    buf = io.BytesIO()
    _pattern().save(buf, "WEBP", quality=80)
    assert remedy_photo.strip_webp(buf.getvalue()) == (buf.getvalue(), {"meta_blocks": 0, "trailer_bytes": 0})


@pytest.mark.parametrize(
    "broken",
    [
        b"RIFF\x00\x00\x00\x00WEBX",  # WebP の印でない
        b"RIFF\xff\x00\x00\x00WEBPVP8 ",  # 大きさの記録がファイルより大きい
        b"RIFF\x14\x00\x00\x00WEBPVP8 \xff\x00\x00\x00abcd",  # 塊の長さが RIFF を越える
    ],
)
def test_strip_webp_refuses_broken(broken):
    with pytest.raises(RemedyError, match="WebP"):
        remedy_photo.strip_webp(broken)


@pytest.mark.parametrize("compression", ["raw", "tiff_lzw", "tiff_deflate", "jpeg", "packbits", "group4"])
def test_strip_tiff_keeps_pages_and_orientation(compression):
    """どの圧縮でも、情報の項目と XMP が消え、全部のページの画素と向きが残る。"""
    data = photo_tiff(compression)
    assert all(n in data for n in NEEDLES) and b"<x:xmpmeta" in data  # 陽性対照
    new, stats = remedy_photo.strip_tiff(data)
    assert_no_needles(new)
    # 2 ページ × 説明・撮影者・道具・XMP
    assert stats == {"meta_blocks": 8, "trailer_bytes": 0, "sub_images": 0, "geo": False}
    assert tiff_pages(new) == tiff_pages(data) and len(tiff_pages(new)) == 2
    with Image.open(io.BytesIO(new)) as im:
        tags = dict(im.getexif())
        assert tags[0x0112] == 6 and not {270, 305, 315, 700} & set(tags)


def test_strip_tiff_gps_and_exif_ifds():
    """EXIF・GPS の段は値ごと消える（項目だけ外して値のバイトを残さない）。"""
    data = gps_only_photo("tiff")
    gps_ref = struct.pack("<I", 35)  # GPS の緯度の度（RATIONAL の分子）
    with Image.open(io.BytesIO(data)) as im:
        assert im.getexif().get_ifd(0x8825)  # 陽性対照
    new, stats = remedy_photo.strip_tiff(data)
    assert stats["meta_blocks"] == 2  # EXIF の段・GPS の段
    assert b"2026:12:08" not in new and gps_ref + struct.pack("<I", 1) not in new
    with Image.open(io.BytesIO(new)) as im:
        assert not im.getexif().get_ifd(0x8825) and not im.getexif().get_ifd(0x8769)
    assert tiff_pages(new) == tiff_pages(data)


def test_strip_tiff_big_endian_tiles_and_sub_images():
    """ビッグエンディアン・タイルの TIFF も組み直せる。縮小版（SubIFDs）の画像は値ごと消える。"""
    data = tiled_tiff_be()
    assert data.count(MAIL.encode()) == 2  # 陽性対照（説明と縮小版の画素）
    new, stats = remedy_photo.strip_tiff(data)
    assert new[:4] == b"MM\x00*"
    assert MAIL.encode() not in new
    assert stats == {"meta_blocks": 2, "trailer_bytes": 0, "sub_images": 1, "geo": False}
    # 縮小版の印の無い別の画像は本体（DNG などの RAW）なので、消さずに断る
    with pytest.raises(RemedyError, match="RAW"):
        remedy_photo.strip_tiff(tiled_tiff_be(sub_reduced=False))
    assert tiff_pages(new) == tiff_pages(data)


def test_strip_tiff_without_metadata_keeps_pixels():
    """情報の無い TIFF は項目を消さず、画素も変えない。"""
    buf = io.BytesIO()
    _pattern().save(buf, "TIFF", compression="tiff_lzw")
    new, stats = remedy_photo.strip_tiff(buf.getvalue())
    assert stats["meta_blocks"] == 0 and tiff_pages(new) == tiff_pages(buf.getvalue())


def _le_tiff(entries: list[tuple[int, int, int, int]], next_ifd: int = 0, ifd_at: int = 8) -> bytes:
    """リトルエンディアンの TIFF（項目は（番号, 種類, 数, 4 バイトに入る値））を組む（壊れた形の試験用）。"""
    body = struct.pack("<H", len(entries)) + b"".join(struct.pack("<HHII", *e) for e in entries)
    return b"II*\x00" + struct.pack("<I", ifd_at) + body + struct.pack("<I", next_ifd)


@pytest.mark.parametrize(
    ("broken", "message"),
    [
        (b"GIF89a" + b"\x00" * 20, "TIFF の始まり"),
        (b"II+\x00\x08\x00\x00\x00" + b"\x00" * 16, "BigTIFF"),
        (b"II*\x00\x64\x00\x00\x00", "IFD"),  # 目録の位置がファイルの外
        (_le_tiff([(256, 3, 1, 1)], next_ifd=8), "輪"),  # 次のページが自分を指す
        (_le_tiff([(256, 3, 1, 1), (513, 4, 1, 8)]), "古い JPEG"),
        (_le_tiff([(273, 4, 1, 1000), (279, 4, 1, 10)]), "画像のデータの位置"),  # 画像のデータがファイルの外
        (_le_tiff([(273, 4, 2, 1000)]), "値の位置"),  # 4 バイトを超える値の位置がファイルの外
        (_le_tiff([(273, 4, 1, 8)]), "長さの記録"),
        (b"II*\x00\x00\x00\x00\x00", "ページがありません"),  # 最初の目録の位置が 0
        (b"II*\x00", "見出しが途中で切れて"),
        (_le_tiff([(256, 3, 1, 1), (50706, 1, 4, 0x0401)]), "RAW"),  # DNG の版
        (_le_tiff([(254, 4, 1, 1), (256, 3, 1, 1)]), "RAW"),  # 最初のページが縮小版（本体はほかにある）
        (_le_tiff([(256, 3, 1, 1), (37724, 7, 4, 0)]), "レイヤー"),
        (_le_tiff([(256, 3, 1, 1), (34675, 7, 4, 0), (34675, 7, 4, 0)]), "重なって"),  # 同じ値を何度も写させる細工
    ],
)
def test_strip_tiff_refuses_broken(broken, message):
    with pytest.raises(RemedyError, match=message):
        remedy_photo.strip_tiff(broken)


def test_strip_tiff_odd_subfile_type():
    """縮小版の印（254）が空・BYTE でも落ちない（空は縮小版でないとみなし、BYTE の 1 は縮小版として断る）。"""
    remedy_photo.strip_tiff(_le_tiff([(254, 4, 0, 0), (256, 3, 1, 1)]))
    with pytest.raises(RemedyError, match="本体の画像がページの外"):
        remedy_photo.strip_tiff(_le_tiff([(254, 1, 1, 1), (256, 3, 1, 1)]))


def test_strip_tiff_shared_strips_and_limits(monkeypatch):
    """同じ所を指すストリップは1度だけ写す（細工で膨らまない）。ページの数の上限は輪とは別の文で断る。"""
    strip = bytes(range(64))  # 64×1 画素の行
    head = 8 + 2 + 12 * 8 + 4
    entries = [(256, 3, 1, 64), (257, 3, 1, 4), (258, 3, 1, 8), (262, 3, 1, 1), (277, 3, 1, 1), (278, 3, 1, 1)]
    entries += [(273, 4, 4, head), (279, 4, 4, head + 16)]  # 4 本とも同じ行を指す
    data = _le_tiff(entries) + struct.pack("<4I", *[head + 32] * 4) + struct.pack("<4I", *[64] * 4) + strip
    new, _ = remedy_photo.strip_tiff(data)
    assert len(new) <= len(data) and tiff_pages(new) == tiff_pages(data)  # 4 回写せば 192 バイト大きくなる
    monkeypatch.setattr(remedy_photo, "MAX_TIFF_PAGES", 1)
    with pytest.raises(RemedyError, match="ページが多すぎる"):
        remedy_photo.strip_tiff(photo_tiff(pages=2))


def test_strip_tiff_skips_broken_value_of_removed_tag():
    """消す項目（撮影者）の値の位置が壊れていても、読まずに消して組み直せる。"""
    head = 8 + 2 + 12 * 8 + 4
    entries = [(256, 3, 1, 4), (257, 3, 1, 1), (258, 3, 1, 8), (262, 3, 1, 1), (277, 3, 1, 1), (278, 3, 1, 1)]
    entries += [(273, 4, 1, head), (279, 4, 1, 4)]
    data = _le_tiff(entries) + bytes([10, 20, 30, 40])
    # 撮影者（315）の値の位置はファイルの外。項目が1つ増える分、画像のデータの位置も12バイト後ろ
    broken = _le_tiff(entries[:6] + [(273, 4, 1, head + 12), (279, 4, 1, 4), (315, 2, 40, 100000)])
    broken += bytes([10, 20, 30, 40])
    new, stats = remedy_photo.strip_tiff(broken)
    assert stats["meta_blocks"] == 1 and tiff_pages(new) == tiff_pages(data)


def test_rewrite_tiff_notes_geotiff(tmp_path):
    """GeoTIFF の地図の位置合わせも消え、結果の補足でそれを知らせる。"""
    info = TiffImagePlugin.ImageFileDirectory_v2()
    info[33550] = (1.0, 1.0, 0.0)
    info.tagtype[33550] = 12
    info[315] = ARTIST
    src = tmp_path / "map.tif"
    _pattern().save(src, "TIFF", tiffinfo=info)
    dst = tmp_path / "out.tif"
    got = remedy_photo.rewrite_photo_file(str(src), str(dst), "strip_photo_meta", select_positions({}))
    assert any("GeoTIFF" in n for n in got["notes"]), got
    assert tiff_pages(dst.read_bytes()) == tiff_pages(src.read_bytes())


def test_rewrite_refuses_when_pixels_would_change(tmp_path, monkeypatch):
    """取り除いた結果の画素が元と違えば、新しいファイルを書かずに断る。"""
    src = tmp_path / "a.jpg"
    src.write_bytes(photo_jpeg())
    dst = tmp_path / "b.jpg"
    sel = select_positions({("写真の情報", "email", 3): [1, 0, 0, 5]})
    real = remedy_photo.strip_jpeg
    monkeypatch.setattr(remedy_photo, "strip_jpeg", lambda d, o=1: (photo_jpeg(size=(97, 64)), real(d, o)[1]))
    with pytest.raises(RemedyError, match="画像が変わって"):
        remedy_photo.rewrite_photo_file(str(src), str(dst), "strip_photo_meta", sel)
    assert not dst.exists()
    src.write_bytes(b"GIF89a" + b"\x00" * 20)
    with pytest.raises(RemedyError, match="JPEG・PNG・WebP"):
        remedy_photo.rewrite_photo_file(str(src), str(dst), "strip_photo_meta", sel)


# ---------------------------------------------------------------- 検査で位置を集める


def test_collect_positions_for_photo(tmp_path):
    p = tmp_path / "src" / "photo.jpg"
    p.parent.mkdir()
    p.write_bytes(photo_jpeg())
    got = remediate.collect_task({"path": str(p), "options": ScanOptions(temp_dir=str(tmp_path), ocr=False)})
    assert got["layout"] == "photo"
    assert got["status"] == "uncheckable"  # 96px は OCR の対象。OCR を切ったので要目視
    rows = {arr[i] for arr in got["positions"].values() for i in range(0, len(arr), 4)}
    assert rows == {1, 2}  # EXIF と XMP
    assert {k[0] for k in got["positions"]} == {"写真の情報"}
    # GIF などは写真の情報を消す対象にしない
    g = tmp_path / "src" / "a.gif"
    _pattern().save(g, "GIF")
    assert remediate.collect_task({"path": str(g), "options": ScanOptions(temp_dir=str(tmp_path))})["layout"] == ""


# ---------------------------------------------------------------- 分析 → 下見 → 実行


@pytest.mark.parametrize("kind", ["jpeg", "png", "webp", "small"])
def test_run_strip_photo_meta(tmp_path, trash, kind):
    """OCR を切った検査（要目視）でも、小さな画像（検査不要）でも、写真の情報を消せる。画素は元のまま・元はごみ箱へ。"""
    src = tmp_path / "src"
    src.mkdir()
    if kind == "png":
        data = photo_png(orientation=6)
        p = src / "photo.png"
    elif kind == "webp":
        data = photo_webp(orientation=6)
        p = src / "photo.webp"
    else:
        data = photo_jpeg(size=(24, 24) if kind == "small" else (96, 64), orientation=6)
        p = src / "photo.jpg"
    p.write_bytes(data)
    svc, _store, job = make_service(tmp_path, [p], ocr=False)
    a = analyze(svc, job, p)
    assert set(a.info["methods"]) == {"delete_file", "strip_photo_meta"}
    assert a.info["methods"]["strip_photo_meta"]["available"], a.info["methods"]
    assert a.view()["sheets"] == []
    pv = svc.preview(job, str(p), {"method": "strip_photo_meta", "confidences": ["low"]})  # 確度の選びは使わない
    assert pv["can_run"] and "画素は変えません" in pv["summary"]
    assert pv["sample_rows"] == ["EXIF", "XMP"]
    assert any("撮影日時" in w for w in pv["warnings"])
    res = run(svc, job, p, method="strip_photo_meta")
    assert res["state"] == "done", res
    new = p.read_bytes()
    assert_no_needles(new)
    assert pixels(new) == pixels(data)
    with Image.open(io.BytesIO(new)) as im:
        assert dict(im.getexif()) == {0x0112: 6}
    assert res["remaining"]["total"] == 0, res["remaining"]
    assert res["changed"]["meta_blocks"] >= (2 if kind == "webp" else 3)  # WebP は EXIF・XMP の塊だけ
    assert len(trash.files()) == 1 and trash.files()[0].read_bytes() == data
    # 消したあとの写真は、GPS の補足も出ない
    item = scan_file(str(p), ScanOptions(temp_dir=str(tmp_path), ocr=False)).items[0]
    assert not dict(item.finding_counts) and not any("GPS" in n or "位置" in n for n in item.notes), item.notes


def gps_only_photo(kind: str, gps: bool = True) -> bytes:
    """個人情報の検出は無く、撮影場所（GPS）と撮影日時だけを持つ写真。"""
    exif = Image.Exif()
    exif.get_ifd(0x8769)[0x9003] = "2026:12:08 10:00:00"
    if gps:
        g = exif.get_ifd(0x8825)
        g[1], g[2], g[3], g[4] = "N", (35.0, 40.0, 50.0), "E", (139.0, 46.0, 1.0)
    buf = io.BytesIO()
    _pattern().save(buf, {"png": "PNG", "webp": "WEBP", "tiff": "TIFF"}.get(kind, "JPEG"), exif=exif.tobytes())
    return buf.getvalue()


def test_run_strip_photo_meta_tiff(tmp_path, trash):
    """TIFF（2 ページ）も、分析から実行まで通る。全部のページの画素と向きは元のまま・元はごみ箱へ。"""
    p = tmp_path / "src" / "scan.tif"
    p.parent.mkdir()
    data = photo_tiff()
    p.write_bytes(data)
    svc, _store, job = make_service(tmp_path, [p], ocr=False)
    a = analyze(svc, job, p)
    assert set(a.info["methods"]) == {"delete_file", "strip_photo_meta"}
    assert a.info["methods"]["strip_photo_meta"]["available"], a.info["methods"]
    res = run(svc, job, p, method="strip_photo_meta")
    assert res["state"] == "done", res
    new = p.read_bytes()
    assert_no_needles(new)
    assert tiff_pages(new) == tiff_pages(data)
    with Image.open(io.BytesIO(new)) as im:
        assert im.getexif()[0x0112] == 6
    assert res["remaining"]["total"] == 0, res["remaining"]
    assert len(trash.files()) == 1 and trash.files()[0].read_bytes() == data


@pytest.mark.parametrize("kind", ["jpeg", "png", "webp", "tiff"])
def test_run_strip_photo_meta_gps_only(tmp_path, trash, kind):
    """個人情報の検出が無くても、撮影場所（GPS）のある写真は「写真の情報を消す」で消せる。"""
    p = tmp_path / "src" / f"photo.{'jpg' if kind == 'jpeg' else kind}"
    p.parent.mkdir()
    data = gps_only_photo(kind)
    p.write_bytes(data)
    svc, _store, job = make_service(tmp_path, [p], ocr=False)
    a = analyze(svc, job, p)
    assert a.info["gps"] and not a.positions
    assert a.info["methods"]["strip_photo_meta"]["available"], a.info["methods"]
    pv = svc.preview(job, str(p), {"method": "strip_photo_meta"})
    assert pv["can_run"] and "撮影場所（GPS）を含む" in pv["summary"] and "検出" not in pv["summary"], pv["summary"]
    res = run(svc, job, p, method="strip_photo_meta")
    assert res["state"] == "done", res
    assert "撮影場所（GPS）の情報も消しました" in str(res), res  # 消えたことを結果で知らせる
    new = p.read_bytes()
    assert pixels(new) == pixels(data)
    with Image.open(io.BytesIO(new)) as im:
        assert not im.getexif().get_ifd(0x8825)
    assert len(trash.files()) == 1 and trash.files()[0].read_bytes() == data
    item = scan_file(str(p), ScanOptions(temp_dir=str(tmp_path), ocr=False)).items[0]
    assert not any("GPS" in n for n in item.notes), item.notes


def test_gps_only_photo_in_zip(tmp_path, trash):
    """zip の中の、検出の無い撮影場所だけの写真も、下見から実行まで通る（下見は通るのに実行で断る、にしない）。"""
    arc = tmp_path / "src" / "photos.zip"
    arc.parent.mkdir()
    data = gps_only_photo("jpeg")
    with zipfile.ZipFile(arc, "w") as z:
        z.writestr("a/photo.jpg", data)
    svc, store, job = make_archive_service(tmp_path, arc)
    item = find_item(store, job, arc, "a/photo.jpg")
    res, _pv = run_inner(svc, job, arc, item, method="strip_photo_meta")
    assert res["state"] == "done", res
    with zipfile.ZipFile(arc) as z:
        new = z.read("a/photo.jpg")
    assert pixels(new) == pixels(data)
    with Image.open(io.BytesIO(new)) as im:
        assert not im.getexif().get_ifd(0x8825)


def test_photo_with_gps_and_findings_summary(tmp_path):
    """検出と撮影場所の両方がある写真は、下見の説明に両方を出す。"""
    p = tmp_path / "src" / "photo.jpg"
    p.parent.mkdir()
    p.write_bytes(photo_jpeg())
    svc, _store, job = make_service(tmp_path, [p], ocr=False)
    analyze(svc, job, p)
    pv = svc.preview(job, str(p), {"method": "strip_photo_meta"})
    assert "件と撮影場所（GPS）を含む" in pv["summary"], pv["summary"]


def test_photo_without_gps_or_findings_is_refused(tmp_path):
    """検出も撮影場所も無い写真は、これまでどおり対象にしない（消すものが無い）。"""
    p = tmp_path / "src" / "photo.jpg"
    p.parent.mkdir()
    p.write_bytes(gps_only_photo("jpeg", gps=False))
    svc, _store, job = make_service(tmp_path, [p], ocr=False)
    a = analyze(svc, job, p)
    assert not a.info["gps"]
    with pytest.raises(RemedyError, match="検出がありません"):
        svc.preview(job, str(p), {"method": "strip_photo_meta"})


def test_rewrite_refuses_when_gps_remains(tmp_path, monkeypatch):
    """消したはずの写真に撮影場所が残っていれば、新しいファイルを書かずに断る。"""
    src = tmp_path / "a.jpg"
    data = gps_only_photo("jpeg")
    src.write_bytes(data)
    dst = tmp_path / "b.jpg"
    monkeypatch.setattr(remedy_photo, "strip_jpeg", lambda d, o=1: (d, {"meta_blocks": 0, "trailer_bytes": 0}))
    with pytest.raises(RemedyError, match="撮影場所"):
        remedy_photo.rewrite_photo_file(str(src), str(dst), "strip_photo_meta", select_positions({}))
    assert not dst.exists()


def test_other_methods_are_not_offered_for_photo(tmp_path):
    p = tmp_path / "src" / "photo.jpg"
    p.parent.mkdir()
    p.write_bytes(photo_jpeg())
    svc, _store, job = make_service(tmp_path, [p], ocr=False)
    analyze(svc, job, p)
    with pytest.raises(RemedyError, match="方法が正しくありません"):
        svc.preview(job, str(p), {"method": "delete_rows"})
    assert remediate.unsupported_reason("delete_rows", str(p), {"status": "scanned", "layout": "photo"})


def test_photo_in_zip(tmp_path, trash):
    """zip の中の写真の情報も消せる（ほかの項目は変えない）。"""
    arc = tmp_path / "src" / "photos.zip"
    arc.parent.mkdir()
    data = photo_jpeg()
    with zipfile.ZipFile(arc, "w") as z:
        z.writestr("a/photo.jpg", data)
        z.writestr("readme.txt", "nothing here")
    svc, store, job = make_archive_service(tmp_path, arc)
    item = find_item(store, job, arc, "a/photo.jpg")
    res, pv = run_inner(svc, job, arc, item, method="strip_photo_meta")
    assert res["state"] == "done", res
    with zipfile.ZipFile(arc) as z:
        new = z.read("a/photo.jpg")
        assert z.read("readme.txt") == b"nothing here"
    assert_no_needles(new)
    assert pixels(new) == pixels(data)


def test_photo_with_only_xmp_jpeg_from_existing_helper(tmp_path):
    """XMP だけの JPEG（既存の検体の作り方）でも、XMP の塊が消える。"""
    data = _jpeg_with_xmp(_xmp_packet(), size=(64, 64))
    new, stats = remedy_photo.strip_jpeg(data)
    assert stats["meta_blocks"] >= 1 and b"<x:xmpmeta" not in new
    assert pixels(new) == pixels(data)
