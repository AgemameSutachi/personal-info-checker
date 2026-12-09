"""HEIF（HEIC・AVIF）の主の画像以外の画像（連写・画像の集まり）も OCR で読む（heif.read_images・misc.handle_image_unsupported）の試験。

守ること: 主の画像のほかに単独で見せる画像も読む・縮小版・補助の画像（奥行きなど）・隠した画像・格子の区画・
主の画像の別の版・同じ置き場の画像は読まない・開けない画像や上限を超えた画像が残れば「一部だけ検査」にする。
検体は、PIL（AVIF）か Windows の符号器（HEIC）で作った 1 枚の HEIF に、別の 1 枚の画像のデータを項目として足して作る。
検体はすべて pytest の tmp_path に作る。画面は開かない。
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

from pii_checker import heif, ocr  # noqa: E402
from pii_checker.engine import scan_file  # noqa: E402
from pii_checker.formats import misc  # noqa: E402
from pii_checker.models import ScanOptions, Status  # noqa: E402
from test_ocr import _render, _to_heic, needs_ocr  # noqa: E402

PHONE_LINE = ["電話 090-1234-5678"]
NAME_LINE = ["氏名 山田太郎"]


def _box(typ: bytes, body: bytes) -> bytes:
    return struct.pack(">I", 8 + len(body)) + typ + body


def _top(data: bytes, pos: int, end: int):
    """data[pos:end] の箱を順に返す（種類・箱の始まり・箱の終わり）。"""
    while pos < end:
        size, typ = struct.unpack(">I4s", data[pos : pos + 8])
        yield typ, pos, pos + size
        pos += size


def _meta(data: bytes) -> tuple[int, int, dict[bytes, tuple[int, int]]]:
    """meta の箱の範囲と、中の箱の（種類 → 中身の始まり・箱の終わり）。"""
    start, end = next((s, e) for t, s, e in _top(data, 0, len(data)) if t == b"meta")
    children = {t: (s + 8, e) for t, s, e in _top(data, start + 12, end)}
    return start, end, children


def _primary_data(data: bytes) -> bytes:
    """1 枚の HEIF の主の画像の符号化したデータ。"""
    _s, _e, ch = _meta(data)
    pitm = int.from_bytes(data[ch[b"pitm"][0] + 4 : ch[b"pitm"][0] + 6], "big")
    method, _ref, extents = heif._parse_iloc(data, *ch[b"iloc"])[pitm]
    assert method == 0
    return b"".join(data[o : o + n] for o, n in extents)


def add_images(base: bytes, extras: list[dict]) -> bytes:
    """1 枚の HEIF（base）に画像の項目を足す。足した項目は主の画像と同じ性質（大きさ・符号化の設定）を持つ。

    extras の要素: {"data": 符号化したデータ, "hidden": 隠すか, "ref": （つながりの種類, 先の項目の番号）か None,
    "altr": 主の画像（True）か、その番号の項目と同じ絵の別の版にするか, "same_as": 置き場を同じにする項目の番号（data の代わり）}。
    足した項目の番号は、base の項目の番号の最大＋1 から順。データは末尾の mdat に置く。
    """
    m_start, m_end, ch = _meta(base)
    pitm = int.from_bytes(base[ch[b"pitm"][0] + 4 : ch[b"pitm"][0] + 6], "big")
    iloc = heif._parse_iloc(base, *ch[b"iloc"])
    iinf_s, iinf_e = ch[b"iinf"]
    infes = base[iinf_s + 4 + (2 if base[iinf_s] == 0 else 4) : iinf_e]
    count = len(heif._parse_iinf(base, iinf_s, iinf_e))
    # 主の画像の性質の結びつき（ipma の 1 項目分）を写す
    iprp_s, iprp_e = ch[b"iprp"]
    ipma_s, ipma_e = next((s + 8, e) for t, s, e in _top(base, iprp_s, iprp_e) if t == b"ipma")
    ver, flags = base[ipma_s], int.from_bytes(base[ipma_s + 1 : ipma_s + 4], "big")
    n_entries = struct.unpack(">I", base[ipma_s + 4 : ipma_s + 8])[0]
    id_size, assoc_size = (2 if ver < 1 else 4), (2 if flags & 1 else 1)
    p = ipma_s + 8
    entries = []
    primary_assoc = None
    for _ in range(n_entries):
        item_id = int.from_bytes(base[p : p + id_size], "big")
        n = base[p + id_size]
        raw = base[p + id_size + 1 : p + id_size + 1 + n * assoc_size]
        entries.append((item_id, n, raw))
        if item_id == pitm:
            primary_assoc = (n, raw)
        p += id_size + 1 + n * assoc_size
    first = max(iloc) + 1
    tail = b""
    new_iloc = dict(iloc)
    new_infes = infes
    refs = b""
    groups = b""
    for k, extra in enumerate(extras):
        item_id = first + k
        new_infes += _box(
            b"infe", bytes([2, 0, 0, 1 if extra.get("hidden") else 0]) + struct.pack(">HH", item_id, 0) + b"hvc1\x00"
        )
        if "same_as" in extra:
            new_iloc[item_id] = new_iloc[extra["same_as"]]
        else:
            new_iloc[item_id] = (0, 0, [(-(len(tail) + 1), len(extra["data"]))])  # 位置は後で決める（負の印）
            tail += extra["data"]
        entries.append((item_id, *primary_assoc))
        if extra.get("ref"):
            typ, to = extra["ref"]
            refs += _box(typ, struct.pack(">HHH", item_id, 1, to))
        if extra.get("altr"):
            with_id = pitm if extra["altr"] is True else extra["altr"]
            groups += _box(b"altr", struct.pack(">IIIII", 0, 900 + k, 2, with_id, item_id))
    # 主の画像の項目の種類を足した項目にも合わせる（AVIF なら av01）
    ptype = heif._parse_iinf(base, iinf_s, iinf_e)[pitm][0]
    new_infes = new_infes.replace(b"hvc1\x00", ptype + b"\x00")

    def build(shift: int, tail_at: int) -> bytes:
        iinf = _box(b"iinf", bytes(4) + struct.pack(">H", count + len(extras)) + new_infes)
        body = bytes([1, 0, 0, 0, 0x44, 0x00]) + struct.pack(">H", len(new_iloc))  # 版 1・位置と長さは 4 バイト
        for item_id, (method, ref, extents) in new_iloc.items():
            body += struct.pack(">HHHH", item_id, method, ref, len(extents))
            for off, n in extents:
                if off < 0:
                    off = tail_at + (-off - 1)
                elif method == 0 and off >= m_end:
                    off += shift
                body += struct.pack(">II", off, n)
        iloc_box = _box(b"iloc", body)
        ipma = bytes([ver]) + flags.to_bytes(3, "big") + struct.pack(">I", len(entries))
        for item_id, n, raw in entries:
            ipma += item_id.to_bytes(id_size, "big") + bytes([n]) + raw
        iprp = b"".join(_box(b"ipma", ipma) if t == b"ipma" else base[s:e] for t, s, e in _top(base, iprp_s, iprp_e))
        parts = []
        for t, s, e in _top(base, m_start + 12, m_end):
            if t == b"iinf":
                parts.append(iinf)
            elif t == b"iloc":
                parts.append(iloc_box)
            elif t == b"iprp":
                parts.append(_box(b"iprp", iprp))
            elif t != b"grpl":  # iref は下で足す
                parts.append(base[s:e])
        if refs:
            old = [p for p in parts if p[4:8] == b"iref"]
            if old:
                parts[parts.index(old[0])] = _box(b"iref", old[0][8:] + refs)
            else:
                parts.append(_box(b"iref", bytes(4) + refs))
        if groups:
            parts.append(_box(b"grpl", groups))
        return _box(b"meta", base[m_start + 8 : m_start + 12] + b"".join(parts))

    meta = build(0, 0)
    shift = len(meta) - (m_end - m_start)
    body_len = len(base) + shift
    meta = build(shift, body_len + 8)
    assert len(meta) - (m_end - m_start) == shift
    return base[:m_start] + meta + base[m_end:] + _box(b"mdat", tail)


def pil_avif(lines: list[str]) -> bytes:
    buf = io.BytesIO()
    _render(lines, 32).save(buf, "AVIF", quality=90)
    return buf.getvalue()


def windows_heic(lines: list[str]) -> bytes:
    """Windows の符号器で作る HEIC（前の試験が主のスレッドを STA にしていても作れるよう、別のスレッドで作る）。"""
    with ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(_to_heic, _render(lines, 32)).result()


def scan(tmp_path, data: bytes, name: str = "photo.avif", **options):
    p = tmp_path / name
    p.write_bytes(data)
    return scan_file(str(p), ScanOptions(temp_dir=str(tmp_path), ocr=True, **options)).items[0]


# ---------------------------------------------------------------- 作りから画像を引く


def test_read_images_skips_auxiliary_items():
    """主の画像以外に単独で見せる画像だけを引く（隠した・縮小版・補助・主の別の版・同じ置き場のものは除く）。"""
    base = pil_avif(PHONE_LINE)
    other = _primary_data(pil_avif(NAME_LINE))
    data = add_images(
        base,
        [
            {"data": other},  # 2: 読む
            {"data": other, "hidden": True},  # 3: 隠した
            {"data": other, "ref": (b"thmb", 1)},  # 4: 縮小版
            {"data": other, "ref": (b"auxl", 1)},  # 5: 補助（奥行きなど）
            {"data": other, "altr": True},  # 6: 主の画像の別の版
            {"same_as": 1},  # 7: 主の画像と同じ置き場
            {"same_as": 2},  # 8: 2 と同じ置き場
            {"data": other + b"\x00"},  # 9: 読む
            {"data": other + b"\x00\x00", "altr": 9},  # 10: 9 の別の版
        ],
    )
    images = heif.read_images(io.BytesIO(data), len(data))
    assert images.primary == 1 and images.others == [2, 9] and images.skipped == 0, images
    assert heif.read_images(io.BytesIO(base), len(base)).others == []  # 1 枚だけのもの（陰性対照）
    swapped = heif.with_primary(data, images, 9)
    assert len(swapped) == len(data) and heif.read_images(io.BytesIO(swapped), len(swapped)).primary == 9


def test_read_images_limits_count(monkeypatch):
    base = pil_avif(PHONE_LINE)
    data = add_images(base, [{"data": bytes([k])} for k in range(5)])
    monkeypatch.setattr(heif, "MAX_OTHER_IMAGES", 3)
    images = heif.read_images(io.BytesIO(data), len(data))
    assert images.others == [2, 3, 4] and images.skipped == 2, images


def test_read_images_primary_after_its_copy():
    """主の画像より前に同じ置き場の項目があっても、同じ絵を二度読まない。"""
    data = add_images(pil_avif(PHONE_LINE), [{"same_as": 1}])
    images = heif.read_images(io.BytesIO(data), len(data))
    swapped = heif.with_primary(data, images, 2)
    assert heif.read_images(io.BytesIO(swapped), len(swapped)).others == []


def test_with_primary_refuses_too_large_id():
    images = heif.Images(primary=1, others=[70000], skipped=0, pitm_at=0, pitm_size=2)
    with pytest.raises(heif.HeifError):
        heif.with_primary(b"\x00" * 8, images, 70000)


# ---------------------------------------------------------------- OCR で読む


@needs_ocr
@pytest.mark.parametrize("kind", ["avif", "heic"])
def test_other_images_are_read(tmp_path, kind):
    """主の画像（電話番号）のほかの画像（氏名）も読む。主の画像だけのものは前と同じ書き方。"""
    make = pil_avif if kind == "avif" else windows_heic
    base = make(PHONE_LINE)
    single = scan(tmp_path, base, f"one.{kind}")
    assert single.status == Status.SCANNED and "name" not in single.finding_counts, single.finding_counts
    assert "枚" not in single.method, single.method  # 陰性対照: 1 枚だけなら枚数は書かない
    data = add_images(base, [{"data": _primary_data(make(NAME_LINE))}])
    item = scan(tmp_path, data, f"two.{kind}")
    assert item.status == Status.SCANNED, item.reason
    assert "phone" in item.finding_counts and "name" in item.finding_counts, item.finding_counts
    assert "ほか 1 枚" in item.method and "Windows の部品" in item.method, item.method
    assert any(f.location.startswith("OCR 画像2 ") for f in item.findings), [f.location for f in item.findings]


@needs_ocr
def test_auxiliary_images_are_not_read(tmp_path):
    """縮小版・補助の画像は、文字が写っていても読まない（主の画像の写し・奥行きの図なので）。"""
    other = _primary_data(pil_avif(NAME_LINE))
    data = add_images(
        pil_avif(PHONE_LINE), [{"data": other, "ref": (b"thmb", 1)}, {"data": other, "ref": (b"auxl", 1)}]
    )
    item = scan(tmp_path, data)
    assert item.status == Status.SCANNED and "name" not in item.finding_counts, item.finding_counts
    assert "枚" not in item.method, item.method


@needs_ocr
def test_broken_other_image_is_partial(tmp_path):
    """開けない画像が残れば「一部だけ検査」にし、読めた画像の検出は残す。"""
    data = add_images(pil_avif(PHONE_LINE), [{"data": b"\x00" * 64}])
    item = scan(tmp_path, data)
    assert item.status == Status.PARTIAL, (item.status, item.reason)
    assert "開けなかった画像 1 枚" in item.reason and "phone" in item.finding_counts, item.reason


@needs_ocr
def test_too_many_images_is_partial(tmp_path, monkeypatch):
    other = _primary_data(pil_avif(NAME_LINE))
    data = add_images(pil_avif(PHONE_LINE), [{"data": other}, {"data": other + b"\x00"}])
    monkeypatch.setattr(heif, "MAX_OTHER_IMAGES", 1)
    item = scan(tmp_path, data)
    assert item.status == Status.PARTIAL and "読まなかった画像 1 枚" in item.reason, item.reason
    assert "name" in item.finding_counts and "ほか 2 枚" in item.method, (item.finding_counts, item.method)


class FakeHeif:
    """pillow-heif で開いた複数の画像の代わり（seek で切り替わる。2 枚目は開けない）。"""

    def __init__(self, texts, broken=()):
        self.texts, self.broken, self.at = texts, broken, 0
        self.n_frames = len(texts)
        self.size = (800, 600)

    def tell(self):
        return self.at

    def seek(self, i):
        if i in self.broken:
            raise OSError("Invalid input")
        self.at = i

    def load(self):
        pass


def test_pillow_heif_reads_other_images(tmp_path, monkeypatch):
    """Windows の部品で開けず pillow-heif で開いたときも、ほかの画像を順に読む。開けない画像があれば一部だけ検査。"""
    p = tmp_path / "photo.heic"
    p.write_bytes(b"\x00\x00\x00\x18ftypheic" + b"\x00" * 64)
    monkeypatch.setattr(ocr, "is_available", lambda: True)

    def missing(data):
        raise ValueError("[WinError -2003292336]")

    fake = FakeHeif(["電話 090-1234-5678", "", "氏名 山田太郎"], broken={1})
    monkeypatch.setattr(ocr, "open_with_wic", missing)
    monkeypatch.setattr(misc, "_open_heif_with_pillow", lambda data: fake)
    monkeypatch.setattr(ocr, "ocr_pil_image", lambda img: img.texts[img.at])
    item = scan_file(str(p), ScanOptions(temp_dir=str(tmp_path), ocr=True)).items[0]
    assert item.status == Status.PARTIAL and "開けなかった画像 1 枚" in item.reason, item.reason
    assert "phone" in item.finding_counts and "name" in item.finding_counts, item.finding_counts
    assert "pillow-heif" in item.method and "ほか 2 枚" in item.method, item.method


@needs_ocr
@pytest.mark.parametrize(
    "extra,word", [({"data": b"\x00" * 64}, "開けなかった画像 1 枚"), (None, "読まなかった画像 1 枚")]
)
def test_small_images_with_unread_ones_are_partial(tmp_path, monkeypatch, extra, word):
    """開けた画像がどれも小さくても、開けない・読まなかった画像が残れば「検査不要」にせず一部だけ検査にする。"""
    other = _primary_data(pil_avif(NAME_LINE))
    extras = [extra] if extra else [{"data": other}, {"data": other + b"\x00"}]
    monkeypatch.setattr(heif, "MAX_OTHER_IMAGES", 1)
    item = scan(tmp_path, add_images(pil_avif(PHONE_LINE), extras), min_image_px=100_000)
    assert item.status == Status.PARTIAL and word in item.reason, (item.status, item.reason)
    assert "文字を読み取れる大きさでない" in item.reason and "読めた画像" not in item.reason, item.reason


def test_pillow_heif_skips_alternates(tmp_path, monkeypatch):
    """pillow-heif が数える画像の数が作りと合えば、主の画像の別の版・同じ置き場の画像は読まない。"""
    data = add_images(pil_avif(PHONE_LINE), [{"data": b"\x01" * 64, "altr": True}, {"same_as": 1}])
    monkeypatch.setattr(ocr, "is_available", lambda: True)

    def missing(data):
        raise ValueError("[WinError -2003292336]")

    fake = FakeHeif(["電話 090-1234-5678", "氏名 山田太郎", "氏名 山田太郎"])
    monkeypatch.setattr(ocr, "open_with_wic", missing)
    monkeypatch.setattr(misc, "_open_heif_with_pillow", lambda data: fake)
    monkeypatch.setattr(ocr, "ocr_pil_image", lambda img: img.texts[img.at])
    item = scan(tmp_path, data)
    assert item.status == Status.SCANNED and "name" not in item.finding_counts, item.finding_counts
    assert "phone" in item.finding_counts and "枚" not in item.method, item.method


def test_opener_counting_fewer_images_is_partial(tmp_path, monkeypatch):
    """開いた部品が作りより少なく数えた（Pillow 自身の AVIF の部品は 1 枚と数える）ら、数えなかった画像を黙って抜かず一部だけ検査にする。"""
    other = _primary_data(pil_avif(NAME_LINE))
    data = add_images(pil_avif(PHONE_LINE), [{"data": other}, {"data": other + b"\x00"}])
    monkeypatch.setattr(ocr, "is_available", lambda: True)

    def missing(data):
        raise ValueError("[WinError -2003292336]")

    fake = FakeHeif(["電話 090-1234-5678"])  # 1 枚と数える部品
    monkeypatch.setattr(ocr, "open_with_wic", missing)
    monkeypatch.setattr(misc, "_open_heif_with_pillow", lambda data: fake)
    monkeypatch.setattr(ocr, "ocr_pil_image", lambda img: img.texts[img.at])
    item = scan(tmp_path, data)
    assert item.status == Status.PARTIAL and "開けなかった画像 2 枚" in item.reason, (item.status, item.reason)
    assert "phone" in item.finding_counts and "ほか 2 枚" in item.method, item.method


def _no_windows_codec(data):
    raise ValueError("[WinError -2003292336]")


@needs_ocr
def test_avif_opens_with_pillow_without_windows_codec(tmp_path, monkeypatch):
    """Windows の AV1 の部品も pillow-heif も無い PC でも、AVIF は Pillow 自身の部品で開き、ほかの画像も読む。"""
    other = _primary_data(pil_avif(NAME_LINE))
    data = add_images(pil_avif(PHONE_LINE), [{"data": other}])
    monkeypatch.setattr(ocr, "open_with_wic", _no_windows_codec)
    monkeypatch.setitem(sys.modules, "pillow_heif", None)  # 入っていない
    item = scan(tmp_path, data)
    assert item.status == Status.SCANNED, (item.status, item.reason)
    assert "phone" in item.finding_counts and "name" in item.finding_counts, item.finding_counts
    assert "Pillow の AVIF の部品で開いた" in item.method and "ほか 1 枚" in item.method, item.method


def test_heic_without_pillow_heif_is_not_opened_by_pillow(tmp_path, monkeypatch):
    """pillow-heif が無ければ、HEIC は Pillow の AVIF の部品では開かず、拡張の入れ方を案内する。"""
    data = b"\x00\x00\x00\x18ftypmif1\x00\x00\x00\x00mif1heic" + b"\x00" * 64
    monkeypatch.setattr(ocr, "is_available", lambda: True)
    monkeypatch.setattr(ocr, "open_with_wic", _no_windows_codec)
    monkeypatch.setitem(sys.modules, "pillow_heif", None)
    assert misc._open_heif_with_pillow(data) is None
    item = scan(tmp_path, data, name="photo.heic")
    assert item.status == Status.UNCHECKABLE and "HEVC ビデオ拡張機能" in item.reason, (item.status, item.reason)


def test_broken_avif_with_pillow_shows_av1_help(tmp_path, monkeypatch):
    """Pillow 自身の部品でも開けない AVIF は、壊れている可能性と AV1 の拡張の入れ方を出す。"""
    data = pil_avif(PHONE_LINE)
    _s, _e, ch = _meta(data)
    pitm = int.from_bytes(data[ch[b"pitm"][0] + 4 : ch[b"pitm"][0] + 6], "big")
    _method, _ref, extents = heif._parse_iloc(data, *ch[b"iloc"])[pitm]
    broken = bytearray(data)
    off, n = extents[0]
    broken[off : off + n] = b"\xff" * n  # 画像のデータを壊す
    monkeypatch.setattr(ocr, "is_available", lambda: True)
    monkeypatch.setattr(ocr, "open_with_wic", _no_windows_codec)
    monkeypatch.setitem(sys.modules, "pillow_heif", None)
    item = scan(tmp_path, bytes(broken))
    assert item.status == Status.UNCHECKABLE, (item.status, item.reason)
    assert "壊れている可能性" in item.reason and "AV1 ビデオ拡張機能" in item.reason, item.reason


def test_truncated_avif_with_pillow_is_broken_not_missing_codec(tmp_path, monkeypatch):
    """前半だけの AVIF は Pillow の AVIF の部品が作りを読めずに断る。部品が無い扱いにせず、壊れている可能性を出す。"""
    data = pil_avif(PHONE_LINE)
    monkeypatch.setattr(ocr, "is_available", lambda: True)
    monkeypatch.setattr(ocr, "open_with_wic", _no_windows_codec)
    monkeypatch.setitem(sys.modules, "pillow_heif", None)
    item = scan(tmp_path, data[: len(data) // 2])
    assert item.status == Status.UNCHECKABLE, (item.status, item.reason)
    assert "壊れている可能性" in item.reason and "この PC の Windows では" not in item.reason, item.reason
