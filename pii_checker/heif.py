"""HEIF（HEIC・AVIF。iPhone などの写真）の箱の作りをたどって、写真の情報（EXIF・XMP）の項目の置き場を探す。

HEIF は ISO の箱（大きさ 4 バイト＋種類 4 文字）を重ねた形で、写真の情報は画像と同じく「項目」として持つ。
項目の一覧（meta の中の iinf）で種類（Exif・mime の application/rdf+xml）を見て、置き場の表（iloc）で
ファイルの中の位置と長さ（いくつかに分かれていることがある）を引く。画像を解く部品（HEVC・AV1）は使わない。

検査（formats.misc）は、ここで引いた EXIF・XMP の中身を読む。対処（remedy_photo）は、その位置のバイトだけを
同じ長さの空の情報で塗りつぶし、それ以外のバイト（画像のデータ・箱の作り）は元のまま残す。
"""

from __future__ import annotations

import bisect
import struct
from dataclasses import dataclass, field

# HEIF の印（ftyp の主・互換の銘柄）。HEIC・HEIF の画像と並び、AVIF も同じ作り
HEIF_BRANDS = {
    b"heic",
    b"heix",
    b"heim",
    b"heis",
    b"hevc",
    b"hevx",
    b"hevm",
    b"hevs",
    b"mif1",
    b"mif2",
    b"msf1",
    b"avif",
    b"avis",
    b"avio",
}
XMP_MIME = b"application/rdf+xml"
MAX_META_BOX = 16 * 1024 * 1024  # meta の箱を丸ごと読む上限（ふつうは数 KB）
MAX_PAYLOAD = 16 * 1024 * 1024  # 写真の情報の項目を読む上限（全部の項目の合計。ふつうは数十 KB）
MAX_META_ITEMS = 64  # 写真の情報の項目の数の上限（ふつうは EXIF と XMP の 2 つ）
MAX_META_EXTENTS = 1024  # 写真の情報の項目 1 つの置き場の数の上限（ふつうは 1 つ）
MAX_TOP_BOXES = 100_000  # たどる一番外の箱の数の上限（壊れた作りで止まらないため）
MAX_ITEMS = 100_000  # 項目の数の上限


class HeifError(ValueError):
    """HEIF の作りが読めない・対応しない形。文は使う人向けの日本語。"""


@dataclass
class MetaItem:
    """写真の情報の項目（kind は "exif" か "xmp"）と、ファイルの中の置き場（始まりの位置と長さの並び）。"""

    kind: str
    item_id: int
    extents: list[tuple[int, int]] = field(default_factory=list)

    @property
    def length(self) -> int:
        return sum(n for _, n in self.extents)


@dataclass
class Layout:
    """HEIF の中の写真の情報の項目と、触ってはいけない範囲（ほかの項目のデータ・箱の作り）。"""

    items: list[MetaItem]
    protected: list[tuple[int, int]]  # (始まり, 終わり) を並べてまとめたもの。写真の情報の置き場と重なってはいけない


def is_heif(head: bytes) -> bool:
    """先頭が HEIF の ftyp の箱か（主の銘柄か互換の銘柄のどれかが HEIF のもの）。"""
    if len(head) < 16 or head[4:8] != b"ftyp":
        return False
    size = struct.unpack(">I", head[:4])[0]
    if size < 16:
        return False
    body = head[8 : min(size, len(head))]
    brands = {body[0:4]} | {body[i : i + 4] for i in range(8, len(body) - 3, 4)}
    return bool(brands & HEIF_BRANDS)


def _boxes(buf: bytes, pos: int, end: int):
    """buf[pos:end] の箱を順に返す（種類・中身の始まり・箱の終わり）。作りが壊れていれば HeifError。"""
    while pos < end:
        if end - pos < 8:
            raise HeifError("HEIF の箱が途中で切れています")
        size, typ = struct.unpack(">I4s", buf[pos : pos + 8])
        hdr = 8
        if size == 1:
            if end - pos < 16:
                raise HeifError("HEIF の箱が途中で切れています")
            size = struct.unpack(">Q", buf[pos + 8 : pos + 16])[0]
            hdr = 16
        elif size == 0:
            size = end - pos
        if size < hdr or pos + size > end:
            raise HeifError("HEIF の箱の大きさが合いません")
        yield typ, pos + hdr, pos + size
        pos += size


def _cstring(buf: bytes, pos: int, end: int) -> tuple[bytes, int]:
    """NUL で終わる文字列と、その次の位置。終わりが無ければ end までを返す。"""
    stop = buf.find(b"\x00", pos, end)
    if stop < 0:
        return buf[pos:end], end
    return buf[pos:stop], stop + 1


def _uint(buf: bytes, pos: int, size: int, end: int) -> tuple[int, int]:
    """大きさ size（0・4・8 バイト）のビッグエンディアンの数と、その次の位置。"""
    if size == 0:
        return 0, pos
    if size not in (4, 8) or pos + size > end:
        raise HeifError("HEIF の置き場の表（iloc）が読めません")
    return int.from_bytes(buf[pos : pos + size], "big"), pos + size


def _parse_iinf(buf: bytes, start: int, end: int) -> dict[int, tuple[bytes, bytes]]:
    """項目の一覧（iinf）を読む。項目の番号 → （種類 4 文字・mime の中身の種類）。版 0・1 の項目は種類を持たないので飛ばす。"""
    if end - start < 6:
        raise HeifError("HEIF の項目の一覧（iinf）が読めません")
    version = buf[start]
    pos = start + 4 + (2 if version == 0 else 4)
    out: dict[int, tuple[bytes, bytes]] = {}
    for typ, body, box_end in _boxes(buf, pos, end):
        if typ != b"infe" or box_end - body < 4:
            continue
        ver = buf[body]
        p = body + 4
        if ver < 2:
            continue
        id_size = 2 if ver == 2 else 4
        if p + id_size + 2 + 4 > box_end:
            raise HeifError("HEIF の項目（infe）が読めません")
        item_id = int.from_bytes(buf[p : p + id_size], "big")
        p += id_size + 2  # 項目の番号・守りの番号
        item_type = buf[p : p + 4]
        p += 4
        _name, p = _cstring(buf, p, box_end)
        content_type = b""
        if item_type == b"mime":
            content_type, p = _cstring(buf, p, box_end)
        out[item_id] = (item_type, content_type)
        if len(out) > MAX_ITEMS:
            raise HeifError("HEIF の項目が多すぎます")
    return out


def _parse_iloc(buf: bytes, start: int, end: int) -> dict[int, tuple[int, int, list[tuple[int, int]]]]:
    """置き場の表（iloc）を読む。項目の番号 → （作り方・外のファイルの番号・（位置, 長さ）の並び）。位置は base を足した値。"""
    if end - start < 8:
        raise HeifError("HEIF の置き場の表（iloc）が読めません")
    version = buf[start]
    if version > 2:
        raise HeifError(f"HEIF の置き場の表（iloc）の版 {version} には対応していません")
    offset_size = buf[start + 4] >> 4
    length_size = buf[start + 4] & 0x0F
    base_size = buf[start + 5] >> 4
    index_size = buf[start + 5] & 0x0F if version in (1, 2) else 0
    if any(s not in (0, 4, 8) for s in (offset_size, length_size, base_size, index_size)):
        raise HeifError("HEIF の置き場の表（iloc）が読めません")
    pos = start + 6
    count_size = 2 if version < 2 else 4
    if pos + count_size > end:
        raise HeifError("HEIF の置き場の表（iloc）が読めません")
    count = int.from_bytes(buf[pos : pos + count_size], "big")
    pos += count_size
    if count > MAX_ITEMS:
        raise HeifError("HEIF の項目が多すぎます")
    out: dict[int, tuple[int, int, list[tuple[int, int]]]] = {}
    for _ in range(count):
        id_size = 2 if version < 2 else 4
        need = id_size + (2 if version in (1, 2) else 0) + 2
        if pos + need > end:
            raise HeifError("HEIF の置き場の表（iloc）が途中で切れています")
        item_id = int.from_bytes(buf[pos : pos + id_size], "big")
        pos += id_size
        method = 0
        if version in (1, 2):
            method = struct.unpack(">H", buf[pos : pos + 2])[0] & 0x0F
            pos += 2
        data_ref = struct.unpack(">H", buf[pos : pos + 2])[0]
        pos += 2
        base, pos = _uint(buf, pos, base_size, end)
        if pos + 2 > end:
            raise HeifError("HEIF の置き場の表（iloc）が途中で切れています")
        n_extents = struct.unpack(">H", buf[pos : pos + 2])[0]
        pos += 2
        extents = []
        for _ in range(n_extents):
            _index, pos = _uint(buf, pos, index_size, end)
            offset, pos = _uint(buf, pos, offset_size, end)
            length, pos = _uint(buf, pos, length_size, end)
            extents.append((base + offset, length))
        out[item_id] = (method, data_ref, extents)
    return out


def _inside(regions: list[tuple[int, int]], start: int, stop: int) -> bool:
    """[start, stop) が、並べた重ならない範囲 regions のどれか 1 つに収まるか。"""
    i = bisect.bisect_right(regions, (start, float("inf"))) - 1
    return i >= 0 and regions[i][0] <= start and stop <= regions[i][1]


def overlaps(regions: list[tuple[int, int]], start: int, stop: int) -> bool:
    """[start, stop) が、並べて重なりをまとめた範囲 regions（(始まり, 終わり)）のどれかと重なるか。"""
    i = bisect.bisect_right(regions, (start, float("inf"))) - 1
    if i >= 0 and regions[i][1] > start:
        return True
    return i + 1 < len(regions) and regions[i + 1][0] < stop


def merge_regions(regions: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """範囲を並べて、重なる・接するものをまとめる（overlaps に渡す形にする）。"""
    out: list[tuple[int, int]] = []
    for s, e in sorted(regions):
        if out and s <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], e))
        elif s < e:
            out.append((s, e))
    return out


def read_layout(f, size: int) -> Layout:
    """開いたファイル f（大きさ size）の HEIF の作りから、写真の情報の項目の置き場を引く。読めない作りなら HeifError。"""
    f.seek(0)
    if not is_heif(f.read(64)):
        raise HeifError("HEIF（HEIC・AVIF）の始まりの印がありません")
    pos = 0
    meta = None  # (箱の始まり, 箱の終わり)
    mdats: list[tuple[int, int]] = []  # 画像などのデータの箱（mdat）の中身の範囲。写真の情報はここか idat にだけ置ける
    for _ in range(MAX_TOP_BOXES):
        if pos >= size:
            break
        f.seek(pos)
        head = f.read(16)
        if len(head) < 8:
            raise HeifError("HEIF の箱が途中で切れています")
        box_size, typ = struct.unpack(">I4s", head[:8])
        hdr = 8
        if box_size == 1:
            if len(head) < 16:
                raise HeifError("HEIF の箱が途中で切れています")
            box_size = struct.unpack(">Q", head[8:16])[0]
            hdr = 16
        elif box_size == 0:
            box_size = size - pos
        if box_size < hdr or pos + box_size > size:
            raise HeifError("HEIF の箱の大きさが合いません")
        if typ == b"mdat":
            mdats.append((pos + hdr, pos + box_size))
        if typ == b"meta":
            if meta is not None:
                raise HeifError("HEIF に meta の箱が 2 つあります")
            meta = (pos, pos + box_size)
        pos += box_size
    else:
        raise HeifError("HEIF の箱が多すぎます")
    if meta is None:
        raise HeifError("HEIF に項目の一覧（meta の箱）がありません")
    if meta[1] - meta[0] > MAX_META_BOX:
        raise HeifError("HEIF の meta の箱が大きすぎます")
    f.seek(meta[0])
    buf = f.read(meta[1] - meta[0])
    hdr = 16 if struct.unpack(">I", buf[:4])[0] == 1 else 8
    iinf = iloc = idat = None
    for typ, body, box_end in _boxes(buf, hdr + 4, len(buf)):  # meta は版と旗の 4 バイトを持つ
        if typ == b"iinf":
            iinf = _parse_iinf(buf, body, box_end)
        elif typ == b"iloc":
            iloc = _parse_iloc(buf, body, box_end)
        elif typ == b"idat":
            idat = (meta[0] + body, meta[0] + box_end)
    if iinf is None or iloc is None:
        raise HeifError("HEIF に項目の一覧（iinf）か置き場の表（iloc）がありません")
    items: list[MetaItem] = []
    protected: list[tuple[int, int]] = [meta]  # 箱の作りそのもの（idat の中身は項目ごとに分けて見る）
    if idat is not None:
        protected = [(meta[0], idat[0]), (idat[1], meta[1])]
    total = 0  # 写真の情報の項目の長さの合計
    data_regions = sorted([*mdats, *([idat] if idat else [])])  # 重ならない（一番外の箱と meta の中の箱）
    for item_id, (method, data_ref, extents) in iloc.items():
        item_type, content_type = iinf.get(item_id, (b"", b""))
        kind = "exif" if item_type == b"Exif" else "xmp" if item_type == b"mime" and content_type == XMP_MIME else ""
        if kind and len(extents) > MAX_META_EXTENTS:
            raise HeifError("HEIF の写真の情報の置き場が細かく分かれすぎています")
        absolute = []
        for offset, length in extents:
            if method == 0:
                start = offset
                stop = start + length if length else size  # 長さ 0 は「ファイルの終わりまで」
            elif method == 1 and idat is not None:
                start = idat[0] + offset
                stop = start + length if length else idat[1]
                if stop > idat[1]:
                    raise HeifError("HEIF の項目の置き場が meta の中のデータ（idat）の外を指しています")
            else:  # 作り方 2（ほかの項目から作る）・idat の無い作り方 1
                if kind:
                    raise HeifError("この HEIF の写真の情報は、対応していない置き方で入っています")
                continue
            if start > stop or stop > size:
                if not kind:  # 写真の情報でない項目の壊れた置き場は、ファイルの中の分だけを守る範囲にする
                    start = min(start, size)
                    absolute.append((start, min(max(stop, start), size)))
                    continue
                raise HeifError("HEIF の項目の置き場がファイルの外を指しています")
            if kind and not _inside(data_regions, start, stop):
                # 箱の頭（大きさと種類）や ftyp などの作りを塗ると、ファイルが壊れる
                raise HeifError("この HEIF の写真の情報は、データの箱（mdat・idat）の外に置かれています")
            absolute.append((start, stop))
        if kind and data_ref != 0:
            raise HeifError("この HEIF の写真の情報は、別のファイルに置かれています")
        if kind:
            if not absolute:
                continue
            items.append(MetaItem(kind, item_id, [(s, e - s) for s, e in absolute]))
            total += sum(e - s for s, e in absolute)
            if len(items) > MAX_META_ITEMS or total > MAX_PAYLOAD:
                # 同じ置き場を何度も指す細工で、読む量が膨らまないようにする
                raise HeifError("HEIF の写真の情報の項目が多すぎるか大きすぎます")
        else:
            protected.extend(absolute)
    items.sort(key=lambda m: m.extents[0][0])
    return Layout(items, merge_regions(protected))


def read_payload(f, item: MetaItem) -> bytes:
    """項目の中身（分かれた置き場をつないだもの）を読む。大きすぎれば HeifError。"""
    if item.length > MAX_PAYLOAD:
        raise HeifError("HEIF の写真の情報が大きすぎます")
    parts = []
    for start, length in item.extents:
        f.seek(start)
        part = f.read(length)
        if len(part) != length:
            raise HeifError("HEIF の項目が途中で切れています")
        parts.append(part)
    return b"".join(parts)


def exif_tiff(payload: bytes) -> bytes | None:
    """EXIF の項目の中身から TIFF の形の部分を取り出す。読めなければ None。

    項目の頭 4 バイトは TIFF の始まりまでの距離（ふつうは 6 で「Exif\\0\\0」が続く。Windows は 0）。
    """
    if len(payload) < 4:
        return None
    start = 4 + int.from_bytes(payload[:4], "big")
    tiff = payload[start:]
    if tiff[:4] in (b"II*\x00", b"MM\x00*"):
        return tiff
    for mark in (b"II*\x00", b"MM\x00*"):  # 距離が合わない書き手のもの（頭の近くを探す）
        pos = payload.find(mark, 4, 64)
        if pos >= 0:
            return payload[pos:]
    return None
