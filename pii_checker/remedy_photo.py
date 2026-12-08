"""写真（JPEG・PNG・WebP・TIFF・HEIC・AVIF）の情報（EXIF・XMP・IPTC・コメント・PNG の文字の塊）を消す対処。画素は書き換えない。

検査では、写真に人が書き込む文字（撮影者・説明・作成者の連絡先・写っている人など）を検出する（formats.misc の scan_exif・scan_xmp）。
その対処として、ファイルの作りの中の「情報の塊」だけを取り除き、画像のデータ（JPEG の圧縮したデータ・PNG の IDAT・
WebP の VP8／VP8L・TIFF のストリップとタイル）はバイト列のまま写す。消えた後に元と同じ画素に戻るかは、両方を PIL で開いて
画素を比べて確かめる（違えば書き換えない）。HEIC・AVIF は画像を解く部品が無いことが多いので、作りは組み直さず
EXIF・XMP の項目の中身だけをその場で空にし、それ以外のバイトが元と同じことで確かめる（strip_heif）。

残すもの: 向き（EXIF の Orientation。向きを失うと横倒しで表示される）・色の情報（ICC・sRGB・ガンマなど）・
JFIF と Adobe の印（色の変換の決まりで、無くすと色が変わる）・APNG と WebP の動きの情報・TIFF の全部のページ。
消すもの: EXIF（GPS・撮影日時・機種・サムネイルを含む）・XMP（拡張 XMP を含む）・IPTC（Photoshop の情報）・コメント・
そのほかの道具の独自の塊（JPEG の APP3〜APP13・APP15、PNG の tEXt・zTXt・iTXt・eXIf・知らない塊、WebP の知らない塊、
TIFF の説明・撮影者・機種・日時・道具の名前などの項目と縮小版などの別の画像）・
画像の終わりの後ろに付いたデータ（JPEG の連写・深度・HDR の明るさの別の画像など。そこにも写真の情報が入るため）。
"""

from __future__ import annotations

import hashlib
import io
import os
import struct
import zlib

from .heif import is_heif
from .remedy_write import RemedyError, Selection

MAX_PHOTO_BYTES = 512 * 1024 * 1024  # 読み込む写真の大きさの上限（丸ごとメモリに載せるため）
ORIENTATION_TAG = 0x0112
GPS_IFD = 0x8825  # EXIF の撮影場所（GPS）の段
PNG_SIG = b"\x89PNG\r\n\x1a\n"
# 残す PNG の塊（画像そのもの・色・透明・画素の大きさ・APNG の動き）。これ以外（文字・EXIF・時刻・知らない塊）は消す
PNG_KEEP = {
    b"IHDR",
    b"PLTE",
    b"IDAT",
    b"IEND",
    b"tRNS",
    b"cHRM",
    b"gAMA",
    b"iCCP",
    b"sBIT",
    b"sRGB",
    b"cICP",
    b"mDCV",
    b"cLLI",
    b"bKGD",
    b"hIST",
    b"pHYs",
    b"sPLT",
    b"acTL",
    b"fcTL",
    b"fdAT",
}
# 残す WebP の塊（画像そのもの・透明・色・動き・拡張の見出し）。これ以外（EXIF・XMP・知らない塊）は消す
WEBP_KEEP = {b"VP8 ", b"VP8L", b"VP8X", b"ALPH", b"ICCP", b"ANIM", b"ANMF"}
WEBP_FRAME_KEEP = {b"ALPH", b"VP8 ", b"VP8L"}  # 動きのフレーム（ANMF）の中で残す塊
_VP8X_EXIF = 0x08  # VP8X の旗の EXIF・XMP の印（塊を消したら旗も下ろす）
_VP8X_XMP = 0x04
# 残す TIFF の項目（画像を解くのに要るもの・向き・解像度・ページの番号・色）。これ以外（説明・撮影者・機種・日時・
# 道具の名前・EXIF と GPS の段・XMP・IPTC・Photoshop の情報・縮小版などの別の画像（SubIFDs）・知らない項目）は消す
TIFF_KEEP = {
    254,  # NewSubfileType
    255,  # SubfileType
    256,  # ImageWidth
    257,  # ImageLength
    258,  # BitsPerSample
    259,  # Compression
    262,  # PhotometricInterpretation
    263,  # Threshholding
    264,  # CellWidth
    265,  # CellLength
    266,  # FillOrder
    273,  # StripOffsets
    274,  # Orientation
    277,  # SamplesPerPixel
    278,  # RowsPerStrip
    279,  # StripByteCounts
    280,  # MinSampleValue
    281,  # MaxSampleValue
    282,  # XResolution
    283,  # YResolution
    284,  # PlanarConfiguration
    290,  # GrayResponseUnit
    291,  # GrayResponseCurve
    292,  # T4Options
    293,  # T6Options
    296,  # ResolutionUnit
    297,  # PageNumber
    301,  # TransferFunction
    317,  # Predictor
    318,  # WhitePoint
    319,  # PrimaryChromaticities
    320,  # ColorMap
    321,  # HalftoneHints
    322,  # TileWidth
    323,  # TileLength
    324,  # TileOffsets
    325,  # TileByteCounts
    332,  # InkSet
    334,  # NumberOfInks
    336,  # DotRange
    338,  # ExtraSamples
    339,  # SampleFormat
    340,  # SMinSampleValue
    341,  # SMaxSampleValue
    342,  # TransferRange
    347,  # JPEGTables
    529,  # YCbCrCoefficients
    530,  # YCbCrSubSampling
    531,  # YCbCrPositioning
    532,  # ReferenceBlackWhite
    34675,  # ICC（色）
}
# TIFF の値の種類ごとの1つの大きさ（BYTE・ASCII・SHORT・LONG・RATIONAL・SBYTE・UNDEFINED・SSHORT・SLONG・
# SRATIONAL・FLOAT・DOUBLE・IFD）
_TIFF_TYPE_SIZE = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8, 11: 4, 12: 8, 13: 4}
# 画像のデータの置き場（位置の項目 → 長さの項目）。組み直すときに中身を写して位置を付け替える
_TIFF_DATA_TAGS = {273: 279, 324: 325}
_TIFF_SUB_IFDS = 330  # 縮小版などの別の画像の目録（SubIFDs）。消す
_TIFF_OLD_JPEG = 513  # 古い JPEG 圧縮の画像の置き場（JPEGInterchangeFormat）。組み直しに対応しない
_TIFF_NEW_SUBFILE = 254  # NewSubfileType（1 の位が立てば縮小版）
_TIFF_DNG_VERSION = 50706  # DNG の版（撮影したままの写真）
_TIFF_LAYERS = 37724  # Photoshop のレイヤーの本体（ImageSourceData）
_TIFF_GEO = {33550, 33922, 34264, 34735, 34736, 34737}  # GeoTIFF の地図の位置合わせ
MAX_TIFF_PAGES = 10000  # たどる IFD（ページ）の数の上限（輪になった作りで止まらないため）
# 長さを持たない JPEG の印（TEM・RSTn）
_JPEG_STANDALONE = {0x01, *range(0xD0, 0xD8)}


def minimal_exif_tiff(orientation: int) -> bytes:
    """向き（Orientation）だけを持つ EXIF の TIFF の形（リトルエンディアン・項目1つ）。"""
    return (
        b"II*\x00"
        + struct.pack("<I", 8)
        + struct.pack("<H", 1)
        + struct.pack("<HHIHH", ORIENTATION_TAG, 3, 1, orientation, 0)
        + struct.pack("<I", 0)
    )


def _jpeg_keep_segment(marker: int, body: bytes, jfif_kept: bool = False) -> bool:
    """JPEG の区切り（長さを持つもの）を残すか。画像を解くのに要るもの・色の情報だけを残す。

    APP0 は、縮小版の画像を持たない（0×0 の）最初の JFIF だけ残す。JFXX（縮小版の画像）・縮小版を持つ JFIF・
    2つ目からの JFIF・ほかの APP0 は消す（縮小版は別の画像で、顔などが写りうるため）。
    jfif_kept は、すでに JFIF を1つ残したか。
    """
    if marker == 0xE0:
        return not jfif_kept and body.startswith(b"JFIF\x00") and len(body) >= 14 and body[12] == 0 and body[13] == 0
    if marker == 0xE2:  # APP2 は ICC（色）だけ残す。MPF（別の画像の目録）・FlashPix は消す
        return body.startswith(b"ICC_PROFILE\x00")
    if marker == 0xEE:  # APP14 は Adobe（色の変換の決まり）だけ残す
        return body.startswith(b"Adobe")
    if 0xE0 <= marker <= 0xEF or marker == 0xFE:  # そのほかの APPn（EXIF・XMP・IPTC・道具の独自の塊）とコメント
        return False
    return True  # 量子化表・ハフマン表・フレーム・リスタートの間隔など、画像を解くのに要るもの


def _segment_length(data: bytes, pos: int) -> int:
    """pos（0xFF の位置）から始まる区切りの、印を含む全体の長さ。壊れていれば RemedyError。"""
    if pos + 4 > len(data):
        raise RemedyError("JPEG の作りが途中で切れています（元のファイルは変えていません）")
    length = int.from_bytes(data[pos + 2 : pos + 4], "big")
    if length < 2 or pos + 2 + length > len(data):
        raise RemedyError("JPEG の区切りの長さが正しくありません（元のファイルは変えていません）")
    return 2 + length


def strip_jpeg(data: bytes, orientation: int = 1) -> tuple[bytes, dict]:
    """JPEG から写真の情報を取り除いたバイト列と、取り除いたものの数を返す。画像の圧縮したデータはそのまま写す。

    向きが 1（そのまま）以外なら、向きだけの EXIF を JFIF の後ろに置き直す。
    """
    if not data.startswith(b"\xff\xd8"):
        raise RemedyError("JPEG の始まりの印がありません（元のファイルは変えていません）")
    out = bytearray(b"\xff\xd8")
    removed = 0
    exif_at = None  # 向きだけの EXIF を差し込む位置（先頭の APP0 の後ろ）
    jfif_kept = False
    pos = 2
    while True:
        if pos + 2 > len(data) or data[pos] != 0xFF:
            raise RemedyError(
                "JPEG の作りを読めませんでした（画像のデータの前で切れている。元のファイルは変えていません）"
            )
        marker = data[pos + 1]
        if marker == 0xFF:  # 詰め物
            pos += 1
            continue
        if marker in _JPEG_STANDALONE:
            out += data[pos : pos + 2]
            pos += 2
            continue
        if marker == 0xD9:
            raise RemedyError("JPEG に画像のデータがありません（元のファイルは変えていません）")
        size = _segment_length(data, pos)
        if marker != 0xE0 and exif_at is None:
            exif_at = len(out)
        if marker == 0xDA:  # 画像のデータの始まり。ここから終わりの印までを、間に入った情報の塊を除いて写す
            end, drops = _jpeg_image_end(data, pos)
            start = pos
            for d_start, d_end in drops:
                out += data[start:d_start]
                start = d_end
            out += data[start:end]
            removed += len(drops)
            trailer = len(data) - end
            break
        if _jpeg_keep_segment(marker, data[pos + 4 : pos + size], jfif_kept):
            out += data[pos : pos + size]
            jfif_kept = jfif_kept or marker == 0xE0
        else:
            removed += 1
        pos += size
    if exif_at is None:
        exif_at = 2
    if orientation != 1:
        tiff = b"Exif\x00\x00" + minimal_exif_tiff(orientation)
        seg = b"\xff\xe1" + struct.pack(">H", len(tiff) + 2) + tiff
        out[exif_at:exif_at] = seg
    return bytes(out), {"meta_blocks": removed, "trailer_bytes": trailer}


def _jpeg_image_end(data: bytes, pos: int) -> tuple[int, list[tuple[int, int]]]:
    """最初の SOS（pos）から、画像の終わりの印（EOI）の直後までの位置と、間に入った消す区切りの範囲の並び。

    圧縮したデータの中の 0xFF は 0x00 かリスタートの印が続く。プログレッシブの JPEG では、走査の間に表（DHT）や
    次の SOS が入るので、長さを持つ区切りは長さで飛ばす（その中の 0xFFD9 を終わりと読み違えない）。
    間に入ったコメント・APPn（決まりの上では置けるが、まず見ない）は、ほかの所と同じく消す範囲として返す。
    """
    drops: list[tuple[int, int]] = []
    pos += _segment_length(data, pos)
    while True:
        ff = data.find(b"\xff", pos)
        if ff < 0 or ff + 1 >= len(data):
            raise RemedyError(
                "JPEG の終わりの印が見つかりません（途中で切れている可能性。元のファイルは変えていません）"
            )
        nxt = data[ff + 1]
        if nxt == 0x00 or nxt in _JPEG_STANDALONE or nxt == 0xFF:
            pos = ff + 1 if nxt == 0xFF else ff + 2
            continue
        if nxt == 0xD9:
            return ff + 2, drops
        size = _segment_length(data, ff)
        if (0xE0 <= nxt <= 0xEF or nxt == 0xFE) and not _jpeg_keep_segment(nxt, data[ff + 4 : ff + size], True):
            drops.append((ff, ff + size))
        pos = ff + size


def strip_png(data: bytes, orientation: int = 1) -> tuple[bytes, dict]:
    """PNG から写真の情報の塊を取り除いたバイト列と、取り除いた塊の数を返す。IDAT（画像のデータ）はそのまま写す。

    向きが 1 以外なら、向きだけの eXIf を最初の IDAT の前に置き直す。
    """
    if not data.startswith(PNG_SIG):
        raise RemedyError("PNG の始まりの印がありません（元のファイルは変えていません）")
    out = bytearray(PNG_SIG)
    removed = 0
    pos = len(PNG_SIG)
    placed = orientation == 1
    while True:
        if pos + 12 > len(data):
            raise RemedyError(
                "PNG の終わりの塊（IEND）が見つかりません（途中で切れている可能性。元のファイルは変えていません）"
            )
        length = int.from_bytes(data[pos : pos + 4], "big")
        ctype = bytes(data[pos + 4 : pos + 8])
        end = pos + 12 + length
        if end > len(data):
            raise RemedyError("PNG の塊の長さが正しくありません（元のファイルは変えていません）")
        if ctype == b"IDAT" and not placed:
            tiff = minimal_exif_tiff(orientation)
            body = b"eXIf" + tiff
            out += struct.pack(">I", len(tiff)) + body + struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF)
            placed = True
        if ctype in PNG_KEEP:
            out += data[pos:end]
        else:
            removed += 1
        pos = end
        if ctype == b"IEND":
            break
    return bytes(out), {"meta_blocks": removed, "trailer_bytes": len(data) - pos}


def is_webp(data: bytes) -> bool:
    """RIFF の WebP か。"""
    return len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP"


def _webp_chunks(data: bytes, pos: int, limit: int):
    """pos から limit までの RIFF の塊を（種類, 中身の始まり, 中身の長さ, 詰め物を含む終わり）で順に返す。

    奇数の長さの後ろの詰め物は、最後の塊で欠けることがある（終わりは limit で止める）。作りが壊れていれば RemedyError。
    """
    while pos < limit:
        if pos + 8 > limit:
            raise RemedyError("WebP の塊が途中で切れています（元のファイルは変えていません）")
        length = int.from_bytes(data[pos + 4 : pos + 8], "little")
        if pos + 8 + length > limit:
            raise RemedyError("WebP の塊の長さが正しくありません（元のファイルは変えていません）")
        end = min(pos + 8 + length + (length & 1), limit)
        yield bytes(data[pos : pos + 4]), pos + 8, length, end
        pos = end


def _webp_chunk(ctype: bytes, payload: bytes) -> bytes:
    """種類と中身から RIFF の塊を組む（奇数の長さなら詰め物を足す）。"""
    return ctype + struct.pack("<I", len(payload)) + payload + (b"\x00" if len(payload) & 1 else b"")


def strip_webp(data: bytes, orientation: int = 1) -> tuple[bytes, dict]:
    """WebP から写真の情報の塊（EXIF・XMP・知らない塊）を取り除いたバイト列と、取り除いた塊の数を返す。
    画像のデータ（VP8・VP8L・ALPH）はそのまま写し、VP8X の EXIF・XMP の旗を下ろす。動きのフレーム（ANMF）は
    見出しと画像のデータだけを残して組み直す（決まりの上でフレームの中にも知らない塊を置けるため）。

    向きが 1 以外で VP8X があれば、向きだけの EXIF を最後に置き直す（決まりの上で EXIF は画像のデータの後ろ）。
    RIFF の大きさの後ろに付いたデータは消す。
    """
    if not is_webp(data):
        raise RemedyError("WebP の始まりの印がありません（元のファイルは変えていません）")
    riff_end = 8 + int.from_bytes(data[4:8], "little")
    if riff_end > len(data):
        raise RemedyError("WebP の大きさの記録が正しくありません（元のファイルは変えていません）")
    body = bytearray()
    removed = 0
    vp8x_at = None
    for ctype, start, length, _end in _webp_chunks(data, 12, riff_end):
        payload = data[start : start + length]
        if ctype == b"ANMF":
            if length < 16:
                raise RemedyError("WebP の動きのフレームが短すぎます（元のファイルは変えていません）")
            frame = bytearray(payload[:16])  # 位置・大きさ・表示の時間・旗
            for sub, s_start, s_len, _ in _webp_chunks(data, start + 16, start + length):
                if sub in WEBP_FRAME_KEEP:
                    frame += _webp_chunk(sub, data[s_start : s_start + s_len])
                else:
                    removed += 1
            payload = bytes(frame)
        elif ctype not in WEBP_KEEP:
            removed += 1
            continue
        if ctype == b"VP8X":
            if length < 10:
                raise RemedyError("WebP の拡張の見出しが短すぎます（元のファイルは変えていません）")
            vp8x_at = len(body)
        body += _webp_chunk(ctype, payload)
    if vp8x_at is not None:
        flags = body[vp8x_at + 8] & ~(_VP8X_EXIF | _VP8X_XMP)
        if orientation != 1:
            tiff = minimal_exif_tiff(orientation)
            body += _webp_chunk(b"EXIF", tiff)
            flags |= _VP8X_EXIF
        body[vp8x_at + 8] = flags
    out = b"RIFF" + struct.pack("<I", len(body) + 4) + b"WEBP" + bytes(body)
    return out, {"meta_blocks": removed, "trailer_bytes": len(data) - riff_end}


def is_tiff(data: bytes) -> bool:
    """TIFF（BigTIFF を含む）か。"""
    return data[:4] in (b"II*\x00", b"MM\x00*", b"II+\x00", b"MM\x00+")


def _tiff_ifd(data: bytes, endian: str, pos: int) -> tuple[list[tuple[int, int, int, bytes]], int]:
    """pos の IFD の項目を（番号, 種類, 数, 値のバイト列）で並べ、次の IFD の位置と返す。作りが壊れていれば RemedyError。

    値が4バイトに収まらなければ、書かれた位置から読む。知らない種類の値は b"" にする（残す項目なら呼び出し側で断る）。
    値の位置がファイルの外なら None にする（消す項目なら読まずに済むので、残す項目のときだけ呼び出し側で断る）。
    """
    if pos + 2 > len(data):
        raise RemedyError("TIFF のページの目録（IFD）の位置が正しくありません（元のファイルは変えていません）")
    (n,) = struct.unpack_from(endian + "H", data, pos)
    if pos + 2 + 12 * n + 4 > len(data):
        raise RemedyError("TIFF のページの目録（IFD）が途中で切れています（元のファイルは変えていません）")
    entries = []
    for i in range(n):
        tag, typ, count, raw = struct.unpack_from(endian + "HHI4s", data, pos + 2 + 12 * i)
        size = _TIFF_TYPE_SIZE.get(typ)
        if size is None:
            entries.append((tag, typ, count, b""))
            continue
        nbytes = size * count
        if nbytes <= 4:
            value = raw[:nbytes]
        else:
            (offset,) = struct.unpack(endian + "I", raw)
            value = bytes(data[offset : offset + nbytes]) if offset + nbytes <= len(data) else None
        entries.append((tag, typ, count, value))
    (next_ifd,) = struct.unpack_from(endian + "I", data, pos + 2 + 12 * n)
    return entries, next_ifd


def _tiff_ints(endian: str, typ: int, count: int, value: bytes | None) -> list[int]:
    """SHORT・LONG（・IFD）の値の並びを数の並びにする。それ以外の種類・読めない値なら RemedyError。"""
    if value is None:
        raise RemedyError("TIFF の項目の値の位置が正しくありません（元のファイルは変えていません）")
    if typ == 3:
        return list(struct.unpack(f"{endian}{count}H", value))
    if typ in (4, 13):
        return list(struct.unpack(f"{endian}{count}I", value))
    raise RemedyError("TIFF の画像のデータの位置の書き方が正しくありません（元のファイルは変えていません）")


def _tiff_reduced(endian: str, tags: dict) -> bool:
    """NewSubfileType（254）の 1 の位（縮小版の印）が立っているか。無い・空・読めない書き方なら False（縮小版でない）。"""
    if _TIFF_NEW_SUBFILE not in tags:
        return False
    typ, count, value = tags[_TIFF_NEW_SUBFILE]
    fmt = {1: "B", 3: "H", 4: "I"}.get(typ)
    if fmt is None or not count or value is None or len(value) < struct.calcsize(fmt):
        return False
    return bool(struct.unpack_from(endian + fmt, value)[0] & 1)


def _tiff_check_main_image(data: bytes, endian: str, tags: dict, first: bool) -> None:
    """写真の本体がページの外（SubIFDs）にある TIFF・編集ソフトのレイヤーを持つ TIFF なら断る。

    DNG・NEF などの RAW は、最初のページが縮小のプレビューで本体が SubIFDs にある。SubIFDs は縮小版として消すので、
    そのまま組み直すと本体が消え、画素の比べ（ページ同士）も通ってしまう。Photoshop のレイヤー（37724）も、
    合成した画像は同じなので比べが通ったまま消える。どちらも消してよいか分からないので、書き換えない。
    """
    raw_msg = (
        "本体の画像がページの外にある TIFF（撮影したままの写真の DNG などの RAW など）は、本体の画像を消してしまうため"
        "写真の情報を消せません。ファイルの削除はできます"
    )
    if _TIFF_DNG_VERSION in tags:
        raise RemedyError(raw_msg)
    if first and _tiff_reduced(endian, tags):
        raise RemedyError(raw_msg)  # 最初のページが縮小版＝本体はほかにある
    if _TIFF_SUB_IFDS in tags:
        for sub in set(_tiff_ints(endian, *tags[_TIFF_SUB_IFDS])):  # 同じ位置を何度も読まない（細工で時間を食わない）
            sub_tags = {t: (ty, c, v) for t, ty, c, v in _tiff_ifd(data, endian, sub)[0]}
            if not _tiff_reduced(endian, sub_tags):
                raise RemedyError(raw_msg)  # 縮小版の印の無い別の画像＝本体
    if _TIFF_LAYERS in tags:
        raise RemedyError(
            "編集ソフトのレイヤーを持つ TIFF は、レイヤーまで消えてしまうため写真の情報を消せません。"
            "ファイルの削除はできます"
        )


def strip_tiff(data: bytes, orientation: int = 1) -> tuple[bytes, dict]:
    """TIFF から写真の情報の項目を取り除き、組み直したバイト列と、取り除いた項目の数を返す。

    各ページ（IFD のつながり）の項目のうち TIFF_KEEP だけを残し、画像のデータ（ストリップ・タイル）はバイト列のまま
    新しい位置へ写す。消した項目の値・EXIF と GPS の段・縮小版などの別の画像は、組み直したファイルに写らない
    （その場で項目だけを外すと、値のバイトがファイルの中に残るため）。向き（Orientation）は残す項目なので、
    orientation（ほかの形式とそろえた引数）は使わない。BigTIFF と古い JPEG 圧縮の TIFF には対応しない。
    """
    if not is_tiff(data):
        raise RemedyError("TIFF の始まりの印がありません（元のファイルは変えていません）")
    if data[2:4] in (b"+\x00", b"\x00+"):
        raise RemedyError("BigTIFF（4GB を超えられる TIFF）の写真の情報は消せません。ファイルの削除はできます")
    if len(data) < 8:
        raise RemedyError("TIFF の見出しが途中で切れています（元のファイルは変えていません）")
    endian = "<" if data[:2] == b"II" else ">"
    (pos,) = struct.unpack_from(endian + "I", data, 4)
    out = bytearray(data[:4]) + struct.pack(endian + "I", 0)
    # 組み直しは元より大きくならないはず（位置の数の幅が SHORT→LONG で倍になる分と詰め物だけ）。細工した作り
    # （同じ領域を指す何千ものストリップ）で際限なく膨らまないよう、上限を超えたら断る
    limit = 2 * len(data) + 4096
    link_at = 4  # 次の IFD の位置を書き込む場所（最初は見出しの中）
    removed = 0
    sub_images = 0  # 消した縮小版などの別の画像（SubIFDs）の数
    geo = False  # 消した項目に GeoTIFF の地図の位置合わせがあったか
    copied: dict[tuple[int, int], int] = {}  # 写した画像のデータ（元の位置, 長さ）→ 新しい位置
    visited: set[int] = set()
    while pos:
        if pos in visited:
            raise RemedyError("TIFF のページのつながりが輪になっています（元のファイルは変えていません）")
        if len(visited) >= MAX_TIFF_PAGES:
            raise RemedyError(
                f"TIFF のページが多すぎる（{MAX_TIFF_PAGES:,} 超）ため、写真の情報を消せません。ファイルの削除はできます"
            )
        entries, next_ifd = _tiff_ifd(data, endian, pos)
        tags = {tag: (typ, count, value) for tag, typ, count, value in entries}
        if len(tags) != len(entries):
            raise RemedyError("TIFF の同じ項目が重なっています（元のファイルは変えていません）")
        if _TIFF_OLD_JPEG in tags:
            raise RemedyError("古い JPEG 圧縮の TIFF の写真の情報は消せません。ファイルの削除はできます")
        _tiff_check_main_image(data, endian, tags, first=not visited)
        visited.add(pos)
        kept = []
        for tag, typ, count, value in sorted(entries, key=lambda e: e[0]):
            if tag not in TIFF_KEEP:
                removed += 1
                sub_images += count if tag == _TIFF_SUB_IFDS else 0
                geo = geo or tag in _TIFF_GEO
                continue
            if typ not in _TIFF_TYPE_SIZE:
                raise RemedyError("TIFF に読めない種類の値があります（元のファイルは変えていません）")
            if value is None:
                raise RemedyError("TIFF の項目の値の位置が正しくありません（元のファイルは変えていません）")
            kept.append([tag, typ, count, value])
        for off_tag, len_tag in _TIFF_DATA_TAGS.items():
            if off_tag not in tags:
                continue
            if len_tag not in tags:
                raise RemedyError("TIFF の画像のデータの長さの記録がありません（元のファイルは変えていません）")
            offsets = _tiff_ints(endian, *tags[off_tag])
            lengths = _tiff_ints(endian, *tags[len_tag])
            if len(offsets) != len(lengths):
                raise RemedyError("TIFF の画像のデータの位置と長さの数が合いません（元のファイルは変えていません）")
            new_offsets = []
            for offset, length in zip(offsets, lengths):
                if offset + length > len(data):
                    raise RemedyError("TIFF の画像のデータの位置が正しくありません（元のファイルは変えていません）")
                if (offset, length) not in copied:
                    if len(out) + length > limit:
                        raise RemedyError(
                            "TIFF の画像のデータの並びが正しくありません（同じ所を何度も指している。元のファイルは変えていません）"
                        )
                    if len(out) & 1:
                        out += b"\x00"
                    copied[(offset, length)] = len(out)
                    out += data[offset : offset + length]
                new_offsets.append(copied[(offset, length)])
            for entry in kept:
                if entry[0] == off_tag:
                    entry[1], entry[3] = 4, struct.pack(f"{endian}{len(new_offsets)}I", *new_offsets)
        # 4バイトに収まらない値を先に置き、その後ろに IFD を置く
        packed = []
        for tag, typ, count, value in kept:
            if len(value) > 4:
                if len(out) + len(value) > limit:
                    raise RemedyError(
                        "TIFF の項目の値の並びが正しくありません（同じ所を何度も指している。元のファイルは変えていません）"
                    )
                if len(out) & 1:
                    out += b"\x00"
                field = struct.pack(endian + "I", len(out))
                out += value
            else:
                field = value.ljust(4, b"\x00")
            packed.append(struct.pack(endian + "HHI", tag, typ, count) + field)
        if len(out) & 1:
            out += b"\x00"
        struct.pack_into(endian + "I", out, link_at, len(out))
        out += struct.pack(endian + "H", len(packed)) + b"".join(packed)
        link_at = len(out)
        out += struct.pack(endian + "I", 0)
        pos = next_ifd
    if not visited:
        raise RemedyError("TIFF にページがありません（元のファイルは変えていません）")
    return bytes(out), {"meta_blocks": removed, "trailer_bytes": 0, "sub_images": sub_images, "geo": geo}


def strip_heif(data: bytes, orientation: int = 1) -> tuple[bytes, dict]:
    """HEIF（HEIC・AVIF）の写真の情報（EXIF・XMP の項目）の中身を、同じ長さの空の情報で塗りつぶす。

    画像を解く部品（HEVC・AV1）はこの PC に無いことが多く、画素を比べて確かめられない。そこで箱の作りは組み直さず、
    項目の置き場のバイトだけをその場で書き換え、それ以外のバイト（画像のデータ・箱の作り）は元のまま残す
    （ファイルの大きさも変わらない）。EXIF は向きだけを持つ TIFF に、XMP は中身の無い塊に置き換え、残りは 0・空白で埋める。
    置き場がほかの項目のデータや箱の作りと重なっているものは、塗ると画像が壊れうるので断る。
    """
    from . import heif

    try:
        layout = heif.read_layout(io.BytesIO(data), len(data))
    except heif.HeifError as e:
        raise RemedyError(f"{e}（元のファイルは変えていません）") from None
    if not layout.items:
        raise RemedyError("この HEIC・AVIF には、消せる写真の情報（EXIF・XMP）がありません。ファイルの削除はできます")
    for item in layout.items:
        for start, length in item.extents:
            if heif.overlaps(layout.protected, start, start + length):
                raise RemedyError(
                    "写真の情報の置き場が画像のデータと重なっているため、消せません（元のファイルは変えていません）"
                )
    out = bytearray(data)
    orientation_kept = True  # 向きだけの EXIF を置けたか（入りきらない小さな項目では向きも消える）
    for item in layout.items:
        total = item.length
        if item.kind == "exif":
            blank = b"\x00\x00\x00\x00" + minimal_exif_tiff(orientation)  # 頭 4 バイトは TIFF までの距離（0）
            fill = b"\x00"
        else:
            pad = b" " * max(0, total - len(_EMPTY_XMP_HEAD) - len(_EMPTY_XMP_TAIL))
            blank = _EMPTY_XMP_HEAD + pad + _EMPTY_XMP_TAIL
            fill = b" "
        if len(blank) > total:  # 入りきらない小さな項目は、全部を埋めるだけにする
            blank = b""
            orientation_kept = orientation_kept and item.kind != "exif"
        blank = blank.ljust(total, fill)
        pos = 0
        for start, length in item.extents:
            out[start : start + length] = blank[pos : pos + length]
            pos += length
    blanked = [extent for item in layout.items for extent in item.extents]
    stats = {"meta_blocks": len(layout.items), "trailer_bytes": 0, "blanked": blanked}
    return bytes(out), {**stats, "orientation_kept": orientation_kept}


def _heif_leftover(new: bytes) -> bool:
    """塗ったあとの HEIF に、項目の一覧に無い置き方の写真の情報（EXIF の印・XMP の塊）が残っているか。

    検査は、項目に無い EXIF・XMP も印探しで読んで検出・撮影場所の補足にするので、塗った項目の外に残ったまま
    「消した」と言わないよう、同じ印探しで確かめる。
    """
    from .formats.misc import _EXIF_SCAN_HEAD, _xmp_packets, exif_from_raw

    head = new[:_EXIF_SCAN_HEAD]  # 検査と同じく先頭だけを探す（検査で出ないもので断らない）
    return exif_from_raw(head) is not None or bool(_xmp_packets(head, limit=1))


# HEIF の XMP の項目を塗りつぶすときの中身の無い塊（形は XMP のまま。間は空白で埋める）
_EMPTY_XMP_HEAD = (
    b'<?xpacket begin="\xef\xbb\xbf" id="W5M0MpCehiHzreSzNTczkc9d"?>' b'<x:xmpmeta xmlns:x="adobe:ns:meta/"/>'
)
_EMPTY_XMP_TAIL = b'<?xpacket end="w"?>'


def _same_outside(old: bytes, new: bytes, blanked: list[tuple[int, int]]) -> bool:
    """塗りつぶした置き場の外のバイトが、元と全部同じか（大きさも同じか）。"""
    if len(old) != len(new):
        return False
    pos = 0
    for start, length in sorted(blanked):
        if old[pos:start] != new[pos:start]:
            return False
        pos = max(pos, start + length)
    return old[pos:] == new[pos:]


def _heif_exifs(data: bytes) -> list:
    """HEIF の EXIF の項目を PIL の Exif にして返す。読めない項目は飛ばす。"""
    from PIL import Image

    from . import heif

    f = io.BytesIO(data)
    out = []
    for item in heif.read_layout(f, len(data)).items:
        if item.kind != "exif":
            continue
        tiff = heif.exif_tiff(heif.read_payload(f, item))
        if tiff:
            exif = Image.Exif()
            exif.load(tiff)
            out.append(exif)
    return out


def _pixel_digest(data: bytes, all_frames: bool = False) -> tuple:
    """画像を解いて画素の形・大きさ・ハッシュとフレームの数を返す。解けなければ RemedyError。

    ハッシュは最初のフレームの画素。all_frames なら全部のフレームの画素をつないだもの（フレームを組み直す WebP 用）。
    """
    from PIL import Image

    try:
        with Image.open(io.BytesIO(data)) as im:
            frames = getattr(im, "n_frames", 1)
            im.load()
            digest = hashlib.sha256(im.tobytes())
            for i in range(1, frames if all_frames else 1):
                im.seek(i)
                im.load()
                digest.update(im.tobytes())
            return im.mode, im.size, digest.hexdigest(), frames
    except RemedyError:
        raise
    except Exception as e:  # noqa: BLE001  PIL の失敗は形がさまざま（壊れた画像・大きすぎる画像）
        raise RemedyError(
            f"画像を開いて画素を確かめられませんでした（{type(e).__name__}）。元のファイルは変えていません"
        ) from None


def _orientation(data: bytes) -> int:
    """EXIF の向き（1〜8）。無い・読めなければ 1。"""
    from PIL import Image

    try:
        if is_heif(data[:64]):
            exifs = _heif_exifs(data)
            value = exifs[0].get(ORIENTATION_TAG) if exifs else None
        else:
            with Image.open(io.BytesIO(data)) as im:
                value = im.getexif().get(ORIENTATION_TAG)
    except Exception:  # noqa: BLE001  向きが読めなければ、そのままの向きとする
        return 1
    return value if isinstance(value, int) and 1 <= value <= 8 else 1


def _has_gps(data: bytes) -> bool:
    """EXIF に撮影場所（GPS）の段があるか。読めなければ False（画素の確かめで開けているので、読めないのは EXIF が無いとき）。"""
    from PIL import Image

    try:
        if is_heif(data[:64]):
            return any(exif.get_ifd(GPS_IFD) for exif in _heif_exifs(data))
        with Image.open(io.BytesIO(data)) as im:
            return bool(im.getexif().get_ifd(GPS_IFD))
    except Exception:  # noqa: BLE001  壊れた EXIF の読み違いで止めない
        return False


def rewrite_photo_file(src: str, dst: str, method: str, sel: Selection) -> dict:
    """写真の情報を取り除いた新しいファイルを dst に書く（元の src には書かない）。画素が元と同じことを確かめる。

    情報は塊ごとまとめて消すので sel（検出の位置）は使わない。検出が無く撮影場所（GPS）だけがある写真も対象になるため、
    対象にしてよいか（検出があるか・GPS があるか）は呼び出し側（remediate.prepare_plain）が確かめる。
    """
    from .engine import long_path

    if method != "strip_photo_meta":
        raise RemedyError("この形式では選べない方法です")
    size = os.path.getsize(long_path(src))
    if size > MAX_PHOTO_BYTES:
        raise RemedyError(
            f"写真が大きすぎる（{MAX_PHOTO_BYTES // 1024 // 1024}MB 超）ため、写真の情報を消せません。ファイルの削除はできます"
        )
    with open(long_path(src), "rb") as f:
        data = f.read()
    orientation = _orientation(data)
    if data.startswith(b"\xff\xd8"):
        new, stats = strip_jpeg(data, orientation)
        others = "動画（モーションフォト）・連写・深度・HDR の明るさなどの別のデータ"
    elif data.startswith(PNG_SIG):
        new, stats = strip_png(data, orientation)
        others = "道具が付けたデータ"
    elif is_webp(data):
        new, stats = strip_webp(data, orientation)
        others = "道具が付けたデータ"
    elif is_tiff(data):
        new, stats = strip_tiff(data, orientation)
        others = "道具が付けたデータ"
    elif is_heif(data[:64]):
        new, stats = strip_heif(data, orientation)
        others = "道具が付けたデータ"
    else:
        raise RemedyError("写真の情報を消せるのは JPEG・PNG・WebP・TIFF・HEIC・AVIF だけです。ファイルの削除はできます")
    if "blanked" in stats:
        # HEIF は画像を解けないことが多いので、塗りつぶした置き場の外のバイト（画像のデータ）が元と同じことを確かめる
        if not _same_outside(data, new, stats["blanked"]):
            raise RemedyError(
                "写真の情報を消すと画像が変わってしまうため、書き換えません（元のファイルは変えていません）"
            )
        if _heif_leftover(new):
            raise RemedyError(
                "写真の情報が決まった置き場の外にも入っていて消しきれないため、書き換えません"
                "（元のファイルは変えていません）。ファイルの削除はできます"
            )
    else:
        # フレームを組み直す WebP と、ページを組み直す TIFF は、全部のフレーム（ページ）の画素を比べる
        all_frames = is_webp(data) or is_tiff(data)
        before = _pixel_digest(data, all_frames=all_frames)
        after = _pixel_digest(new, all_frames=all_frames)
        # JPEG の連写などの別の画像（MPO）は消すので、JPEG ではフレームの数は比べない。最初のフレームの画素が同じことを確かめる
        if before[:3] != after[:3] or (not data.startswith(b"\xff\xd8") and before[3] != after[3]):
            raise RemedyError(
                "写真の情報を消すと画像が変わってしまうため、書き換えません（元のファイルは変えていません）"
            )
    if _has_gps(new):  # 向きだけの EXIF に置き直すので残らないはずだが、残ったまま「消した」と言わない
        raise RemedyError("撮影場所（GPS）の情報を消しきれなかったため、書き換えません（元のファイルは変えていません）")
    with open(long_path(dst), "wb") as f:
        f.write(new)
        f.flush()
        os.fsync(f.fileno())
    notes = []
    if stats["trailer_bytes"]:
        notes.append(
            f"画像の終わりの後ろに付いていた{others}（{max(1, stats['trailer_bytes'] // 1024):,} KB）も取り除きました"
        )
    if _has_gps(data):
        notes.append("撮影場所（GPS）の情報も消しました")
    if orientation != 1 and stats.get("orientation_kept", True):
        notes.append("写真の向きの情報だけは残しました（消すと横倒しで表示されるため）")
    if stats.get("sub_images"):
        notes.append("縮小版などの別の画像も取り除きました（そこにも写真が写っているため）")
    if stats.get("blanked"):
        notes.append(
            "HEIC・AVIF は、写真の情報の中身だけを空にしました（画像のデータとファイルの大きさは元のままです）"
        )
    if stats.get("geo"):
        notes.append("地図の位置合わせの情報（GeoTIFF）も消しました（地図のソフトでは位置が合わなくなります）")
    return {"meta_blocks": stats["meta_blocks"], "bytes_removed": len(data) - len(new), "notes": notes}
