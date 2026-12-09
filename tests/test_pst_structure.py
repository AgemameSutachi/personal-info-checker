"""Outlook のデータファイル（PST/OST）の構造を読む検査の試験。

試験用の書き手（pst_writer）で作った PST を使う。読み手が実物の PST を読めることは、公開の見本で別に確かめた。
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from pst_writer import (  # noqa: E402
    PT_BINARY,
    PT_LONG,
    PT_MV_UNICODE,
    PT_STRING8,
    PT_SYSTIME,
    PT_UNICODE,
    Attachment,
    Folder,
    Message,
    build_pst,
)

from pii_checker import engine  # noqa: E402
from pii_checker.formats import pst_ndb  # noqa: E402
from pii_checker.models import ScanOptions, Status  # noqa: E402


def _scan(tmp_path: Path, data: bytes, name: str = "mail.pst"):
    p = tmp_path / name
    p.write_bytes(data)
    res = engine.scan_file(str(p), ScanOptions(temp_dir=str(tmp_path), reuse=False))
    return res.items


def _top(items):
    return items[0]


def _types(item) -> set[str]:
    return {f.pii_type for f in item.findings}


def _mail(body: str = "", subject: str = "打ち合わせ", **extra) -> Message:
    props = {0x0037: (PT_UNICODE, subject)}
    if body:
        props[0x1000] = (PT_UNICODE, body)
    for pid, v in extra.items():
        props[int(pid[1:], 16)] = v
    return Message(props=props)


@pytest.mark.parametrize("version", [14, 15, 23, 36])
@pytest.mark.parametrize("crypt", [0, 1])
def test_body_and_recipients_are_read_as_structure(tmp_path, version, crypt):
    m = _mail("折り返しは 090-1234-5678 まで")
    m.recipients = [{0x3001: "宛先の人", 0x3003: "hanako.suzuki@example.com"}]
    item = _top(_scan(tmp_path, build_pst([Folder("受信トレイ", [m])], version, crypt)))
    assert item.status == Status.SCANNED, item.reason
    assert item.method == "構造を読んで件名・本文・宛先・添付を検査"
    assert {"email", "phone"} <= _types(item), item.findings
    locs = {f.pii_type: f.location for f in item.findings}
    assert locs["phone"].startswith("受信トレイ/1件目の本文"), locs
    assert locs["email"] == "受信トレイ/1件目の宛先表のアドレス", locs


def test_compressible_encryption_is_needed_to_read(tmp_path):
    # 陰性対照: 置換暗号で書いた PST の印を「暗号なし」に変えると、B 木（暗号化されない）は読めるが
    # フォルダとメールの中身を読めず、文字列の走査でも暗号のままの本文は拾えない
    data = bytearray(build_pst([Folder("受信トレイ", [_mail("TEL 090-1234-5678")])], 23, 1))
    data[0x201] = 0
    item = _top(_scan(tmp_path, bytes(data)))
    assert item.status == Status.PARTIAL, item.reason
    assert "2 件の項目" in item.reason
    assert "phone" not in _types(item), item.findings


def test_file_attachment_is_scanned_as_inner_file(tmp_path):
    m = _mail("添付をご確認ください")
    m.attachments = [Attachment("名簿.csv", "氏名,電話\n山田太郎,090-1111-2222\n".encode("utf-8"))]
    items = _scan(tmp_path, build_pst([Folder("受信トレイ", [m])]))
    top = _top(items)
    assert top.status == Status.SCANNED, top.reason
    inner = [it for it in items if it.path.endswith("!受信トレイ/1件目/名簿.csv")]
    assert len(inner) == 1, [it.path for it in items]
    assert "phone" in _types(inner[0]), inner[0].findings


def test_large_attachment_split_into_blocks_is_joined(tmp_path):
    # 外部ブロック1つ（8176 バイト）に収まらない添付は XBLOCK で分かれる。境目をまたぐ値も拾う
    pad = "あ" * 2724 + "\n"  # UTF-8 で 8173 バイト＋改行
    text = pad + "連絡先 090-3333-4444\n" + "い" * 4000
    m = _mail()
    m.attachments = [Attachment("memo.txt", text.encode("utf-8"))]
    items = _scan(tmp_path, build_pst([Folder("受信トレイ", [m])]))
    inner = [it for it in items if it.path.endswith("/memo.txt")]
    assert len(inner) == 1, [it.path for it in items]
    assert inner[0].size == len(text.encode("utf-8"))
    assert "phone" in _types(inner[0]), inner[0].findings


def test_attachment_over_memory_limit_goes_through_temp_file(tmp_path, monkeypatch):
    from pii_checker.formats import pst

    monkeypatch.setattr(pst, "IN_MEMORY_LIMIT", 1000)
    text = "x" * 9000 + "\n電話 090-3333-4444\n"
    m = _mail()
    m.attachments = [Attachment("big.txt", text.encode("utf-8"))]
    items = _scan(tmp_path, build_pst([Folder("受信トレイ", [m])]))
    inner = [it for it in items if it.path.endswith("/big.txt")]
    assert len(inner) == 1 and inner[0].size == len(text.encode("utf-8")), [it.path for it in items]
    assert "phone" in _types(inner[0]), inner[0].findings


def test_embedded_message_is_followed(tmp_path):
    inner_mail = _mail("転送元: taro.yamada@example.com")
    inner_mail.attachments = [Attachment("note.txt", "TEL 03-1234-5678".encode("utf-8"))]
    m = _mail("転送します")
    m.attachments = [Attachment("元のメール", message=inner_mail)]
    items = _scan(tmp_path, build_pst([Folder("受信トレイ", [m])]))
    top = _top(items)
    assert top.status == Status.SCANNED, top.reason
    emails = [f for f in top.findings if f.pii_type == "email"]
    assert emails and emails[0].location.startswith("受信トレイ/1件目に添付したメールの本文"), emails
    inner = [it for it in items if it.path.endswith("!受信トレイ/1件目に添付したメール/note.txt")]
    assert len(inner) == 1 and "phone" in _types(inner[0]), [it.path for it in items]


def test_html_and_rtf_bodies_are_read(tmp_path):
    import compressed_rtf

    rtf = compressed_rtf.compress(rb"{\rtf1\ansi TEL 090-5555-6666\par}")
    m = _mail(
        x1013=(PT_BINARY, b"<html><body><p>hanako@example.com</p></body></html>"),
        x1009=(PT_BINARY, rtf),
    )
    item = _top(_scan(tmp_path, build_pst([Folder("受信トレイ", [m])])))
    assert item.status == Status.SCANNED, item.reason
    locs = {f.pii_type: f.location for f in item.findings}
    assert locs.get("email", "").startswith("受信トレイ/1件目のHTML本文"), locs
    assert locs.get("phone", "").startswith("受信トレイ/1件目のRTF本文"), locs


def test_ansi_strings_and_multi_value_strings(tmp_path):
    m = _mail(
        x0C1A=(PT_STRING8, "山田 太郎"),
        x0C1F=(PT_STRING8, "taro@example.co.jp"),
        x8010=(PT_MV_UNICODE, ["メモ", "携帯 080-7777-8888"]),
    )
    item = _top(_scan(tmp_path, build_pst([Folder("連絡先", [m])])))
    locs = {f.pii_type: f.location for f in item.findings}
    assert locs.get("email") == "連絡先/1件目の差出人のアドレス", locs
    assert locs.get("phone") == "連絡先/1件目の追加の欄（0x8010）", locs


@pytest.mark.parametrize("cp, enc", [(51932, "euc_jp"), (20932, "euc_jp"), (50220, "iso2022_jp")])
def test_ansi_body_in_codepage_without_cp_alias_is_decoded(tmp_path, cp, enc):
    # 「cp<番号>」で Python に引けない番号（EUC-JP・JIS）でも、その文字コードで読む。
    # 陰性対照: 番号が無ければ cp932 で読むので、同じ EUC-JP の本文の住所は化けて見つからない
    body = "氏名 山田太郎\n住所 東京都千代田区千代田1-1\n".encode(enc)
    found = {}
    for with_cp in (True, False):
        extra = {"x1000": (PT_STRING8, body)}
        if with_cp:
            extra["x3FFD"] = (PT_LONG, cp)
        data = build_pst([Folder("受信トレイ", [_mail(**extra)])], 14, 0)
        item = _top(_scan(tmp_path, data, f"mail{int(with_cp)}.pst"))
        assert item.status == Status.SCANNED, item.reason
        found[with_cp] = _types(item)
    assert "address" in found[True], found
    # JIS は番号が無くても ESC の並びで JIS として読む（test_jis_body_with_windows_only_char_is_read_as_jis）
    assert ("address" in found[False]) == (enc == "iso2022_jp"), found


@pytest.mark.parametrize("cpid", [50220, 50221, 51932, 20127, 1200])
@pytest.mark.parametrize("version", [14, 23])
def test_body_in_cp932_with_other_internet_codepage_is_read(tmp_path, cpid, version):
    # 送るときの文字コード（PR_INTERNET_CPID）は、8 ビットの本文を実際に書いた文字コードと限らない
    # （JIS で受けたメールの本文を cp932 で持つ）。番号を信じて読むと氏名・住所が化けて漏れる
    body = "氏名 山田太郎\n住所 東京都千代田区千代田1-1\n".encode("cp932")
    m = _mail(x1000=(PT_STRING8, body), x3FDE=(PT_LONG, cpid))
    item = _top(_scan(tmp_path, build_pst([Folder("受信トレイ", [m])], version, 0)))
    assert item.status == Status.SCANNED, item.reason
    assert "address" in _types(item), item.findings


def test_binary_html_body_is_read_with_internet_codepage_first(tmp_path):
    # HTML の本文（バイナリ）は送るときの文字コードで書かれている。メッセージの文字コード（932）より先に試す
    html = "<html><body><p>住所 東京都千代田区千代田1-1</p></body></html>".encode("iso2022_jp")
    m = _mail(x1013=(PT_BINARY, html), x3FFD=(PT_LONG, 932), x3FDE=(PT_LONG, 50220))
    item = _top(_scan(tmp_path, build_pst([Folder("受信トレイ", [m])], 14, 0)))
    assert item.status == Status.SCANNED, item.reason
    assert "address" in _types(item), item.findings


@pytest.mark.parametrize("pid", [0x1000, 0x1013])
@pytest.mark.parametrize("cp", [50220, None])
def test_jis_body_with_windows_only_char_is_read_as_jis(tmp_path, pid, cp):
    # Windows の JIS にだけある字（丸数字。Python の iso2022_jp では読めない）が1字あっても、
    # 0x80 以上の無い本文を cp932（ASCII として読める）で読まない。番号が無くても JIS として読む
    body = "氏名 山田太郎\n住所 東京都千代田区千代田1-1\n".encode("iso2022_jp")
    body += b"\x1b$B-!\x1b(B\n"  # ① （NEC 特殊文字・13 区 1 点）
    extra = {f"x{pid:04X}": (PT_BINARY if pid == 0x1013 else PT_STRING8, body)}
    if cp:
        extra["x3FFD"] = extra["x3FDE"] = (PT_LONG, cp)
    item = _top(_scan(tmp_path, build_pst([Folder("受信トレイ", [_mail(**extra)])], 14, 0)))
    assert item.status == Status.SCANNED, item.reason
    assert "address" in _types(item), item.findings


def test_subject_is_not_put_in_location_but_date_is(tmp_path):
    # 件名は個人情報を含みうるので場所の文字に使わず、受信日時で探せるようにする
    ft = (13_000_000_000 * 10_000_000) + 116_444_736_000_000_000  # 2381 年ごろ（値は何でもよい）
    m = _mail("TEL 090-1234-5678", subject="山田太郎様の件", x0E06=(PT_SYSTIME, struct.pack("<Q", ft)))
    item = _top(_scan(tmp_path, build_pst([Folder("受信トレイ", [m])])))
    assert item.findings
    for f in item.findings:
        assert "山田" not in f.location, f.location
    phone = [f for f in item.findings if f.pii_type == "phone"][0]
    assert phone.location.startswith("受信トレイ/1件目（"), phone.location


def test_broken_message_falls_back_to_strings_for_its_part(tmp_path):
    good = _mail("TEL 090-1234-5678")
    bad = _mail("hanako.suzuki@example.com")
    bad.broken = True
    item = _top(_scan(tmp_path, build_pst([Folder("受信トレイ", [good, bad])])))
    assert item.status == Status.PARTIAL, item.reason
    assert "1 件の項目" in item.reason and "msg/eml" in item.reason
    assert item.method == "構造を読んで件名・本文・宛先・添付を検査＋文字列の走査"
    # 読めた分は構造で、読めなかったメールの文字は全体の走査で拾う
    assert {"email", "phone"} <= _types(item), item.findings


def test_broken_rtf_does_not_skip_the_rest_of_the_message(tmp_path):
    m = _mail("hanako@example.com", x1009=(PT_BINARY, b"\x00" * 32))  # 圧縮 RTF の見出しになっていない
    m.recipients = [{0x3003: "taro@example.com"}]
    m.attachments = [Attachment("memo.txt", "TEL 090-1234-5678".encode("utf-8"))]
    items = _scan(tmp_path, build_pst([Folder("受信トレイ", [m])]))
    top = _top(items)
    assert top.status == Status.PARTIAL and "1 件の項目" in top.reason, top.reason
    assert {f.location for f in top.findings if f.pii_type == "email"} >= {
        "受信トレイ/1件目の本文 1行目",
        "受信トレイ/1件目の宛先表のアドレス",
    }, top.findings
    inner = [it for it in items if it.path.endswith("/memo.txt")]
    assert len(inner) == 1 and "phone" in _types(inner[0])


def test_attachment_without_temp_space_is_uncheckable_alone(tmp_path, monkeypatch):
    from pii_checker.formats import pst

    monkeypatch.setattr(pst, "IN_MEMORY_LIMIT", 10)

    def no_space(self, nbytes, what=""):
        raise engine.Uncheckable("一時フォルダの空きが足りない")

    monkeypatch.setattr(engine.ScanContext, "ensure_space", no_space)
    m = _mail("TEL 090-1234-5678")
    m.attachments = [Attachment("big.txt", b"x" * 100)]
    items = _scan(tmp_path, build_pst([Folder("受信トレイ", [m])]))
    top = _top(items)
    assert top.status == Status.SCANNED and "phone" in _types(top), top.reason
    inner = [it for it in items if it.path.endswith("/big.txt")]
    assert len(inner) == 1 and inner[0].status == Status.UNCHECKABLE, [(it.path, it.status) for it in items]
    assert "空きが足りない" in inner[0].reason


def test_ole_attachment_is_scanned_as_file(tmp_path):
    m = _mail()
    m.attachments = [Attachment("oleobj.txt", "TEL 090-2222-3333".encode("utf-8"), ole=True)]
    items = _scan(tmp_path, build_pst([Folder("受信トレイ", [m])]))
    assert _top(items).status == Status.SCANNED, _top(items).reason
    inner = [it for it in items if it.path.endswith("/oleobj.txt")]
    assert len(inner) == 1 and "phone" in _types(inner[0]), [it.path for it in items]


def test_too_deep_embedded_messages_are_reported(tmp_path):
    from pii_checker.formats import pst

    deepest = _mail("hanako@example.com")
    m = deepest
    for _ in range(pst._MAX_EMBED + 1):
        outer = _mail("転送")
        outer.attachments = [Attachment("転送", message=m)]
        m = outer
    item = _top(_scan(tmp_path, build_pst([Folder("受信トレイ", [m])])))
    # 黙って飛ばさず、読めなかった項目として知らせる（文字列の走査で補う）
    assert item.status == Status.PARTIAL, item.reason
    assert "1 件の項目" in item.reason


def _bare_reader(ansi: bool):
    """ファイルを開かずに、bid の大きさだけを決めた読み手を作る（部品の試験用）。"""
    pst = pst_ndb.PstFile.__new__(pst_ndb.PstFile)
    pst.ansi = ansi
    pst._id, pst._id_size = ("I", 4) if ansi else ("Q", 8)
    return pst


@pytest.mark.parametrize("ansi", [False, True])
def test_xblock_pointing_same_block_twice_is_rejected(ansi):
    fmt = "<II" if ansi else "<QQ"
    data = struct.pack("<BBHI", 1, 1, 2, 16) + struct.pack(fmt, 8, 8)
    with pytest.raises(pst_ndb.PstFormatError):
        _bare_reader(ansi)._children(6, data)


def test_ansi_pst_with_many_messages_attachments_and_embedded_mail(tmp_path):
    # ANSI（版 14）は bid・ib が 32 ビット。B 木が2段になる件数（葉のページに 31 件まで）と、
    # XBLOCK に分かれる添付・埋め込みメール・サブノードを通しで辿れること
    pad = "あ" * 2724 + "\n"
    big = pad + "連絡先 090-3333-4444\n" + "い" * 4000
    inner_mail = _mail("転送元: taro.yamada@example.com")
    first = _mail("添付をご確認ください")
    first.recipients = [{0x3001: "鈴木 花子", 0x3003: "hanako.suzuki@example.com"}]
    first.attachments = [
        Attachment("memo.txt", big.encode("utf-8")),
        Attachment("元のメール", message=inner_mail),
    ]
    others = [_mail(f"{i} 通目") for i in range(40)]
    last = _mail("折り返しは 080-7777-8888 まで")
    data = build_pst([Folder("受信トレイ", [first, *others, last])], 14, 1)
    assert data[10:12] == b"\x0e\x00" and data[0x1CD] == 1
    items = _scan(tmp_path, data)
    top = _top(items)
    assert top.kind == "Outlook データファイル（ANSI PST/OST）"
    assert top.status == Status.SCANNED, top.reason
    assert top.method == "構造を読んで件名・本文・宛先・添付を検査"
    locs = {(f.pii_type, f.location.split(" ")[0]) for f in top.findings}
    assert ("email", "受信トレイ/1件目の宛先表のアドレス") in locs, locs
    assert ("email", "受信トレイ/1件目に添付したメールの本文") in locs, locs
    assert ("phone", "受信トレイ/42件目の本文") in locs, locs
    inner = [it for it in items if it.path.endswith("!受信トレイ/1件目/memo.txt")]
    assert len(inner) == 1 and inner[0].size == len(big.encode("utf-8")), [it.path for it in items]
    assert "phone" in _types(inner[0]), inner[0].findings


def test_ansi_pst_read_with_unicode_offsets_is_not_structured(tmp_path):
    # 陰性対照: 同じ ANSI の中身を Unicode の版（23）と名乗らせると、位置が合わず構造として読めない
    # （上の試験が ANSI の位置で読んだから読めたことの確かめ）
    data = bytearray(build_pst([Folder("受信トレイ", [_mail("TEL 090-1234-5678")])], 14, 0))
    data[10:12] = (23).to_bytes(2, "little")
    data[0x201] = 0
    item = _top(_scan(tmp_path, bytes(data)))
    assert item.status == Status.PARTIAL, item.reason
    assert "構造として読めなかった" in item.reason, item.reason


def test_ansi_reader_rejects_broken_page_and_out_of_file_pointer():
    import io

    data = bytearray(build_pst([Folder("受信トレイ", [_mail("x")])], 14, 0))
    nbt_ib = struct.unpack_from("<I", data, 0xBC)[0]
    assert data[nbt_ib + 500] == 0x81  # ANSI の後ろの見出しは 500 バイト目から
    data[nbt_ib + 500] = 0x00
    with pytest.raises(pst_ndb.PstFormatError):
        pst_ndb.PstFile(io.BytesIO(bytes(data)), 14, 0)
    data = bytearray(build_pst([Folder("受信トレイ", [_mail("x")])], 14, 0))
    struct.pack_into("<I", data, 0xBC, len(data) + 512)
    with pytest.raises(pst_ndb.PstFormatError):
        pst_ndb.PstFile(io.BytesIO(bytes(data)), 14, 0)


def test_bth_loop_is_rejected():
    from pst_writer import _heap

    # BTH の見出し（1段・根は番地 0x40）と、自分自身を指す中間の記録
    items = [struct.pack("<BBBBI", 0xB5, 2, 6, 1, 2 << 5), struct.pack("<HI", 1, 2 << 5)]
    heap = pst_ndb.Heap.__new__(pst_ndb.Heap)
    heap.blocks = [_heap(0xBC, items, 0)]
    with pytest.raises(pst_ndb.PstFormatError):
        heap.bth(1 << 5)


def test_compressed_block_cannot_inflate_beyond_its_size():
    import io
    import zlib

    bomb = zlib.compress(b"\x00" * 1_000_000)
    pst = pst_ndb.PstFile.__new__(pst_ndb.PstFile)
    pst.f = io.BytesIO(b"\x00" * 16 + bomb)
    pst.size = 16 + len(bomb)
    pst._bbt_find = lambda bid: (16, len(bomb), 4096)
    with pytest.raises(pst_ndb.PstFormatError):
        pst._raw_block(4)


def test_reader_rejects_loops_and_out_of_file_pointers(tmp_path):
    import io

    data = bytearray(build_pst([Folder("受信トレイ", [_mail("x")])]))
    nbt_ib = struct.unpack_from("<Q", data, 0xE0)[0]
    # B 木のページの印を壊すと、読み手は果てしなく辿らずに PstFormatError を投げる
    data[nbt_ib + 496] = 0x00
    with pytest.raises(pst_ndb.PstFormatError):
        pst_ndb.PstFile(io.BytesIO(bytes(data)), 23, 0)
    data = bytearray(build_pst([Folder("受信トレイ", [_mail("x")])]))
    struct.pack_into("<Q", data, 0xE0, len(data) + 4096)
    with pytest.raises(pst_ndb.PstFormatError):
        pst_ndb.PstFile(io.BytesIO(bytes(data)), 23, 0)


def _read_all_blocks(pst) -> list[bytes]:
    out = []
    for _nid, bd, bs, _parent in pst.iter_nodes():
        out.extend(pst.iter_blocks(bd))
        for sbd, _sbs in pst.subnodes(bs).values():
            out.extend(pst.iter_blocks(sbd))
    return out


@pytest.mark.parametrize("version", [14, 23, 36])
def test_block_list_is_looked_up_through_the_tree_with_bounded_cache(version):
    import io

    # ブロックの一覧は全部を読まずに B 木を辿って引く。覚えるページを1枚にしても、全部のブロックを同じに読める
    msgs = [_mail(f"{i} 通目の本文") for i in range(600)]
    msgs[5].attachments = [Attachment("a.txt", b"x" * 30000)]
    data = build_pst([Folder("受信トレイ", msgs)], version, 0)
    pst = pst_ndb.PstFile(io.BytesIO(data), version, 0)
    assert pst.node_count() > 600
    assert pst._bbt_page(pst._bbt_root)[2] >= 1  # BBT が2段以上ある（1段だと辿る所を確かめていない）
    want = _read_all_blocks(pst)
    small = pst_ndb.PstFile(io.BytesIO(data), version, 0)
    small._leaf_max = small._inner_max = 1
    assert _read_all_blocks(small) == want
    assert len(small._leaves) == 1 and len(small._inner) == 1
    with pytest.raises(pst_ndb.PstFormatError, match="見つからない"):
        pst._raw_block(0x7FFFFFF0)


def test_block_lookup_in_random_order_rereads_at_most_one_leaf():
    import io
    import random

    # 引く順が bid の順と合わなくても、中間のページは覚えているので、葉を覚える枠が小さくても読み直すのは葉の1枚だけ
    data = build_pst([Folder("受信トレイ", [_mail(f"{i}") for i in range(3000)])], 23, 0)
    pst = pst_ndb.PstFile(io.BytesIO(data), 23, 0)
    pst._leaf_max = 4
    bids = [bd for _n, bd, _s, _p in pst.iter_nodes()]
    random.Random(1).shuffle(bids)
    reads = []
    orig = pst._page
    pst._page = lambda ib, ptype: reads.append(ib) or orig(ib, ptype)
    for bd in bids:
        pst._leaf = {}  # 最後の葉の近道を使わせない
        pst._bbt_find(bd)
    assert len(pst._inner) > 1, "中間のページが2枚以上ある大きさで確かめる"
    assert len(reads) <= len(bids) + len(pst._inner), (len(reads), len(bids))


def test_inner_cache_grows_with_file_size():
    import io

    # 中間のページの枠は、小さい PST では 8MB 分のまま、大きい PST ほど広げ、64MB 分で止める
    gb = 1 << 30
    assert pst_ndb._inner_cache_pages(500 << 20, 512) == 16384
    assert pst_ndb._inner_cache_pages(8 * gb, 512) == 16384
    assert pst_ndb._inner_cache_pages(20 * gb, 512) == 40960
    assert pst_ndb._inner_cache_pages(500 * gb, 512) == 131072
    assert pst_ndb._inner_cache_pages(20 * gb, 4096) == 5120
    assert pst_ndb._inner_cache_pages(0, 512) == 16384
    # 開くときにファイルの大きさから枠を決めている
    data = build_pst([Folder("受信トレイ", [_mail("1")])], 23, 0)
    pst = pst_ndb.PstFile(io.BytesIO(data), 23, 0)
    assert pst._inner_max == pst_ndb._inner_cache_pages(len(data), 512) == 16384


def test_bbt_loop_is_stopped():
    import io

    # 中間のページの子を自分自身に向けても、深さの上限で止まる
    data = bytearray(build_pst([Folder("受信トレイ", [_mail(f"{i}") for i in range(300)])], 23, 0))
    root = struct.unpack_from("<Q", data, 0xF0)[0]
    assert data[root + 491] >= 1
    for i in range(data[root + 488]):
        struct.pack_into("<Q", data, root + i * 24 + 16, root)
    pst = pst_ndb.PstFile(io.BytesIO(bytes(data)), 23, 0)
    with pytest.raises(pst_ndb.PstFormatError, match="輪"):
        pst._bbt_find(next(pst.iter_nodes())[1])


def test_broken_bbt_page_fails_only_items_under_it(tmp_path):
    # BBT の根より下のページが1枚壊れていても、そのページを引く項目だけが読めず、残りは構造で読む
    msgs = [_mail(f"連絡先 090-1234-{i:04d}") for i in range(200)]
    data = bytearray(build_pst([Folder("受信トレイ", msgs)], 23, 0))
    root = struct.unpack_from("<Q", data, 0xF0)[0]
    assert data[root + 491] >= 1 and data[root + 488] >= 3
    child = struct.unpack_from("<Q", data, root + 24 + 16)[0]
    data[child + 496] = 0  # 2つ目の子のページの印を壊す
    item = _top(_scan(tmp_path, bytes(data)))
    assert item.status == Status.PARTIAL, item.reason
    assert item.method.startswith("構造を読んで"), item.method
    n = int(item.reason.split("うち ")[1].split(" 件の項目")[0])
    assert 0 < n < 50, item.reason
    assert "phone" in _types(item)


def test_opening_large_pst_does_not_hold_node_or_block_list_in_dict():
    import io
    import tracemalloc

    # 陽性対照つき: 1万通の PST で、メールのブロックだけでも dict に持つと 2MB ほどになるが、開いた読み手は
    # ノードもブロックも dict に持たないので 1MB 未満（前の版はノードの dict だけで 2MB を超えた）
    data = build_pst([Folder("受信トレイ", [_mail(f"{i}") for i in range(10000)])], 23, 0)
    tracemalloc.start()
    try:
        pst = pst_ndb.PstFile(io.BytesIO(data), 23, 0)
        opened, _ = tracemalloc.get_traced_memory()
        blocks = {b: pst._bbt_find(b) for _n, b, _s, _p in pst.iter_nodes()}
        with_dict, _ = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert len(blocks) >= 10000
    assert opened < 1_000_000 < with_dict - opened, (opened, with_dict)


def test_unsorted_bbt_page_is_rejected():
    import io

    data = bytearray(build_pst([Folder("受信トレイ", [_mail(f"{i}") for i in range(3)])]))
    bbt_ib = struct.unpack_from("<Q", data, 0xF0)[0]
    assert data[bbt_ib + 488] >= 2  # 葉の項が2つ以上ある1枚の根
    first, second = struct.unpack_from("<Q", data, bbt_ib)[0], struct.unpack_from("<Q", data, bbt_ib + 24)[0]
    struct.pack_into("<Q", data, bbt_ib, second)
    struct.pack_into("<Q", data, bbt_ib + 24, first)
    with pytest.raises(pst_ndb.PstFormatError, match="並んでいない"):
        pst_ndb.PstFile(io.BytesIO(bytes(data)), 23, 0)


def test_node_list_is_sorted_and_later_duplicate_wins():
    from array import array

    pst = _bare_reader(False)
    pst._nids, pst._bd, pst._bs, pst._parent = (
        array("I", [9, 3, 9, 1]),
        array("Q", [1, 2, 3, 4]),
        array("Q", [0, 0, 0, 0]),
        array("I", [0, 0, 0, 0]),
    )
    pst._sort_nodes()
    assert list(pst.iter_nodes()) == [(1, 4, 0, 0), (3, 2, 0, 0), (9, 3, 0, 0)]
