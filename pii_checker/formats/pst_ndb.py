"""PST/OST（Unicode の版 23・36、旧い ANSI の版 14・15）の構造（NDB・LTP）を読む部品。

公開仕様 MS-PST に沿って、ヘッダー → ノードとブロックの B 木（NBT・BBT）→ ブロック（XBLOCK・SLBLOCK を含む）
→ ヒープ（HN）→ B 木のヒープ（BTH）→ プロパティの塊（PC）・表（TC）と辿る。
版 36（Outlook 2013 以降の OST）は 4K のページで、ブロックが zlib で圧縮されていることがある。
ANSI の版（Outlook 2002 以前）は NDB の番号（bid）と位置（ib）が 32 ビットで、項の大きさと位置だけが違う
（MS-PST 2.2.1.2。LTP 層は同じ）。
壊れた値でも果てしなく辿らないよう、深さ・件数・位置を確かめ、おかしければ PstFormatError を投げる。
"""

from __future__ import annotations

import struct
import zlib
from array import array
from bisect import bisect_right
from collections import OrderedDict
from typing import BinaryIO, Iterator

from .pst import _COMPRESSIBLE

# プロパティの型（MS-OXCDATA 2.11.1）
PT_STRING8 = 0x001E
PT_UNICODE = 0x001F
PT_BINARY = 0x0102
PT_OBJECT = 0x000D
PT_MV_STRING8 = 0x101E
PT_MV_UNICODE = 0x101F
# 値が4バイト以下で、PC の中に直に入る型
_INLINE_TYPES = {0x0002, 0x0003, 0x000A, 0x000B, 0x0004}
# 値が固定長で、ヒープに置かれる型（文字にはならないので読まない）
_FIXED_HEAP_TYPES = {0x0005, 0x0006, 0x0007, 0x0014, 0x0040, 0x0048}

_MAX_TREE_LEVEL = 8  # B 木の深さの上限（実物は 2〜4 段）
_MAX_BLOCK_LEVEL = 2  # XXBLOCK まで
# 覚えておく BBT のページの元の大きさの合計。葉は 512 バイトのページなら 2,048 枚（ほどいた形で版により 6〜12MB）。
# 中間のページは葉の 20〜170 分の 1 しかないので別に多めに覚え、引く順が乱れても読み直すのが葉の1枚で済むようにする
# （512 バイトのページなら 16,384 枚＝版 23 でブロック 650 万個分の索引。配列にほどいて 2〜12MB）。
# 大きい PST はファイル 1GB あたり 1MB に広げる（上限 64MB＝ページが詰まっていれば版 23 でブロック 5,200 万個分）。
# 枠は上限で、覚えるのは実際に読んだページだけなので、小さい PST のメモリは変わらない。
# 枠を超える PST は、乱れた順で引くと中間も読み直す（結果は同じ。全部を乱れた順で引くと 2.5 倍ほど遅い）
_LEAF_CACHE_BYTES = 1 << 20
_INNER_CACHE_BYTES = 8 << 20
_INNER_CACHE_BYTES_MAX = 64 << 20
_INNER_CACHE_PER_FILE = 1024  # ファイルの大きさの何分の1まで中間のページを覚えるか


def _inner_cache_pages(size: int, page: int) -> int:
    """BBT の中間のページを覚える枚数。ファイルが大きいほど索引も大きいので、枠を広げる。"""
    budget = min(max(_INNER_CACHE_BYTES, size // _INNER_CACHE_PER_FILE), _INNER_CACHE_BYTES_MAX)
    return max(64, budget // page)


class PstFormatError(ValueError):
    """PST の構造が仕様どおりでない（壊れている・未対応の形）。"""


class PstFile:
    """PST の NDB 層（ノードとブロック）を読む。"""

    def __init__(self, f: BinaryIO, version: int, crypt: int):
        if version not in (14, 15, 23, 36):
            raise PstFormatError(f"未対応の版 {version}")
        self.f = f
        self.crypt = crypt
        self.page = 4096 if version == 36 else 512
        self.big = version == 36
        self.ansi = version < 23
        # bid・ib の書式（ANSI は 32 ビット）
        self._id = "I" if self.ansi else "Q"
        self._id_size = 4 if self.ansi else 8
        f.seek(0, 2)
        self.size = f.tell()
        f.seek(0)
        head = f.read(0x100)
        if len(head) < 0x100:
            raise PstFormatError("ヘッダーが短い")
        # ROOT の BREFNBT・BREFBBT（bid, ib の順）の ib
        if self.ansi:
            nbt_ib, bbt_ib = struct.unpack_from("<I", head, 0xBC)[0], struct.unpack_from("<I", head, 0xC4)[0]
        else:
            nbt_ib, bbt_ib = struct.unpack_from("<Q", head, 0xE0)[0], struct.unpack_from("<Q", head, 0xF0)[0]
        # ノードの一覧（nid・データの bid・サブノードの bid・親の nid）。フォルダとメールを数え上げるので全部読むが、
        # 数十 GB の PST でも小さく収まるよう、dict でなく詰めた配列に持つ（1件 24 バイト。dict は 230 バイトほど）
        self._nids, self._bd, self._bs, self._parent = array("I"), array("Q"), array("Q"), array("I")
        self._walk(nbt_ib, 0x81, self._nbt_leaf, 0, set())
        self._sort_nodes()
        # ブロックの一覧（BBT）は全部を読まず、引くたびに根から辿る（辿ったページは数を限って覚える）
        self._bbt_root = bbt_ib
        self._leaves: OrderedDict[int, tuple] = OrderedDict()
        self._inner: OrderedDict[int, tuple] = OrderedDict()
        self._leaf_max = max(64, _LEAF_CACHE_BYTES // self.page)
        self._inner_max = _inner_cache_pages(self.size, self.page)
        self._leaf: dict[int, tuple[int, int, int]] = {}  # 最後に引いた葉のページ（続けて引く bid は近いことが多い）
        self._bbt_page(bbt_ib)  # 根のページだけは開くときに確かめる

    def node_count(self) -> int:
        return len(self._nids)

    def iter_nodes(self) -> Iterator[tuple[int, int, int, int]]:
        """ノードを nid の順に (nid, データの bid, サブノードの bid, 親の nid) で返す。"""
        return zip(self._nids, self._bd, self._bs, self._parent)

    # --- ページと B 木 ---
    def _read_at(self, ib: int, n: int) -> bytes:
        if ib <= 0 or ib + n > self.size:
            raise PstFormatError(f"ファイルの外を指している（位置 {ib:#x}）")
        self.f.seek(ib)
        data = self.f.read(n)
        if len(data) != n:
            raise PstFormatError(f"読み切れなかった（位置 {ib:#x}）")
        return data

    def _page(self, ib: int, ptype: int) -> tuple[bytes, int, int, int]:
        """B 木のページを読んで確かめ、(ページ, 項の数, 項の大きさ, 段) を返す。"""
        p = self._read_at(ib, self.page)
        # 項の数などの位置と、後ろの見出し（ページの型）の位置。4K のページは間に詰め物が 8 バイトある。
        # ANSI は後ろの見出しが 12 バイトで、項の数の後ろに詰め物が無い
        meta, trailer = (4056, 4072) if self.big else (496, 500) if self.ansi else (488, 496)
        if p[trailer] != ptype or p[trailer + 1] != ptype:
            raise PstFormatError(f"B 木のページの印が違う（位置 {ib:#x}）")
        if self.big:
            c_ent, c_max, cb_ent, level = struct.unpack_from("<HHBB", p, meta)
        else:
            c_ent, c_max, cb_ent, level = p[meta], p[meta + 1], p[meta + 2], p[meta + 3]
        if not cb_ent or c_ent > c_max or c_ent * cb_ent > meta:
            raise PstFormatError(f"B 木のページの項の数がおかしい（位置 {ib:#x}）")
        return p, c_ent, cb_ent, level

    def _walk(self, ib: int, ptype: int, leaf, depth: int, seen: set[int]) -> None:
        if depth > _MAX_TREE_LEVEL or ib in seen:
            raise PstFormatError("B 木が深すぎるか、輪になっている")
        seen.add(ib)
        p, c_ent, cb_ent, level = self._page(ib, ptype)
        for i in range(c_ent):
            off = i * cb_ent
            if level > 0:
                # BTENTRY は鍵・bid・ib の順
                child_ib = struct.unpack_from(f"<{self._id}", p, off + 2 * self._id_size)[0]
                self._walk(child_ib, ptype, leaf, depth + 1, seen)
            else:
                leaf(p, off)

    def _nbt_leaf(self, p: bytes, off: int) -> None:
        nid, bid_data, bid_sub, parent = struct.unpack_from(f"<{self._id * 3}I", p, off)
        self._nids.append(nid & 0xFFFFFFFF)
        self._bd.append(bid_data)
        self._bs.append(bid_sub)
        self._parent.append(parent)

    def _sort_nodes(self) -> None:
        """ノードを nid の順にし、同じ nid は後に読んだものだけ残す（実物の B 木は初めから並んでいる）。"""
        n = self._nids
        if all(a < b for a, b in zip(n, n[1:])):
            return
        order = sorted(range(len(n)), key=n.__getitem__)  # 安定な並べ替えなので、同じ nid は読んだ順のまま
        keep = [i for j, i in enumerate(order) if j + 1 == len(order) or n[order[j + 1]] != n[i]]
        cols = (self._nids, self._bd, self._bs, self._parent)
        self._nids, self._bd, self._bs, self._parent = (array(c.typecode, [c[i] for i in keep]) for c in cols)

    def _bbt_page(self, ib: int) -> tuple:
        """BBT のページを (鍵の並び, 値の並び, 段) にほどいて返す（最近のものは葉と中間で別々に覚えておく）。

        値は、葉なら (位置, 大きさ, 戻した後の大きさ)、中間なら子のページの位置。
        """
        for cache in (self._inner, self._leaves):
            hit = cache.get(ib)
            if hit is not None:
                cache.move_to_end(ib)
                return hit
        p, c_ent, cb_ent, level = self._page(ib, 0x80)
        offs = range(0, c_ent * cb_ent, cb_ent)
        keys = tuple(struct.unpack_from(f"<{self._id}", p, off)[0] & ~1 for off in offs)
        if any(a > b for a, b in zip(keys, keys[1:])):
            raise PstFormatError(f"B 木のページの鍵が並んでいない（位置 {ib:#x}）")
        if level > 0:
            # BTENTRY は鍵・bid・ib の順。数が多く覚えるので、詰めた配列にする
            vals = array("Q", (struct.unpack_from(f"<{self._id}", p, off + 2 * self._id_size)[0] for off in offs))
            hit = (array("Q", keys), vals, level)
            cache, limit = self._inner, self._inner_max
        else:
            if self.big:
                rows = tuple(struct.unpack_from("<8xQHH", p, off) for off in offs)
            else:
                # 圧縮の無い版は、戻した後の大きさが元の大きさと同じ
                rows = tuple(
                    (ib_, cb, cb) for _bid, ib_, cb in (struct.unpack_from(f"<{self._id * 2}H", p, off) for off in offs)
                )
            hit = (keys, rows, level)
            cache, limit = self._leaves, self._leaf_max
        cache[ib] = hit
        if len(cache) > limit:
            cache.popitem(last=False)
        return hit

    def _bbt_find(self, bid: int) -> tuple[int, int, int]:
        """bid のブロックの (位置, 大きさ, 戻した後の大きさ) を、BBT を根から辿って探す。"""
        key = bid & ~1
        hit = self._leaf.get(key)
        if hit is not None:
            return hit
        ib = self._bbt_root
        for _depth in range(_MAX_TREE_LEVEL + 1):
            keys, vals, level = self._bbt_page(ib)
            # 鍵がこの bid 以下の最後の項（同じ鍵が重なっていれば後のもの）
            i = bisect_right(keys, key) - 1
            if i < 0:
                break
            if level == 0:
                if keys[i] != key:
                    break
                self._leaf = dict(zip(keys, vals))  # 同じ鍵が重なっていれば後のもの（上と同じ）
                return vals[i]
            ib = vals[i]
        else:
            raise PstFormatError("B 木が深すぎるか、輪になっている")
        raise PstFormatError(f"ブロック {bid:#x} が見つからない")

    # --- ブロック ---
    def _raw_block(self, bid: int) -> bytes:
        ib, cb, cb_inflated = self._bbt_find(bid)
        data = self._read_at(ib, cb)
        if cb_inflated != cb:
            # 戻した大きさは BBT の値（16 ビット）までに抑え、それより大きく膨らむものは壊れているとみなす
            if not cb_inflated:
                raise PstFormatError(f"ブロック {bid:#x} の戻した大きさが 0")  # max_length=0 は上限なしの意味
            d = zlib.decompressobj()
            try:
                data = d.decompress(data, cb_inflated)
            except zlib.error as e:
                raise PstFormatError(f"ブロック {bid:#x} の圧縮を戻せない（{e}）") from None
            if len(data) != cb_inflated or d.unconsumed_tail:
                raise PstFormatError(f"ブロック {bid:#x} の戻した大きさが合わない")
        return data

    def _children(self, bid: int, data: bytes) -> tuple[int, ...]:
        btype, _lvl, c_ent = struct.unpack_from("<BBH", data, 0)
        if btype != 1 or 8 + c_ent * self._id_size > len(data):
            raise PstFormatError(f"XBLOCK {bid:#x} の形が違う")
        children = struct.unpack_from(f"<{c_ent}{self._id}", data, 8)
        if len(set(children)) != len(children):
            # 実物は同じブロックを2度指さない。重ねて指すものは、膨らませるための壊れた値とみなす
            raise PstFormatError(f"XBLOCK {bid:#x} が同じブロックを重ねて指している")
        return children

    def _walk_data(self, bid: int, level: int, seen: set[int]) -> Iterator[int]:
        """データの bid を、外部ブロックの bid の並びに開く（同じブロックを2度辿らない）。"""
        if level > _MAX_BLOCK_LEVEL:
            raise PstFormatError("XBLOCK の段が深すぎる")
        if bid & ~1 in seen:
            raise PstFormatError(f"ブロック {bid:#x} を重ねて指している")
        seen.add(bid & ~1)
        if bid & 2:  # 内部ブロック（XBLOCK・XXBLOCK）。内部ブロックは暗号化されない
            for child in self._children(bid, self._raw_block(bid)):
                yield from self._walk_data(child, level + 1, seen)
        else:
            yield bid

    def iter_blocks(self, bid: int) -> Iterator[bytes]:
        """データの bid を、外部ブロックの並び（暗号を戻したもの）として順に返す。"""
        for b in self._walk_data(bid, 0, set()):
            data = self._raw_block(b)
            if self.crypt == 1:
                data = data.translate(_COMPRESSIBLE)
            yield data

    def data_size(self, bid: int) -> int:
        """データの bid の全体の大きさ（見出しの自己申告でなく、BBT の外部ブロックの大きさの合計）。"""
        total = 0
        for b in self._walk_data(bid, 0, set()):
            total += self._bbt_find(b)[2]
        return total

    def subnodes(self, bid_sub: int, level: int = 0, seen: set[int] | None = None) -> dict[int, tuple[int, int]]:
        """サブノードの B 木（SLBLOCK・SIBLOCK）を nid → (データの bid, サブノードの bid) に開く。"""
        out: dict[int, tuple[int, int]] = {}
        if not bid_sub:
            return out
        if level > _MAX_BLOCK_LEVEL:
            raise PstFormatError("サブノードの段が深すぎる")
        seen = set() if seen is None else seen
        if bid_sub & ~1 in seen:
            raise PstFormatError(f"サブノードのブロック {bid_sub:#x} を重ねて指している")
        seen.add(bid_sub & ~1)
        data = self._raw_block(bid_sub)
        btype, lvl, c_ent = struct.unpack_from("<BBH", data, 0)
        if btype != 2:
            raise PstFormatError(f"サブノードのブロック {bid_sub:#x} の形が違う")
        # 項は nid・bid（・サブノードの bid）。Unicode だけ見出しの後ろに 4 バイトの詰め物がある
        n, start = self._id, 4 if self.ansi else 8
        for i in range(c_ent):
            if lvl == 0:
                nid, bd, bs = struct.unpack_from(f"<{n * 3}", data, start + i * 3 * self._id_size)
                out[nid & 0xFFFFFFFF] = (bd, bs)
            else:
                _nid, child = struct.unpack_from(f"<{n * 2}", data, start + i * 2 * self._id_size)
                out.update(self.subnodes(child, level + 1, seen))
        return out


class Heap:
    """ノードのデータを HN（ヒープ）として読む。"""

    def __init__(self, pst: PstFile, bid: int, bid_sub: int):
        self.pst = pst
        self.bid_sub = bid_sub
        self.blocks = list(pst.iter_blocks(bid))
        first = self.blocks[0] if self.blocks else b""
        if len(first) < 12 or first[2] != 0xEC:
            raise PstFormatError("ヒープの印が違う")
        self.client = first[3]
        self.root = struct.unpack_from("<I", first, 4)[0]
        self._subs: dict[int, tuple[int, int]] | None = None

    def item(self, hid: int) -> bytes:
        idx = (hid >> 5) & 0x7FF
        blk_i = hid >> 16
        if hid & 0x1F or not idx or blk_i >= len(self.blocks):
            raise PstFormatError(f"ヒープの番地 {hid:#x} がおかしい")
        blk = self.blocks[blk_i]
        ib_map = struct.unpack_from("<H", blk, 0)[0]
        c_alloc = struct.unpack_from("<H", blk, ib_map)[0]
        if idx > c_alloc:
            raise PstFormatError(f"ヒープの番地 {hid:#x} が範囲の外")
        offs = struct.unpack_from(f"<{c_alloc + 1}H", blk, ib_map + 4)
        return blk[offs[idx - 1] : offs[idx]]

    def subs(self) -> dict[int, tuple[int, int]]:
        if self._subs is None:
            self._subs = self.pst.subnodes(self.bid_sub)
        return self._subs

    def hnid_bytes(self, hnid: int) -> bytes:
        """HNID（ヒープの番地か、サブノードの nid）が指す値を返す。"""
        if hnid == 0:
            return b""
        if hnid & 0x1F == 0:
            return self.item(hnid)
        return b"".join(self.pst.iter_blocks(self.sub_entry(hnid)[0]))

    def sub_entry(self, nid: int) -> tuple[int, int]:
        try:
            return self.subs()[nid]
        except KeyError:
            raise PstFormatError(f"サブノード {nid:#x} が見つからない") from None

    def bth(self, hid: int) -> list[tuple[bytes, bytes]]:
        """BTH（ヒープの上の B 木）の葉の (鍵, 値) を並べて返す。"""
        h = self.item(hid)
        btype, cb_key, cb_ent, levels, hid_root = struct.unpack_from("<BBBBI", h, 0)
        if btype != 0xB5 or not cb_key or levels > _MAX_TREE_LEVEL:
            raise PstFormatError("BTH の印が違う")
        out: list[tuple[bytes, bytes]] = []
        seen: set[int] = set()

        def walk(hid_: int, lvl: int) -> None:
            if not hid_:
                return
            if hid_ in seen:
                raise PstFormatError("BTH が同じ番地を重ねて指している")
            seen.add(hid_)
            rec = self.item(hid_)
            step = cb_key + (cb_ent if lvl == 0 else 4)
            for i in range(0, len(rec) - step + 1, step):
                if lvl == 0:
                    out.append((rec[i : i + cb_key], rec[i + cb_key : i + step]))
                else:
                    walk(struct.unpack_from("<I", rec, i + cb_key)[0], lvl - 1)

        walk(hid_root, levels)
        return out


class Prop:
    """PC・TC の1つの値（大きな値は必要になるまで読まない）。"""

    __slots__ = ("ptype", "heap", "hnid", "inline")

    def __init__(self, ptype: int, heap: Heap, hnid: int = 0, inline: bytes | None = None):
        self.ptype = ptype
        self.heap = heap
        self.hnid = hnid
        self.inline = inline

    def raw(self) -> bytes:
        return self.inline if self.inline is not None else self.heap.hnid_bytes(self.hnid)

    def in_subnode(self) -> bool:
        return self.inline is None and self.hnid & 0x1F != 0

    def size(self) -> int:
        if self.in_subnode():
            return self.heap.pst.data_size(self.heap.sub_entry(self.hnid)[0])
        return len(self.raw())

    def iter_chunks(self) -> Iterator[bytes]:
        if self.in_subnode():
            yield from self.heap.pst.iter_blocks(self.heap.sub_entry(self.hnid)[0])
        else:
            yield self.raw()


def read_pc(pst: PstFile, bid: int, bid_sub: int) -> dict[int, Prop]:
    """PC（プロパティの塊）を pid → Prop に開く。PC でないノードは空を返す。"""
    heap = Heap(pst, bid, bid_sub)
    if heap.client != 0xBC:
        return {}
    props: dict[int, Prop] = {}
    for k, v in heap.bth(heap.root):
        pid = struct.unpack_from("<H", k)[0]
        ptype, hnid = struct.unpack_from("<HI", v)
        if ptype in _INLINE_TYPES:
            props[pid] = Prop(ptype, heap, inline=v[2:6])
        else:
            props[pid] = Prop(ptype, heap, hnid=hnid)
    return props


def read_tc(pst: PstFile, bid: int, bid_sub: int) -> list[dict[int, Prop]]:
    """TC（表）の行を、pid → Prop の並びで返す（値のある欄だけ）。"""
    heap = Heap(pst, bid, bid_sub)
    if heap.client != 0x7C:
        raise PstFormatError("表（TC）の印が違う")
    info = heap.item(heap.root)
    btype, c_cols = info[0], info[1]
    if btype != 0x7C:
        raise PstFormatError("表（TC）の見出しの印が違う")
    rgib = struct.unpack_from("<4H", info, 2)
    hnid_rows = struct.unpack_from("<I", info, 14)[0]
    cols = []
    for i in range(c_cols):
        tag, ib_data, cb_data, i_bit = struct.unpack_from("<IHBB", info, 22 + i * 8)
        cols.append((tag & 0xFFFF, tag >> 16, ib_data, cb_data, i_bit))
    cb_row = rgib[3]
    if not hnid_rows or not cb_row:
        return []
    if hnid_rows & 0x1F == 0:
        row_blocks = [heap.item(hnid_rows)]
    else:
        row_blocks = list(pst.iter_blocks(heap.sub_entry(hnid_rows)[0]))
    rows: list[dict[int, Prop]] = []
    for blk in row_blocks:
        for start in range(0, len(blk) - cb_row + 1, cb_row):
            row = blk[start : start + cb_row]
            cells: dict[int, Prop] = {}
            for ptype, pid, ib_data, cb_data, i_bit in cols:
                if ib_data + cb_data > cb_row or rgib[2] + i_bit // 8 >= cb_row:
                    raise PstFormatError("表の欄の位置がおかしい")
                if not row[rgib[2] + i_bit // 8] & (0x80 >> (i_bit % 8)):
                    continue  # その行には値が無い
                cell = row[ib_data : ib_data + cb_data]
                if ptype in _INLINE_TYPES or ptype in _FIXED_HEAP_TYPES or cb_data != 4:
                    cells[pid] = Prop(ptype, heap, inline=cell)
                else:
                    cells[pid] = Prop(ptype, heap, hnid=struct.unpack_from("<I", cell)[0])
            rows.append(cells)
    return rows


# 0x80 以上のバイトを持たない文字コード。そのバイトがあれば、その文字コードで書いた文ではない
_SEVEN_BIT = {"iso2022_jp", "iso2022_jp_ext", "iso2022_kr", "hz", "utf_7", "ascii"}
_WIDE = {"utf-16-le", "utf-16-be"}


def decode_8bit(raw: bytes, encodings, wide: bool = False) -> str:
    """8 ビットの文字列を、候補の文字コードのうち読めない字がいちばん少ないもので読む。

    PST の文字コードの番号（メッセージの文字コード・送るときの文字コード）は、8 ビットの文字列を
    実際に書いた文字コードと限らない（JIS で受けたメールの本文を cp932 で持つなど）。番号を
    そのまま信じると、氏名・住所が化けたまま「検査済み」になるので、候補を読み比べる。
    同じ数なら前の候補（番号で示されたもの）を採る。wide が偽なら UTF-16 は候補にしない
    （PT_STRING8 は 1 バイト単位の文字列なので）。
    """
    if isinstance(encodings, str):
        encodings = (encodings,)
    high = any(b >= 0x80 for b in raw)
    # 0x80 以上の無い JIS（ESC $ で漢字に切り替える）は、cp932 で読んでも ASCII として読めない字が 0 になる。
    # Windows の JIS にだけある字（丸数字・㈱ など）が1字あると JIS の読みに U+FFFD が出て負けるので、
    # そのときは 7 ビットの候補だけで比べる（番号が無くても JIS を候補に足す）
    jis = not high and b"\x1b$" in raw
    if jis:
        encodings = [e for e in encodings if e in _SEVEN_BIT] + ["iso2022_jp_ext"]
    best = None
    for enc in dict.fromkeys(encodings):
        if (high and enc in _SEVEN_BIT) or (not wide and enc in _WIDE):
            continue
        text = raw.decode(enc, errors="replace")
        bad = text.count("�")
        if best is None or bad < best[0]:
            best = (bad, text)
            if bad == 0:
                break
    return best[1] if best is not None else raw.decode("cp932", errors="replace")


def prop_texts(prop: Prop, codepage) -> list[str]:
    """文字列の型の値を文字にする（複数値は1つずつ）。文字列の型でなければ空。

    codepage は 8 ビットの文字列の文字コード（候補の並びでもよい。`decode_8bit`）。
    """
    t = prop.ptype
    if t not in (PT_UNICODE, PT_STRING8, PT_MV_UNICODE, PT_MV_STRING8):
        return []
    raw = prop.raw()

    def dec(b: bytes) -> str:
        if t in (PT_UNICODE, PT_MV_UNICODE):
            return b.decode("utf-16-le", errors="replace")
        return decode_8bit(b, codepage)

    if t in (PT_UNICODE, PT_STRING8):
        return [dec(raw).rstrip("\x00")]
    if len(raw) < 4:
        return []
    n = struct.unpack_from("<I", raw)[0]
    if 4 + n * 4 > len(raw):
        raise PstFormatError("複数値の文字列の数がおかしい")
    offs = list(struct.unpack_from(f"<{n}I", raw, 4)) + [len(raw)]
    return [dec(raw[offs[i] : offs[i + 1]]).rstrip("\x00") for i in range(n)]
