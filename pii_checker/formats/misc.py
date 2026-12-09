"""テキスト・HTML/XML・RTF・メール・画像・対象外・形式不明の処理。"""

from __future__ import annotations

import email
import email.errors
import email.policy
import html
import io
import re

from ..engine import (
    IMAGE_TOO_LARGE_HINT,
    OCR_OFF_HINT,
    Blob,
    Collector,
    ItemResult,
    OutOfScope,
    PartialScan,
    ScanContext,
    Uncheckable,
)
from ..models import GPS_NOTE_MARK
from ..textdecode import decode_text, entropy, iter_strings_chunked

TEXT_MAX_BYTES = 2 * 1024**3  # これより大きいテキストは少しずつ読む


def handle_empty(ctx: ScanContext, blob: Blob, item: ItemResult, col: Collector, depth: int) -> None:
    item.method = "空（0バイト）"


# これより大きいテキストは丸ごと読まずに少しずつ読む。丸ごと読むと元のバイト列・文字列・行の一覧が同時に載り、
# 大きさの数倍のメモリを使う（SQL のダンプは、ここを超えても列名つきの読み方のまま少しずつ読む）
TEXT_READ_ALL_LIMIT = 64 * 1024 * 1024
SQL_EXTS = (".sql", ".dump", ".pgsql", ".psql", ".ddl")
# プログラムのソース。引数や配列の「,」が行ごとに同じ数だけ並ぶので表と読み違え、英語の識別子
# （AddressBookType の Address・name, value = …）を列の見出しと取って、下の行をまるごと拾ってしまう。中身にかかわらず本文として読む
SOURCE_EXTS = (
    ".py",
    ".pyw",
    ".js",
    ".mjs",
    ".cjs",
    ".jsx",
    ".tsx",
    ".vbs",
    ".vb",
    ".bas",
    ".cls",
    ".frm",
    ".ps1",
    ".psm1",
    ".bat",
    ".cmd",
    ".sh",
    ".rb",
    ".pl",
    ".php",
    ".java",
    ".kt",
    ".scala",
    ".c",
    ".h",
    ".cpp",
    ".hpp",
    ".cc",
    ".cs",
    ".go",
    ".rs",
    ".swift",
    ".lua",
)


def handle_text(ctx: ScanContext, blob: Blob, item: ItemResult, col: Collector, depth: int) -> None:
    size = blob.size
    if size > TEXT_READ_ALL_LIMIT:
        return _handle_huge_text(ctx, blob, item, col, depth)
    text, enc = decode_text(blob.read_all())
    item.method = f"テキスト（{enc}）"
    from .dbdump import looks_like_sql, scan_copy_rows, scan_sql_text

    base = (blob.name_hint or blob.display).replace("\\", "/").rsplit("/", 1)[-1].rsplit("!", 1)[-1]
    if base in ctx.pg_columns:
        table, columns = ctx.pg_columns[base]
        scan_copy_rows(text, table, columns, col, item)
        return

    quote_reason = ""
    if blob.ext in SQL_EXTS or looks_like_sql(text):
        col.pos_layout = "sqldump"  # 対処のために、表・行・列で位置を集める（COPY の行・INSERT の組）
        scan_sql_text(text, col, item)
    elif blob.ext in (".csv", ".tsv", ".tab") or (blob.ext not in SOURCE_EXTS and _looks_tabular(text)):
        quote_reason = _scan_delimited(text, col, item)
    else:
        col.pos_layout = "lines"  # 対処のために、行番号で位置を集める（空のままなら集めない）
        col.add_lines(text, method="本文")
    if not quote_reason:
        scan_embedded_base64(ctx, blob, item, text, depth)
        return
    from ..engine import PartialScan

    try:
        scan_embedded_base64(ctx, blob, item, text, depth)
    except PartialScan as e:
        raise PartialScan(f"{quote_reason}。{e}") from None
    raise PartialScan(quote_reason)


MAGICS = (
    b"PK\x03\x04",
    b"%PDF",
    b"\xd0\xcf\x11\xe0",
    b"\xff\xd8\xff",
    b"\x89PNG",
    b"7z\xbc\xaf",
    b"Rar!",
    b"\x1f\x8b",
    b"{\\rtf",
    b"GIF8",
)


RE_B64_LINE = re.compile(r"[A-Za-z0-9+/_\-]{16,}={0,2}")  # 行まるごとが base64 の行（MIME の 76 文字ごとの改行など）
RE_B64_INLINE = re.compile(
    r"(?<![A-Za-z0-9+/_\-])[A-Za-z0-9+/_\-]{80,}={0,2}(?![A-Za-z0-9+/_\-])"
)  # 行の中の長い base64
RE_B64_LAST_LINE = re.compile(r"[A-Za-z0-9+/_\-]{1,15}={0,2}")  # MIME の最後の短い行
RE_UPPER = re.compile(r"[A-Z]")
RE_LOWER = re.compile(r"[a-z]")
B64_LIMIT = 500
# 1つの塊として開く base64 の上限（文字数）。丸ごと読むテキスト（TEXT_READ_ALL_LIMIT 以下）では超えない。
# 少しずつ読む巨大なテキストで、これを超える塊は開かずに簡易検査の理由に書く（つないだ行でメモリを使い切らないため）
B64_BLOCK_MAX_CHARS = 64 * 1024 * 1024


def _b64_decode(s: str) -> bytes | None:
    import base64
    import binascii

    if len(s) < 64 or not re.search(r"[A-Z]", s) or not re.search(r"[a-z]", s):
        return None  # 16進の羅列・数字だけ・大文字だけの並びは base64 ではない
    s = s.rstrip("=")
    s += "=" * (-len(s) % 4)
    try:
        if "-" in s or "_" in s:
            return base64.urlsafe_b64decode(s)
        return base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        return None


class _B64Opener:
    """テキスト・JSON・XML・メールの中に base64 で埋め込まれた中身（添付ファイル・画像・文書）を、行ごとに受け取って
    取り出し、検査する。

    連続する「base64 だけの行」は1つの塊につなぎ（少しずつ読む経路では、読みの区切りをまたいでもつなぐ）、
    行の中の長い並び（data=… や JSON の値）も拾う。読み終えたら finish を呼ぶ（最後の塊を開き、補足と理由を書く）。
    """

    def __init__(self, ctx: ScanContext, blob: Blob, item: ItemResult, depth: int):
        self.ctx, self.blob, self.item, self.depth = ctx, blob, item, depth
        self.block: list[str] = []
        self.block_chars = 0
        self.in_block = False
        self.block_too_big = False
        self.block_upper = self.block_lower = False  # 塊に大文字・小文字が出たか（両方無い羅列は base64 とみなさない）
        self.n = 0
        self.over_limit = False  # B64_LIMIT 件を超えた（以降は開かない）
        self.too_big = 0  # 大きすぎて開かなかった塊の数

    def feed(self, line: str) -> None:
        s = line.strip()
        if RE_B64_LINE.fullmatch(s):
            self._append(s)
            return
        if self.in_block and RE_B64_LAST_LINE.fullmatch(s):
            self._append(s)
            self._end_block()
            return
        if self.in_block:
            self._end_block()
        for m in RE_B64_INLINE.finditer(line):
            self._open(m.group(0))

    def _append(self, s: str) -> None:
        self.in_block = True
        if not self.block_upper and RE_UPPER.search(s):
            self.block_upper = True
        if not self.block_lower and RE_LOWER.search(s):
            self.block_lower = True
        if self.block_too_big or self.over_limit:
            return  # 上限を超えた塊・もう開かない塊は、終わりまで読み流すだけ
        self.block_chars += len(s)
        if self.block_chars > B64_BLOCK_MAX_CHARS:
            self.block_too_big = True
            self.block = []  # つないだ行を手放す
            return
        self.block.append(s)

    def _end_block(self) -> None:
        cand = "".join(self.block)
        too_big = self.block_too_big and self.block_upper and self.block_lower  # UUID・16進の羅列は数えない
        self.block, self.block_chars, self.in_block, self.block_too_big = [], 0, False, False
        self.block_upper = self.block_lower = False
        if too_big:
            self.too_big += 1
        elif cand:
            self._open(cand)  # つないだ行は先に手放してから開く（入れ子の検査の間のメモリを減らす）

    def _open(self, cand: str) -> None:
        if self.over_limit:
            return
        if len(cand) > B64_BLOCK_MAX_CHARS:
            if RE_UPPER.search(cand) and RE_LOWER.search(cand):
                self.too_big += 1
            return
        data = _b64_decode(cand)
        if not data or len(data) < 32:
            return
        looks_file = any(data.startswith(mg) for mg in MAGICS)
        if not looks_file:
            # ファイルの目印が無いものは、UTF-8 の文字として素直に読めるときだけ埋め込みとみなす
            # （cp932 で読むと乱数でも仮名に見えてしまい、長いハイフン入りの名前・パスを埋め込みと取り違える）
            head = data[:4096]
            decoded = None
            for cut in range(4):
                try:
                    decoded = head[: len(head) - cut].decode("utf-8")
                    break
                except UnicodeDecodeError:
                    continue
            if decoded is None or not decoded:
                return
            good = sum(1 for c in decoded if c.isprintable() or c in "\r\n\t")
            if good / max(1, len(decoded)) < 0.9:
                return  # 中身がファイルでも文字でもない（ハッシュ・鍵など）
        if self.n >= B64_LIMIT:
            self.over_limit = True
            return
        self.n += 1
        self.ctx.scan_nested(
            f"{self.blob.display}!（base64 の埋め込み {self.n}）",
            data=data,
            depth=self.depth + 1,
            name_hint=f"embedded{self.n}.bin",
        )

    def finish(self) -> None:
        if self.in_block:
            self._end_block()
        if self.n:
            self.item.notes.append(f"base64 で埋め込まれた中身 {self.n} 件を取り出して検査した")
        reasons = []
        if self.over_limit:
            reasons.append(f"base64 の埋め込みが {B64_LIMIT} 件を超えたため、{B64_LIMIT + 1} 件目以降は検査していない")
        if self.too_big:
            reasons.append(
                f"base64 の塊 {self.too_big} 件は大きすぎる（{B64_BLOCK_MAX_CHARS:,} 字超）ため、取り出して検査していない"
            )
        if reasons:
            from ..engine import PartialScan

            raise PartialScan("。".join(reasons))


def scan_embedded_base64(ctx: ScanContext, blob: Blob, item: ItemResult, text: str, depth: int) -> None:
    """テキスト・JSON・XML・メールの中に base64 で埋め込まれた中身（添付ファイル・画像・文書）を取り出して検査する。"""
    opener = _B64Opener(ctx, blob, item, depth)
    for line in text.splitlines():
        opener.feed(line)
    opener.finish()


def _handle_huge_text(ctx: ScanContext, blob: Blob, item: ItemResult, col: Collector, depth: int = 0) -> None:
    """巨大なテキストを、文字コードを先頭で判定してから少しずつ読む（表なら列見出しつきで）。

    埋め込まれた base64（添付など）も、読みながら行ごとに `_B64Opener` へ渡して開く（丸ごと読む経路と同じ。
    pg_dump のデータファイルは丸ごと読む経路でも開かないので、ここでも開かない）。
    """
    import csv
    import io

    _, enc = decode_text(blob.head(4 * 1024 * 1024))
    enc = enc.split("(")[0].replace("utf-8-sig", "utf-8-sig")
    with blob.open() as raw:
        stream = io.TextIOWrapper(raw, encoding=enc, errors="replace", newline="")
        sample = stream.read(1024 * 1024)
        if sample.endswith("\r"):
            # CRLF の「\r」と「\n」の間で切れたら「\n」も見本に入れる（続きの頭が「\n」だけの空の行になり、
            # base64 の行の続きがそこで切れて2つの塊に割れるため）。CR だけの改行なら次の行の頭を読んだことになる
            nxt = stream.read(1)
            sample += nxt
            if nxt and nxt != "\n":
                sample += stream.readline(4 * 1024 * 1024)
        elif sample and not sample.endswith("\n"):
            sample += stream.readline(
                4 * 1024 * 1024
            )  # 見本の終わりで行を2つに割らない（改行の無い巨大な1行は打ち切る）
        rest = stream
        from .dbdump import looks_like_sql, scan_copy_rows, scan_sql_lines

        base = (blob.name_hint or blob.display).replace("\\", "/").rsplit("/", 1)[-1].rsplit("!", 1)[-1]
        if base in ctx.pg_columns:
            # pg_dump のディレクトリ形式のデータファイル（toc.dat で列名が分かっている）
            table, columns = ctx.pg_columns[base]
            item.method = f"巨大なテキスト（{enc}）を少しずつ読み取り"

            def copy_lines():
                for ln in io.StringIO(sample, newline=""):
                    yield ln.rstrip("\r\n")
                for ln in rest:
                    yield ln.rstrip("\r\n")

            scan_copy_rows(copy_lines(), table, columns, col, item)
            return
        opener = _B64Opener(ctx, blob, item, depth)
        if blob.ext in SQL_EXTS or looks_like_sql(sample):
            item.method = f"巨大な SQL（{enc}）を少しずつ読み取り"
            col.pos_layout = "sqldump"

            def sql_lines():
                for ln in io.StringIO(sample, newline=""):
                    opener.feed(ln)
                    yield ln.rstrip("\r\n")
                for ln in rest:
                    opener.feed(ln)
                    yield ln.rstrip("\r\n")

            scan_sql_lines(sql_lines(), col, item)
            opener.finish()
            return
        if blob.ext in (".csv", ".tsv", ".tab") or (blob.ext not in SOURCE_EXTS and _looks_tabular(sample)):
            delim = "\t" if sample.count("\t") > sample.count(",") else ","
            csv.field_size_limit(2**31 - 1)

            def lines():
                for ln in io.StringIO(sample, newline=""):
                    opener.feed(ln)
                    yield ln
                for ln in rest:
                    opener.feed(ln)
                    yield ln

            from openpyxl.utils import get_column_letter

            col.pos_layout = "csv" + delim
            stats: dict = {}
            col.add_table(
                csv_rows_repaired(lines(), delim, stats),
                lambda r, c: f"{r}行目 {get_column_letter(c + 1)}列",
                method="区切り文字の表",
            )
            item.method = f"巨大な表（{enc}）を少しずつ読み取り"
            quote_reason = csv_quote_reason(stats)
            if not quote_reason:
                opener.finish()
                return
            from ..engine import PartialScan

            try:
                opener.finish()
            except PartialScan as e:
                raise PartialScan(f"{quote_reason}。{e}") from None
            raise PartialScan(quote_reason)
        line_no = 0
        buf: list[str] = []

        col.pos_layout = "lines"

        def flush():
            nonlocal buf
            if buf:
                col.add_lines(
                    "".join(buf),
                    location_prefix=f"{line_no - len(buf) + 1}行目から ",
                    method="本文",
                    line_offset=line_no - len(buf),
                )
                buf = []

        for ln in io.StringIO(sample, newline=""):  # CR だけの改行も続き（rest）と同じく行に分ける
            line_no += 1
            buf.append(ln)
            opener.feed(ln)
        for ln in rest:
            line_no += 1
            buf.append(ln)
            opener.feed(ln)
            if len(buf) >= 5000:
                flush()
        flush()
        item.method = f"巨大なテキスト（{enc}）を少しずつ読み取り（{line_no:,}行）"
        opener.finish()


# ソースの行の印（拡張子の無い・.txt に写したソースを、表と読み違えないため）。表の1列目が英単語（return・Function・
# import など）の行に当たらないよう、語の後ろに文の続き（空白と識別子・括弧・「=」）を求め、カンマが続く形は外す
_ID = r"[A-Za-z_][\w.]*"
_RE_SOURCE_LINE = re.compile(
    rf"^\s*(?:import\s+{_ID}(?:\s*,\s*{_ID})*(?:\s+as\s+\w+)?\s*;?\s*$|import\s.*\sfrom\s+['\"]|"
    rf"from\s+{_ID}\s+import\s+[\w*(]|(?:async\s+)?def\s+\w+\s*\(|class\s+\w+\s*[(:{{]|"
    r"return(?:\s+[^\s,]|\s*;?\s*$)|(?:el)?if\s.*:\s*$|else\s*:|for\s.+\sin\s.+:\s*$|try\s*:|except\b.*:\s*$|"
    r"(?:export\s+)?function\s*\w*\s*\(|(?:export\s+)?(?:const|let|var)\s+\w+\s*[=:;]|#include\s*[<\"]|"
    r"(?:public|private|protected|static)\s+(?:[\w<>\[\]]+\s+)*\w+\s*[(=;{]|"
    r"(?:Dim|Sub|Function)\s+\w+\s*(?:\(|As\b|$)|End\s+(?:Sub|Function)\s*$|[{}\])]+[;,]?\s*$|__all__\s*=)"
    # 字下げした、引用符で囲んだ英語の識別子だけの並び（__all__ = [ 'AddressBookType', … ]）。CSV の行は字下げしない
    r"|^[ \t]+(['\"])[A-Za-z_][A-Za-z0-9_.]*\1,?\s*$"
)


def _looks_like_source(lines: list[str]) -> bool:
    """見た行の3割以上（少なくとも2行）がプログラムの文の形ならソースとみなす。"""
    hits = sum(1 for ln in lines if _RE_SOURCE_LINE.match(ln))
    return hits >= max(2, len(lines) * 0.3)


# JSON の行の印（整形した JSON は各行に「"キー": "値",」とカンマが1つずつあり、表と読み違えていた）。括弧だけの行・
# 「"キー":」で始まる行・1行の {…}（JSON Lines）・1行の […]（配列の配列）・字下げした配列の要素（文字列・数・真偽・null）。
# CSV の行はこの形にならない（字下げしないので、1列の CSV の「"Smith",」は表のまま）
_RE_JSON_LINE = re.compile(
    r'^\s*(?:[\[\]{}]+,?|"(?:[^"\\]|\\.)*"\s*:.*|\{.*\},?|\[.*\],?)\s*$'
    r'|^[ \t]+(?:"(?:[^"\\]|\\.)*"|-?\d[\d.eE+-]*|true|false|null)\s*,?\s*$'
)


def _looks_like_json(lines: list[str]) -> bool:
    """見た行の過半が JSON の形なら JSON とみなす（拡張子でなく中身で見る。.json の名の本物の CSV は表のまま）。"""
    hits = sum(1 for ln in lines if _RE_JSON_LINE.match(ln))
    return hits > len(lines) * 0.5


def _looks_tabular(text: str) -> bool:
    from collections import Counter

    lines = [ln for ln in text[:50000].splitlines()[:30] if ln.strip()]
    if len(lines) < 2:
        return False
    if _looks_like_source(lines) or _looks_like_json(lines):
        return False
    for sep in (",", "\t"):
        counts = [ln.count(sep) for ln in lines]
        common, freq = Counter(c for c in counts if c >= 1).most_common(1)[0] if any(counts) else (0, 0)
        if common >= 1 and freq >= max(2, len(lines) * 0.6):
            return True
    return False


def _swallowed_rows(taken: list[str], width: int, delim: str) -> bool:
    """複数の物理的な行にまたがった1行（taken）が、閉じていない引用符で後ろの表の行を呑んだものか。

    2行目から後ろの物理的な行を1行ずつ `_row_like` で見て、表の行に見える行が、幅 4 列以上の表なら1行、3 列の表なら
    2行（または最後の列で開いたままの行が1行）あれば呑んだとみなす（3 列は英語の住所の「IL, 62701, USA」のような行が
    正しい複数行のセルにもあるため）。
    """
    if not width:
        # 呑み始めが見出しの行（まだ幅が無い）なら、呑んだ物理的な行を単独で読んだ 3 列以上の列数のうち最も狭いもの
        width = min((n for n in (_line_fields(ln, delim) for ln in taken) if n >= 3), default=0)
        if not width:
            return False
    need = 2 if width == 3 else 1
    hits = 0
    for ln in taken[1:]:
        hits += _row_like(ln, width, delim)
        if hits >= need:
            return True
    return False


def _line_fields(ln: str, delim: str) -> int:
    import csv

    return len(next(csv.reader([ln], delimiter=delim), []))


def _row_like(ln: str, width: int, delim: str) -> int:
    """呑んだ範囲の中の物理的な行が、行の頭から始まる表の行に見えるか（0: 見えない・1: 見える・2: 強く見える）。

    引用符が偶数個なら、最初の引用符が列の頭にあり（前のセルを閉じる引用符で始まる行は、正しい複数行のセルの続き）、
    単独で読んで列が表の幅以上なら 1。奇数個なら、列の頭で開いたまま閉じない引用符があり（「""」の片割れ・
    すぐ区切りか行の終わりが続くものは外す）、行全体の区切りが「幅−1」個以上なら 1、その引用符が最後の列にあれば 2
    （閉じない引用符が続けて出ると、呑んだ範囲の中の表の行も引用符が奇数個になる。2 は 3 列の表でも1行で呑んだとみなす）。
    正しい複数行のセルの閉じの行（「芝公園4-2",090-…」「f, g, h"」）は、閉じる引用符が列の頭に無いので数えない。
    """
    n_delim = ln.count(delim)
    if n_delim < width - 1:
        return 0  # 速さのため、区切りが足りない行は読まずに外す
    if ln.count('"') % 2 == 0:
        i = ln.find('"')
        if i > 0 and ln[i - 1] != delim:
            return 0
        return 1 if _line_fields(ln, delim) >= width else 0
    pos = len(ln)
    while True:
        i = ln.rfind('"', 0, pos)
        if i < 0:
            return 0
        if (i == 0 or ln[i - 1] == delim) and ln.count('"', i) % 2:
            if ln[i + 1 : i + 2] in ('"', delim, "\r", "\n", ""):
                return 0
            return 2 if ln.count(delim, 0, i) == width - 1 else 1
        pos = i


def _ends_in_open_quote(taken: list[str], delim: str) -> bool:
    """物理的な行の並びを1行として読むと、引用符が閉じないままデータが終わるか（a"b のような囲みでない引用符は外す）。"""
    import csv

    try:
        for _ in csv.reader(taken, delimiter=delim, strict=True):
            pass
    except csv.Error as e:
        return "unexpected end of data" in str(e)
    return False


def csv_rows_repaired(lines, delim: str, stats: dict):
    """csv.reader の行を返す。閉じていない引用符で後ろの行を呑んだ行は、元の行ごとに読み直して返す。

    途中の閉じない引用符（「"東京都港区,メモ」）は、後ろの行を1つのセルに呑み、そこに書かれた氏名を
    取りこぼしていた。csv.reader に渡した物理的な行を残し（tee）、複数の行にまたがった1行が `_swallowed_rows` に
    当たれば、物理的な行を1行ずつ読み直して返す（stats["repaired"] に呑み始めの行番号と行数）。
    表の幅は、1つの物理的な行で読めた 3 列以上の行のうち最も狭いもの（先頭の題の行・「sep=,」・末尾の空の列を
    省いた行に左右されないため）。3 列以上の行がまだ無ければ（2 列以下の表）見ない。
    最後の1行が閉じない引用符のままファイルが終わるなら stats["unclosed_tail"] にその行の頭の行番号を入れる。
    """
    import csv

    consumed: list[str] = []
    lineno = 0

    def tee():
        nonlocal lineno
        for ln in lines:
            lineno += 1
            consumed.append(ln)
            yield ln

    reader = csv.reader(tee(), delimiter=delim)
    width = 0
    last: list[str] = []
    last_start = 0
    while True:
        consumed.clear()
        try:
            row = next(reader)
        except StopIteration:
            break
        start = lineno - len(consumed) + 1
        if len(consumed) == 1:
            if len(row) >= 3 and (not width or len(row) < width):
                width = len(row)
        elif _swallowed_rows(consumed, width, delim):
            stats.setdefault("repaired", []).append((start, len(consumed)))
            taken = list(consumed)
            for ln in taken:
                yield next(csv.reader([ln], delimiter=delim), [])
            last = []
            continue
        last = list(consumed)
        last_start = start
        yield row
    if last and _ends_in_open_quote(last, delim):
        stats["unclosed_tail"] = last_start


def csv_quote_reason(stats: dict) -> str:
    """閉じていない引用符を見つけたときの簡易検査の理由（無ければ空）。"""
    reasons = []
    places = stats.get("repaired")
    if places:
        where = "テキストとして開いたときの " + "・".join(f"{s}行目から {n} 行" for s, n in places[:3])
        where += "ほか" if len(places) > 3 else ""
        reasons.append(
            f"閉じていない引用符で、後ろの行が1つのセルにまとまっていた所が {len(places)} か所あった（{where}）。"
            "その行を1行ずつ読み直して検査した（その行がどの列に入るかは正しくない可能性がある）"
        )
    if stats.get("unclosed_tail"):
        reasons.append(
            f"テキストとして開いたときの {stats['unclosed_tail']}行目で開いた引用符がファイルの終わりまで閉じていない"
            "（ファイルが途中で切れているか、引用符の付け方が崩れている可能性がある）"
        )
    return "。".join(reasons)


def _scan_delimited(text: str, col: Collector, item: ItemResult) -> str:
    """区切り文字の表として検査する。閉じていない引用符を見つけたら、簡易検査の理由を返す（無ければ空）。"""
    import csv
    import io

    sample = text[:20000]
    delim = "\t" if sample.count("\t") > sample.count(",") else ","
    csv.field_size_limit(2**31 - 1)  # 巨大なセルでも止まらないように
    stats: dict = {}
    reader = csv_rows_repaired(io.StringIO(text), delim, stats)
    from openpyxl.utils import get_column_letter

    col.pos_layout = "csv" + delim  # 対処のために、行・列で位置を集める
    col.add_table(reader, lambda r, c: f"{r}行目 {get_column_letter(c + 1)}列", method="区切り文字の表")
    item.method += f"・表として読み取り（区切り「{'タブ' if delim == chr(9) else 'カンマ'}」）"
    return csv_quote_reason(stats)


BLOCK_TAGS = re.compile(
    r"</(?:p|div|li|tr|td|th|h[1-6]|br|table|section|article|w:p|a:p|text:p|text:h|si|row|c)\s*>|<br\s*/?>",
    re.I,
)
RE_TAG = re.compile(r"<[^>]{0,2000}>", re.S)
RE_SCRIPT = re.compile(r"<(script|style)\b.*?</\1\s*>", re.I | re.S)
RE_ATTR = re.compile(r'="([^"]{6,500})"')


def markup_to_text(src: str) -> str:
    """HTML/XML から本文の文字を取り出す（段落の区切りは改行にする）。"""
    s = RE_SCRIPT.sub(" ", src)
    s = BLOCK_TAGS.sub("\n", s)
    s = RE_TAG.sub("", s)
    return html.unescape(s)


# 文書の XML（Word 2003 の XML・Office・OpenDocument・XHTML）の印。1つの文が小さな要素（w:t など）に分かれるので、
# 要素ごとに区切る読み方は足さない。接頭辞だけでは見ず、文の部品の名前で見る（a:Phone のようなデータの XML を外さないため）。
# a: はデータの XML でもよく使う接頭辞なので（<a:r xmlns:a="urn:x"> の形）、部品の名前ではなく DrawingML の名前空間で見る
_DOCUMENT_XML = re.compile(
    r"<(?:w:(?:p|r|t)|text:(?:p|h|span))[\s>]|<html\b|urn:schemas-microsoft-com:office:word|"
    r"schemas\.openxmlformats\.org/drawingml/|www\.w3\.org/1999/xhtml",
    re.I,
)
# 葉の要素（中に要素を持たない）: <名前 属性>値</名前>
_XML_LEAF = re.compile(r"<([^\s<>/!?]{1,100})(?:\s[^<>]{0,2000})?>([^<>]{1,10000})</\1\s*>")


def is_document_xml(src: str) -> bool:
    # 先頭 64KB だけ見る（名前空間の宣言がその後ろにある文書はデータ扱いになり、項目名の行が余計に足されるだけ）
    return bool(_DOCUMENT_XML.search(src[:65536]))


def _unwrap_cdata(src: str) -> str:
    """CDATA の中身を文字として戻す（< > & は参照にして、後のタグの処理で壊さない）。

    正規表現の <!\\[CDATA\\[(.*?)\\]\\]> は、閉じていない開始が多いと開始ごとに末尾まで探して二乗の時間になるので、
    前から1回だけなめる。閉じの無い開始より後ろはそのまま残す。
    """
    out = []
    pos = 0
    while True:
        start = src.find("<![CDATA[", pos)
        if start < 0:
            break
        end = src.find("]]>", start + 9)
        if end < 0:
            break
        out.append(src[pos:start])
        out.append(html.escape(src[start + 9 : end], quote=False))
        pos = end + 3
    out.append(src[pos:])
    return "".join(out)


def data_xml_to_text(src: str) -> str:
    """データの XML（要素名が項目名の形。<電話番号>03-…</電話番号>）から本文を取り出す。

    タグをただ外すと、値どうしが区切りなくつながり（「山田太郎03-1234-5678…」）、項目名も手がかりの語として
    使えない。葉の要素は「項目名：値」の1行にし、ほかのタグは改行にする。CDATA の中身は文字として読む。
    値の途中に要素が入る形（<電話番号>090-<b>1234</b>…）は切れるので、呼ぶ側は今までの読み方（markup_to_text）と併せて使う。
    """
    s = _unwrap_cdata(src)
    s = RE_SCRIPT.sub(" ", s)

    def leaf(m: re.Match) -> str:
        name = m.group(1).rsplit(":", 1)[-1]  # 名前空間の接頭辞は外す
        value = m.group(2).strip()
        return f"\n{name}：{value}\n" if value else "\n"

    s = _XML_LEAF.sub(leaf, s)
    s = RE_TAG.sub("\n", s)
    return html.unescape(s)


def attribute_texts(src: str) -> list[str]:
    """属性値のうち個人情報を含みうるもの（mailto: や長い数字・日本語）を拾う。"""
    out = []
    for m in RE_ATTR.finditer(src):
        v = m.group(1)
        if "@" in v or re.search(r"[0-9]{7,}|[\u3040-\u30ff\u4e00-\u9fff]", v):
            out.append(html.unescape(v))
    return out


def handle_markup(ctx: ScanContext, blob: Blob, item: ItemResult, col: Collector, depth: int) -> None:
    src, enc = decode_text(blob.read_all())
    from ..sniff import KIND_LABELS

    item.method = f"タグを除いた本文と属性値（{enc}）"
    col.add_lines(markup_to_text(src), method="本文")
    if item.kind == KIND_LABELS["xml"] and not is_document_xml(src):
        # データの XML は、要素名を項目名にした読み方も足す（今までの読み方で拾った値は数え直さない）。
        # 今までの読み方は、値の途中に要素が入る文（DocBook・SVG の tspan など）のために残す
        item.method = f"タグを除いた本文と、要素名を項目名にした本文、属性値（{enc}）"
        col.add_lines(data_xml_to_text(src), method="本文", skip_seen=True)
    scan_embedded_base64(ctx, blob, item, src, depth)  # Word 2003 XML の w:binData など
    for v in attribute_texts(src):
        col.add_text(v, "属性値", method="属性値")


def rtf_to_text(src: bytes) -> str:
    """RTF から本文を取り出す。\\'xx は文書の文字コード（既定 cp932）、\\uN は Unicode として読む。"""
    s = src.decode("latin-1")
    m = re.search(r"\\ansicpg(\d+)", s)
    codepage = f"cp{m.group(1)}" if m else "cp932"
    try:
        "".encode(codepage)
    except LookupError:
        codepage = "cp932"
    out: list[str] = []
    pending = bytearray()
    i = 0
    n = len(s)
    skip_groups = ("\\fonttbl", "\\colortbl", "\\stylesheet", "\\info", "\\*", "\\pict", "\\themedata", "\\datastore")
    depth_skip: list[int] = []
    level = 0
    uc_skip = 1

    def flush() -> None:
        if pending:
            out.append(pending.decode(codepage, errors="replace"))
            pending.clear()

    while i < n:
        ch = s[i]
        if ch == "{":
            level += 1
            rest = s[i + 1 : i + 20]
            if any(rest.startswith(g) for g in skip_groups) and not rest.startswith("\\*\\shppict"):
                depth_skip.append(level)
            i += 1
            continue
        if ch == "}":
            if depth_skip and depth_skip[-1] == level:
                depth_skip.pop()
            level -= 1
            i += 1
            continue
        if depth_skip:
            i += 1
            continue
        if ch == "\\":
            if i + 1 < n and s[i + 1] == "'":
                try:
                    pending.append(int(s[i + 2 : i + 4], 16))
                except ValueError:
                    pass
                i += 4
                continue
            m2 = re.match(r"\\([a-zA-Z]+)(-?\d+)? ?", s[i:])
            if m2:
                word, arg = m2.group(1), m2.group(2)
                i += len(m2.group(0))
                if word == "u" and arg is not None:
                    flush()
                    code = int(arg)
                    out.append(chr(code + 65536 if code < 0 else code))
                    # 後続の代替文字を読み飛ばす
                    j = 0
                    while j < uc_skip and i < n:
                        if s[i] == "\\" and i + 1 < n and s[i + 1] == "'":
                            i += 4
                        else:
                            i += 1
                        j += 1
                elif word == "uc" and arg is not None:
                    uc_skip = int(arg)
                elif word in ("par", "line", "row", "cell", "sect", "page"):
                    flush()
                    out.append("\n")
                elif word == "tab":
                    flush()
                    out.append("\t")
                continue
            if i + 1 < n:
                flush()
                if s[i + 1] in "\\{}":
                    out.append(s[i + 1])
                i += 2
                continue
        if ch in "\r\n":
            i += 1
            continue
        flush()
        out.append(ch)
        i += 1
    flush()
    return "".join(out)


def handle_rtf(ctx: ScanContext, blob: Blob, item: ItemResult, col: Collector, depth: int) -> None:
    data = blob.read_all()
    text = rtf_to_text(data)
    item.method = "RTF の本文を復号"
    col.add_lines(text, method="本文")
    # 埋め込みオブジェクト（\objdata の16進）は生データとしても走査する
    for m in re.finditer(rb"\\objdata\s*([0-9a-fA-F\s]{200,})", data):
        try:
            raw = bytes.fromhex(m.group(1).decode("ascii"))
        except ValueError:
            continue
        idx = min(
            [p for p in (raw.find(b"\xd0\xcf\x11\xe0"), raw.find(b"PK\x03\x04"), raw.find(b"%PDF")) if p >= 0],
            default=-1,
        )
        if idx >= 0:
            ctx.scan_nested(f"{blob.display}!埋め込みオブジェクト{m.start()}", data=raw[idx:], depth=depth + 1)


def handle_eml(ctx: ScanContext, blob: Blob, item: ItemResult, col: Collector, depth: int) -> None:
    data = blob.read_all()
    item.method = "メールのヘッダー・本文・添付"
    try:
        signs = _scan_mail(ctx, email.message_from_bytes(data, policy=email.policy.default), blob.display, col, depth)
    except _MAIL_PARSE_ERRORS:
        # 壊れた見出しで新しい解析が落ちたら、見出しを細かく解かない旧い読み方で読み直す（それでも落ちれば理由にする）
        signs = _scan_mail(ctx, email.message_from_bytes(data, policy=email.policy.compat32), blob.display, col, depth)
    if signs:
        from ..engine import PartialScan

        raise PartialScan(
            f"メールが途中で切れているらしく（{'・'.join(signs)}）、読めた部分だけ検査した。"
            "切れた後ろの本文・添付は見ていないので、メールのソフトから保存し直すか、コピーし直して検査してください"
        )


def _mail_cut_signs(msg) -> list[str]:
    """メールが途中で切れた印（email の解析が残す誤りの印）を、人に見せる言葉で返す。

    添付の誤りの印は、復号（get_payload(decode=True)）の後に付くので、本文・添付を読んだ後に呼ぶ。
    転送メール（message/rfc822）の中は数えない（外は最後まで読めていて、外を取り直しても変わらないため）。
    base64 の「=」の欠けは、閉じの境界が揃った multipart の中なら切れ目ではなく書き手の癖なので数えない。
    途中で切れても印の残らない形（区切りの無い1部品のメールが4文字の区切りで終わる等）は見分けられない。
    """
    parts: list = []

    def walk(part) -> None:
        parts.append(part)
        if part.get_content_type() == "message/rfc822":
            return
        payload = part.get_payload()
        if isinstance(payload, list):
            for sub in payload:
                walk(sub)

    walk(msg)
    no_close = any(isinstance(d, email.errors.CloseBoundaryNotFoundDefect) for p in parts for d in p.defects)
    b64_counts = no_close or not msg.is_multipart()
    signs: list[str] = []
    for part in parts:
        for d in part.defects:
            if isinstance(d, email.errors.CloseBoundaryNotFoundDefect):
                sign = "部品の閉じの境界が無い"
            elif b64_counts and isinstance(
                d, (email.errors.InvalidBase64PaddingDefect, email.errors.InvalidBase64LengthDefect)
            ):
                sign = "本文か添付の base64 が途中で終わっている"
            else:
                continue
            if sign not in signs:
                signs.append(sign)
    return signs


# 値を検査しない見出し（配送・署名・作りの機械の値。数が多く、乱れた文字列が番号の誤検出の元になる）
_MAIL_HEADER_SKIP = (
    "received",
    "x-received",
    "dkim-",
    "arc-",
    "authentication-results",
    "received-spf",
    "x-google-",
    "x-gm-",
    "x-gmail-",
    "message-id",
    "references",
    "in-reply-to",
    "content-",
    "mime-version",
    "date",
    "x-mozilla-",
    "thread-",
    "x-ms-",
    "x-microsoft-",
    "x-forefront-",
    "x-exchange-",
    "list-",
    "x-spam",
    "x-virus",
    "x-mailer",
    "user-agent",
    "x-uidl",
    "x-account-key",
    "x-csa-",  # 送信者の業界団体の苦情の窓口（どのメールにも同じアドレス）
)
# メールの解析が壊れた見出し・部品で出す例外（中断・時間切れなどの検査の仕組みの例外は通す）
_MAIL_PARSE_ERRORS = (
    IndexError,
    ValueError,
    TypeError,
    AttributeError,
    KeyError,
    LookupError,
    AssertionError,
    RecursionError,  # 深く入れ子にした multipart
    email.errors.MessageError,
)
_MAIL_HEADER_FIRST = ("From", "To", "Cc", "Bcc", "Reply-To", "Subject", "Sender")


def _mail_header_names(msg) -> list[str]:
    """値を検査する見出しの名前（送り主・宛先・件名を先に、残りは機械の値の見出しを除いたすべて）。

    宛先は Delivered-To・X-Original-To・Return-Path・Resent-To などにも残り、mbox では
    名前の欄（Name: 等）を見出しとして書いたメモもありうるので、決まった7つだけには絞らない。
    """
    names = list(_MAIL_HEADER_FIRST)
    seen = {n.lower() for n in names}
    for key in msg.keys():
        low = key.lower()
        if low in seen or low.startswith(_MAIL_HEADER_SKIP):
            continue
        seen.add(low)
        names.append(key)
    return names


def _header_text(value) -> str:
    """見出しの値を文字にする（compat32 で読んだときの「=?ISO-2022-JP?B?…?=」も戻す）。"""
    import email.header

    text = str(value)
    if "=?" not in text:
        return text
    try:
        return str(email.header.make_header(email.header.decode_header(text)))
    except Exception:  # 戻せない符号化は、そのままの文字で検査する
        return text


def _scan_mail(ctx: ScanContext, msg, display: str, col: Collector, depth: int, label: str = "") -> list[str]:
    """1通のメールのヘッダー・本文・添付を検査し、途中で切れた印（_mail_cut_signs）を返す。

    label はメールの束の中の場所（「3通目（2026-12-09 10:00）」など）。1通だけのファイルなら空。
    """
    where = f"{label}の" if label else ""
    inner = f"{display}!{label}/" if label else f"{display}!"
    # 見出しは先に全部を文字にしてから足す（途中の見出しで解析が落ちて読み直すとき、前の見出しを二重に数えない）
    headers = [(key, _header_text(v)) for key in _mail_header_names(msg) for v in msg.get_all(key, []) or []]
    for key, text in headers:
        col.add_text(text, f"{where}ヘッダー {key}", method="ヘッダー")
    n_att = 0
    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        disp = part.get_content_disposition()
        filename = part.get_filename()
        try:
            payload = part.get_payload(decode=True) or b""
        except Exception as e:
            from ..models import ItemResult as _IR, Status as _St

            ctx.items.append(
                _IR(
                    path=f"{inner}{filename or ctype}",
                    kind="メールの部品",
                    status=_St.UNCHECKABLE,
                    reason=(
                        "メールの部品を復号できなかった（壊れている可能性）。メールのソフトで開けるなら、"
                        "添付を保存して検査してください。開けなければ元のメールを取り直してください"
                        f"（詳細: {type(e).__name__}: {e}）"
                    ),
                    depth=depth + 1,
                )
            )
            continue
        if disp == "attachment" or filename or not ctype.startswith("text/"):
            if ctype == "message/rfc822":
                sub = part.get_payload()
                payload = sub[0].as_bytes() if isinstance(sub, list) and sub else payload
            if not payload:
                continue
            n_att += 1
            name = filename or f"添付{n_att}"
            ctx.scan_nested(f"{inner}{name}", data=payload, depth=depth + 1, name_hint=name)
            continue
        charset = part.get_content_charset() or "utf-8"
        try:
            text = payload.decode(charset, errors="replace")
        except LookupError:
            text, _ = decode_text(payload)
        if ctype == "text/html":
            text = markup_to_text(text)
        col.add_lines(text, location_prefix=f"{where}本文 ", method="本文")
    return _mail_cut_signs(msg)


# mbox の区切りの行（「From 送り主 曜日 月 日 時刻 [時差] 年」。Thunderbird は送り主を「-」と書き、
# Google のデータの書き出しは年の前に「+0000」を書く）。本文の「From 」で分けないよう、時刻と年まで求める
RE_MBOX_FROM = re.compile(
    rb"From \S+ +(?:"
    rb"[A-Za-z]{3},? +[A-Za-z]{3} +\d{1,2} +\d{1,2}:\d\d(?::\d\d)? +(?:\S+ +)?\d{4}"  # Mon Dec  9 10:00:00 2026
    rb"|[A-Za-z]{3}, +\d{1,2} +[A-Za-z]{3} +\d{4} +\d{1,2}:\d\d(?::\d\d)?(?: +(?:[+-]\d{4}|[A-Z]{1,5}))?"  # Mon, 9 Dec 2026 10:00:00 +0900
    rb")(?: +remote from \S+)?\s*$"
)
# 1通がこれを超えたら読み流す（数 GB の置き場でも1通ずつメモリに載せるため）
MBOX_MESSAGE_MAX = 256 * 1024 * 1024
_MBOX_LINE_MAX = 4 * 1024 * 1024  # 1回に読む行の長さ（改行の無い巨大な行は分けて読む）


def _mail_when(msg) -> str:
    """メールの日時（Date の見出し）を、メールのソフトで探すための手がかりとして返す。

    件名・送り主は個人情報を含みうるので、場所の文字には使わない（値を持たないレポートへ漏らさない）。
    """
    import email.utils

    try:
        value = msg.get("Date")
        if not value:
            return ""
        t = email.utils.parsedate_to_datetime(str(value))
        if t.tzinfo is not None:
            t = t.astimezone()
        return t.strftime("%Y-%m-%d %H:%M")
    except Exception:  # 壊れた Date の見出しは、日時の無い場所にするだけ
        return ""


def _mail_label(number: int, head: bytes) -> str:
    """mbox の中の場所（「3通目（2026-12-09 10:00）」）。head はメールの頭（見出しを含む部分）。"""
    import email.parser

    try:
        when = _mail_when(email.parser.BytesHeaderParser(policy=email.policy.default).parsebytes(head))
    except Exception:
        when = ""
    return f"{number}通目（{when}）" if when else f"{number}通目"


def handle_mbox(ctx: ScanContext, blob: Blob, item: ItemResult, col: Collector, depth: int) -> None:
    """mbox（Thunderbird のメールの置き場・データの書き出しのメールの束）を1通ずつ検査する。

    eml として丸ごと解くと1通目しか読めない（1通目に添付があれば2通目から後ろは捨てられる）ので、
    「From 」の区切りの行（時刻と年まで合うもの）で分けながら少しずつ読む。本文の「>From 」は「From 」に戻す。
    1通だけのファイルは、eml と同じ場所の見せ方にする（「1通目の」を付けない）。
    見出しの壊れた1通・大きすぎる1通は、その1通だけを理由に書いて残りのメールを続ける。
    """
    n = 0
    skipped: list[str] = []  # 大きすぎて読み流したメールの場所
    broken: list[str] = []  # 解けなかったメールの場所（文字として読める部分だけ検査した）
    cut: list[tuple[int, str, list[str]]] = []  # 途中で切れた印のあるメール（何通目・場所・印）
    first: bytes | None = None  # 1通目は、2通目が来るか読み終えるまで持つ（1通だけかが分からないため）

    def note_cut(number: int, label: str, signs: list[str]) -> None:
        if signs:
            cut.append((number, label, signs))

    def scan(data: bytes, number: int, multi: bool) -> None:
        label = _mail_label(number, data[:65536]) if multi else ""
        try:
            msg = email.message_from_bytes(data, policy=email.policy.default)
            note_cut(number, label, _scan_mail(ctx, msg, blob.display, col, depth, label))
            return
        except _MAIL_PARSE_ERRORS:
            pass
        try:
            # 見出しの壊れた1通（新しい見出しの解析が IndexError などで落ちる）は、見出しを細かく解かない
            # 旧い読み方で読み直す（添付も開ける）。途中までの検出と重なっても、同じ場所の同じ値になる
            signs = _scan_mail(
                ctx, email.message_from_bytes(data, policy=email.policy.compat32), blob.display, col, depth, label
            )
            note_cut(number, label, signs)
            return
        except _MAIL_PARSE_ERRORS:
            if not multi:
                raise  # 1通だけなら eml と同じく、ファイルの理由にする
            # それでも解けない1通は、文字として読める部分を拾って続ける
            broken.append(label)
            text, _ = decode_text(data)
            col.add_lines(text, location_prefix=f"{label}の生の文 ", method="本文")

    def finish(lines: list[bytes]) -> None:
        nonlocal n, first
        n += 1
        data = b"".join(lines)
        if n == 1:
            first = data
            return
        if first is not None:
            scan(first, 1, True)
            first = None
        scan(data, n, True)

    lines: list[bytes] = []
    size = 0
    dropping = False
    started = False  # 区切りの行より前に中身があったか（先頭に区切りの無いファイル）
    top = True
    with blob.open() as f:
        while True:
            line = f.readline(_MBOX_LINE_MAX)
            if not line:
                break
            if top:
                line = line.removeprefix(b"\xef\xbb\xbf")
                top = False
            if line.startswith(b"From ") and RE_MBOX_FROM.match(line):
                if started:
                    if dropping:
                        n += 1  # 読み流した1通も数える
                    else:
                        finish(lines)
                lines, size, dropping, started = [], 0, False, True
                continue
            if not started and not line.strip():
                continue  # 最初の区切りの行より前の空の行はメールに数えない
            started = True
            if dropping:
                continue
            if line.startswith(b">") and line.lstrip(b">").startswith(b"From "):
                line = line[1:]  # mboxrd の書き方（本文の「From 」を「>From 」にして書く）を戻す
            size += len(line)
            if size > MBOX_MESSAGE_MAX:
                skipped.append(_mail_label(n + 1, b"".join(lines[:2000])))
                dropping, lines = True, []
                continue
            lines.append(line)
    if started:
        if dropping:
            n += 1
        else:
            finish(lines)
    if first is not None:
        scan(first, 1, n > 1)
    item.method = f"メールの束（mbox）のヘッダー・本文・添付（{n} 通）"
    if n > 1:
        item.notes.append(f"メールの束（mbox）の {n} 通を1通ずつ検査した")
    reasons = []
    if skipped:
        reasons.append(
            f"1通が {MBOX_MESSAGE_MAX // (1024 * 1024)}MB を超えたメール {len(skipped)} 通"
            f"（{_few(skipped)}）は読み流した。メールのソフトでそのメールの添付を保存して検査してください"
        )
    if broken:
        reasons.append(
            f"見出しの壊れたメール {len(broken)} 通（{_few(broken)}）は、メールとして解けず文字として読める部分だけ検査した。"
            "メールのソフトで開けるなら、そのメールを eml として保存して検査してください"
        )
    # ファイルの切れ目で切れうるのは最後の1通だけ。途中の1通の印は書き手の作りの癖のことが多いので、注記に留める
    middle = [(label, signs) for number, label, signs in cut if number != n]
    if middle:
        marks = dict.fromkeys(s for _, signs in middle for s in signs)  # 並びを保って重ねない
        item.notes.append(
            f"形の崩れたメール {len(middle)} 通（{_few([label for label, _ in middle])}）があった"
            f"（{'・'.join(marks)}）。送り手のソフトの癖のことが多く、読めた部分を検査した。"
            "メールのソフトで開いて本文や添付が欠けて見えたら、そのメールを eml として保存して検査してください"
        )
    last = [signs for number, _, signs in cut if number == n]
    if last:
        which = f"最後のメール（{_few([label for number, label, _ in cut if number == n])}）" if n > 1 else "メール"
        reasons.append(
            f"{which}が途中で切れているらしく（{'・'.join(last[0])}）、読めた部分だけ検査した。"
            "切れた後ろの本文・添付は見ていないので、メールのソフトから保存し直すか、コピーし直して検査してください"
        )
    if reasons:
        from ..engine import PartialScan

        raise PartialScan("。".join(reasons) + ("（ほかのメールは検査した）" if n > 1 else ""))


def _few(labels: list[str], limit: int = 5) -> str:
    """場所を5つまで並べ、残りは件数にする。"""
    shown = "・".join(labels[:limit])
    return shown + (f" ほか {len(labels) - limit} 通" if len(labels) > limit else "")


# 写真に人が書き込む文字の EXIF の項目（番号 → 明細の場所に出す名前）。カメラの機種・日時などの数は読まない
_EXIF_TEXT_TAGS = {
    0x010E: "説明",
    0x013B: "撮影者",
    0x8298: "著作権者",
    0x9C9B: "題名",
    0x9C9C: "コメント",
    0x9C9D: "作成者",
    0x9C9E: "キーワード",
    0x9C9F: "件名",
}
_EXIF_SUB_TEXT_TAGS = {0x9286: "ユーザーコメント", 0xA430: "カメラの持ち主"}  # Exif の下の段（0x8769）
_EXIF_XP_TAGS = {0x9C9B, 0x9C9C, 0x9C9D, 0x9C9E, 0x9C9F}  # Windows のプロパティ（UTF-16LE）
_EXIF_IFD = 0x8769
_GPS_IFD = 0x8825
GPS_NOTE = (
    f"{GPS_NOTE_MARK}。自宅などの場所が分かることがあるので、外へ出すときは"
    "位置情報を消す（JPEG・PNG・WebP・TIFF・HEIC・AVIF なら、ファイルの詳細の「対処する」→「写真の情報を消す」で消せる（個人情報の検出が無くても選べる）。"
    "それ以外の形式は、Windows ならファイルを右クリック →「プロパティ」→「詳細」→"
    "「プロパティや個人情報を削除」で消せる。個人情報の検出には数えていない）"
)
# 写真の情報を対処で消せる形式（PIL の format の名前。MPO は連写などの別の画像を後ろに持つ JPEG）
PHOTO_FORMATS = ("JPEG", "MPO", "PNG", "WEBP", "TIFF")
PHOTO_SHEET = "写真の情報"  # 対処の位置の「シート」の名前
_EXIF_SCAN_HEAD = 4 * 1024 * 1024  # HEIC の中の EXIF を探す範囲（先頭から）


def _readable_chars(text: str) -> int:
    """英数字・記号・かな・漢字の数（UTF-16 のバイト順を取り違えると、ほとんどがほかの文字になる）。"""
    return sum(1 for c in text if " " <= c <= "~" or "　" <= c <= "ヿ" or "一" <= c <= "鿿")


def _decode_strict(raw: bytes) -> str | None:
    """文字コードの印の無いバイト列を、UTF-8 → Shift_JIS の順に誤りなく読めたほうで読む。どちらでも読めなければ None。"""
    for enc in ("utf-8", "cp932"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return None


def _decode_bytes(raw: bytes) -> str:
    text = _decode_strict(raw)
    return text if text is not None else raw.decode("utf-8", "replace")


def _exif_text(tag: int, value, little_endian: bool = True) -> str:
    """EXIF の文字の値を str にする（XP の UTF-16LE・ユーザーコメントの文字コードの印に合わせる）。"""
    if isinstance(value, tuple) and all(isinstance(v, int) for v in value):
        value = bytes(v & 0xFF for v in value)
    if isinstance(value, str):
        # PIL は ASCII の型の値を latin-1 で読む。日本語の道具は UTF-8・Shift_JIS で書くので、読み直す
        if any(c >= "\x80" for c in value) and all(c <= "\xff" for c in value):
            value = _decode_strict(value.encode("latin-1")) or value  # 読み直せなければ本物の latin-1（Café など）
        return value.replace("\x00", " ").strip()
    if not isinstance(value, (bytes, bytearray)):
        return ""
    value = bytes(value)
    if tag in _EXIF_XP_TAGS:
        return value.decode("utf-16-le", "replace").replace("\x00", " ").strip()
    if tag == 0x9286:  # 先頭8バイトが文字コードの印
        code, body = value[:8], value[8:]
        if code == b"UNICODE\x00":
            # 決まりでは TIFF のバイト順だが、書く道具によって逆のことが多い。両方で読んで、読める字の多いほうを採る
            first = "utf-16-le" if little_endian else "utf-16-be"
            second = "utf-16-be" if little_endian else "utf-16-le"
            text = max((body.decode(first, "replace"), body.decode(second, "replace")), key=_readable_chars)
        elif code.startswith(b"JIS"):
            text = body.decode("shift_jis", "replace")
        else:  # ASCII・印なし（多くは UTF-8、日本語の古い道具は Shift_JIS で書く）
            text = _decode_bytes(body)
        return text.replace("\x00", " ").strip()
    return _decode_bytes(value).replace("\x00", " ").strip()


def scan_exif(exif, item: ItemResult, col: Collector) -> int:
    """写真の EXIF のうち人が書き込む文字（撮影者・著作権者・説明・コメントなど）を検査し、GPS の位置があれば補足に書く。

    exif は PIL の Image.Exif。撮影場所（GPS）は、ほとんどの携帯電話の写真に入っているので検出には数えず、
    補足に残すだけにする（数えると写真のフォルダが全部「要確認」になる）。座標そのものは明細・補足に載せない。
    返り値は検査した文字の項目の数。
    """
    if not exif:
        return 0
    little = getattr(exif, "endian", "<") == "<"
    fields = [(tag, label, exif.get(tag)) for tag, label in _EXIF_TEXT_TAGS.items()]
    try:
        sub = exif.get_ifd(_EXIF_IFD)
    except Exception:  # 壊れた下の段は読まない（画像の検査は続ける）
        sub = {}
    fields += [(tag, label, sub.get(tag)) for tag, label in _EXIF_SUB_TEXT_TAGS.items()]
    read = 0
    for tag, label, value in fields:
        if value is None:
            continue
        text = _exif_text(tag, value, little)
        if text:
            read += 1
            col.add_text(text[:10000], f"EXIF {label}", method="EXIF")
    if read:
        item.notes.append(f"写真の情報（EXIF）の文字 {read} 項目（撮影者・説明など）も検査した")
    try:
        gps = exif.get_ifd(_GPS_IFD)
    except Exception:
        gps = {}
    if gps and gps.get(2) and gps.get(4):  # 2 = 緯度・4 = 経度
        item.notes.append(GPS_NOTE)
    return read


_NS_DC = "http://purl.org/dc/elements/1.1/"
_NS_PS = "http://ns.adobe.com/photoshop/1.0/"
_NS_IPTC_CORE = "http://iptc.org/std/Iptc4xmpCore/1.0/xmlns/"
_NS_MWG_RS = "http://www.metadataworkinggroup.com/schemas/regions/"
# 写真に人が書き込む文字の XMP の項目（（名前空間, 名前）→ 明細の場所に出す名前）。日時・機種・場所の名前は読まない
_XMP_TEXT_FIELDS = {
    (_NS_DC, "creator"): "作成者",
    (_NS_DC, "rights"): "著作権",
    (_NS_DC, "description"): "説明",
    (_NS_DC, "title"): "題名",
    (_NS_DC, "subject"): "キーワード",
    (_NS_DC, "contributor"): "協力者",
    (_NS_DC, "publisher"): "発行者",
    (_NS_PS, "AuthorsPosition"): "作成者の役職",
    (_NS_PS, "CaptionWriter"): "説明の作成者",
    (_NS_PS, "Credit"): "クレジット",
    (_NS_PS, "Headline"): "見出し",
    ("http://ns.adobe.com/xap/1.0/rights/", "Owner"): "権利者",
    ("http://ns.adobe.com/xap/1.0/rights/", "UsageTerms"): "利用条件",  # 連絡先を書く運用がある
    ("http://ns.adobe.com/exif/1.0/", "UserComment"): "ユーザーコメント",
    ("http://ns.adobe.com/tiff/1.0/", "Artist"): "撮影者",
    ("http://ns.adobe.com/tiff/1.0/", "ImageDescription"): "説明",
    ("http://ns.adobe.com/tiff/1.0/", "Copyright"): "著作権者",
    ("http://ns.adobe.com/exif/1.0/aux/", "OwnerName"): "カメラの持ち主",
    ("http://cipa.jp/exif/1.0/", "CameraOwnerName"): "カメラの持ち主",
    ("http://iptc.org/std/Iptc4xmpExt/2008-02-29/", "PersonInImage"): "写っている人",
    ("http://ns.microsoft.com/photo/1.2/t/Region#", "PersonDisplayName"): "写っている人",  # Windows のフォトの顔の名前
    (_NS_MWG_RS, "Name"): "写っている人",  # Lightroom・Picasa の顔の名前（Type が Face 以外の領域は除く）
}
# 写っている人（顔のタグ）の値は姓名だけで書かれるので、「氏名」の列の値として検査する。
# 作成者・撮影者・著作権は会社名・写真の配信元の名前が多く、氏名の列とみなすと会社名まで名前になるので、そのまま検査する
_XMP_PERSON_LABEL = "写っている人"
# 顔のタグに道具が書く名前でない定型（「Unknown」「Person 1」「人物1」）。これと、文のような長い値は氏名の列とみなさない
_XMP_PERSON_PLACEHOLDER = re.compile(r"(?i)(?:unknown|person|face|人物|不明|匿名|未登録)\s*[0-9]*")
_XMP_PERSON_MAX = 10  # 日本語の姓名は長くても10字ほど（英字だけの名前は _XMP_PERSON_MAX_ASCII まで）
_XMP_PERSON_MAX_ASCII = 30
# 作成者の連絡先（IPTC の CreatorContactInfo）。中の項目は「項目名：値」の行にして、住所・電話の手がかりの語にする
_XMP_CONTACT = (_NS_IPTC_CORE, "CreatorContactInfo")
_XMP_CONTACT_LABELS = {
    "CiAdrExtadr": "住所",
    "CiAdrCity": "市区町村",
    "CiAdrRegion": "都道府県",
    "CiAdrPcode": "郵便番号",
    "CiAdrCtry": "国",
    "CiTelWork": "電話",
    "CiEmailWork": "メール",
    "CiUrlWork": "URL",
}
_XMP_MAX = 4 * 1024 * 1024  # 読む XMP の塊の大きさの上限（普通は数 KB〜数十 KB）
# JPEG の Extended XMP の区切りの印と、組み直す GUID の数・全体の長さの合計の上限（_jpeg_extended_xmp）
_XMP_EXT_SIG = b"http://ns.adobe.com/xmp/extension/\x00"
_XMP_EXT_MAX_GUIDS = 16
_XMP_EXT_BUDGET = 4 * _XMP_MAX
_XMP_EXT_MAX_RUNS = 64  # 欠けた塊から読む、続いた部分の数の上限（全部の GUID で）
# 欠けた塊の読める部分を包む頭。部分の中の項目の接頭辞（宣言は塊の頭にあって欠けることがある）を、決まった名前空間で読む。
# 宣言は一番外に置き、内側に詰め物の入れ子を重ねる。部分の頭には開きの無い閉じ札（</rdf:li></rdf:Seq>…）が並び、
# lxml の recover は名前の合わない閉じ札でも開いている要素を1つ閉じるので、詰め物が無いと包みが閉じて後ろを捨てる
_XMP_FRAGMENT_DEPTH = 64
_XMP_FRAGMENT_HEAD = (
    b'<x:xmpmeta xmlns:x="adobe:ns:meta/" xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"'
    b' xmlns:dc="http://purl.org/dc/elements/1.1/"'
    b' xmlns:photoshop="http://ns.adobe.com/photoshop/1.0/"'
    b' xmlns:xmpRights="http://ns.adobe.com/xap/1.0/rights/"'
    b' xmlns:exif="http://ns.adobe.com/exif/1.0/"'
    b' xmlns:tiff="http://ns.adobe.com/tiff/1.0/"'
    b' xmlns:aux="http://ns.adobe.com/exif/1.0/aux/"'
    b' xmlns:exifEX="http://cipa.jp/exif/1.0/"'
    b' xmlns:Iptc4xmpCore="http://iptc.org/std/Iptc4xmpCore/1.0/xmlns/"'
    b' xmlns:Iptc4xmpExt="http://iptc.org/std/Iptc4xmpExt/2008-02-29/"'
    b' xmlns:MPReg="http://ns.microsoft.com/photo/1.2/t/Region#"'
    b' xmlns:mwg-rs="http://www.metadataworkinggroup.com/schemas/regions/"><rdf:RDF>'
    + b"<rdf:Description>" * _XMP_FRAGMENT_DEPTH
)
_XMP_FRAGMENT_TAIL = b"</rdf:Description>" * _XMP_FRAGMENT_DEPTH + b"</rdf:RDF></x:xmpmeta>"
# XMP の塊を探す文字コード（XMP の決まりが認めるもの。ほとんどは UTF-8）
_XMP_ENCODINGS = ("utf-8", "utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be")


def _xmp_packets(data: bytes, limit: int = 4):
    """バイト列の中の XMP の塊（<x:xmpmeta …</x:xmpmeta>）を探して、前から最大 limit 個返す。

    JPEG（APP1）・PNG（iTXt）・TIFF（700 番）・HEIC・WebP のどれも、塊は文字のまま入っているので、
    入れ物の作りをたどらずに印で探す。XMP の決まりが認める UTF-16・UTF-32（両方のバイト順）で書いた塊も、
    その書き方の印で探し、UTF-8 に直して返す（xmp_fields は宣言の無い塊を UTF-8 として読むため）。
    UTF-16LE の文は1バイトずらすと UTF-16BE の印にも当たる（UTF-32 も同じ）。ずれた読みでは ASCII は同じに
    読めるが、かな・漢字の並びの直前の ASCII（「>」・「"」など）を食ってしまう。重なって当たった候補は
    _xmp_candidate_key の順（xpacket の BOM が読めるもの → XML の誤りの少ないもの → 読めない文字の少ないもの）で採る。
    大きすぎる塊は飛ばして、その後ろの塊を探し続ける。
    UTF-16・UTF-32 の印は 0x00 を含むので、0 の続くデータ（黒の多い非圧縮の画像）では探すのが遅くなる
    （64MB で約 0.7 秒。UTF-8 だけのときは約 0.02 秒）。
    """
    candidates = []
    for order, enc in enumerate(_XMP_ENCODINGS):
        head, tail = "<x:xmpmeta".encode(enc), "</x:xmpmeta>".encode(enc)
        count = 0
        pos = 0
        while count < limit:
            start = data.find(head, pos)
            if start < 0:
                break
            end = data.find(tail, start)
            if end < 0:
                break
            end += len(tail)
            if end - start <= _XMP_MAX:
                candidates.append((order, enc, start, end))
                count += 1
            pos = end
    keyed = []
    for i, (order, enc, start, end) in enumerate(candidates):
        overlapped = any(j != i and not (end <= s or e <= start) for j, (_, _, s, e) in enumerate(candidates))
        key = _xmp_candidate_key(data, enc, start, end) if overlapped else (0, 0, 0)
        keyed.append((key, order, enc, start, end))
    taken = []
    for key, order, enc, start, end in sorted(keyed):
        if all(end <= s or e <= start for s, e, _ in taken):
            raw = bytes(data[start:end])
            if enc != "utf-8":
                raw = raw.decode(enc, "replace").encode("utf-8", "replace")
            taken.append((start, end, raw))
    taken.sort(key=lambda t: t[0])
    return [raw for _, _, raw in taken[:limit]]


_XMP_LOOKBACK = 512  # xpacket の頭（BOM）を探す、塊の前の範囲（バイト。4 の倍数）
_XPACKET_BOM = re.compile(r"begin\s*=\s*['\"]\ufeff")  # xpacket の頭の BOM（二重引用符・単引用符のどちらも）


def _xmp_candidate_key(data: bytes, enc: str, start: int, end: int) -> tuple[int, int, int]:
    """重なって当たった XMP の塊の候補の順（小さいほど本物らしい）。

    1. 塊の前の xpacket の頭の BOM（begin="\\ufeff"。ExifTool は単引用符で書く）がその文字コードで読めない
       （ずれた読みでは別の字に崩れる）。XMP の決まりでは UTF-16・UTF-32 の塊には BOM が要る。BOM の無い包み・
       包みの無い塊で、値の中の ASCII の字のすぐ後ろに日本語が続く（Mr.山田）ものは、2・3 でも見分けられないことがある
    2. XML として読んだときの誤りの数（ずれた読みは日本語の直前の「>」「"」を食い、XML が崩れる）
    3. 読めない文字（_readable_chars の外）の数
    """
    unit = len(" ".encode(enc))
    back = min(start, _XMP_LOOKBACK) // unit * unit
    before = bytes(data[start - back : start]).decode(enc, "replace")
    bom = 0 if _XPACKET_BOM.search(before) else 1
    text = bytes(data[start:end]).decode(enc, "replace")
    from lxml import etree

    parser = etree.XMLParser(resolve_entities=False, no_network=True, huge_tree=False, recover=True)
    try:
        etree.fromstring(text.encode("utf-8", "replace"), parser)
        errors = len(parser.error_log)
    except (etree.XMLSyntaxError, ValueError):
        errors = len(text)
    bad = len(text) - _readable_chars(text.replace("\n", " ").replace("\r", " ").replace("\t", " "))
    return bom, errors, bad


def _jpeg_extended_xmp(data: bytes) -> tuple[bytes, list[bytes]]:
    """JPEG の Extended XMP（64KB を超えて APP1 の区切りに分けた XMP）を組み直す。

    区切りは「http://ns.adobe.com/xmp/extension/\\0」＋GUID（32 文字）＋全体の長さ（4 バイト）＋位置（4 バイト）＋中身。
    区切りの頭が塊の途中に混じるので、そのまま印で探すと XML が壊れる。区切りを GUID ごとに位置へ並べて組み直し、
    元のバイト列からは区切りを空白で埋めた写しを返す（印で探す側が壊れた塊を拾わないため）。
    返り値は（区切りを埋めたバイト列, 組み直した塊の並び）。JPEG でない・区切りが無いときは（data, []）。
    全体の長さが _XMP_MAX を超えるものは読まない。GUID は _XMP_EXT_MAX_GUIDS 個まで、全体の長さの合計が
    _XMP_EXT_BUDGET に収まる分だけ読む。
    区切りの並びは最初の画像のデータ（SOS）か終わり（EOI）の印までたどり、その後ろ（決まりに反して画像のデータの
    後ろに置いた続き・複数の画像を持つ MPO の2枚目）は区切りの印を探して読む（圧縮したデータの中の 0xFF には
    0x00 などが続くので、そこで 0xFFE1 に当たるのは区切りの頭だけ。EOI の後ろの任意のデータで誤って当たっても、
    35 バイトの印と長さが合う所だけを読む）。
    一部の区切りが欠けた塊は、続いた部分ごとに読む（_xmp_fragments）。
    """
    if not data.startswith(b"\xff\xd8") or _XMP_EXT_SIG not in data:
        return data, []
    parts: dict[bytes, tuple[int, list[tuple[int, bytes]]]] = {}
    spans = []
    used = 0

    def take(start: int, end: int) -> None:
        # APP1 の区切り data[start:end] が Extended XMP なら、GUID ごとに中身を集め、埋める範囲に加える
        nonlocal used
        seg = data[start + 4 : end]
        if not seg.startswith(_XMP_EXT_SIG):
            return
        body = seg[len(_XMP_EXT_SIG) :]
        if len(body) > 40:
            guid = bytes(body[:32])
            total = int.from_bytes(body[32:36], "big")
            offset = int.from_bytes(body[36:40], "big")
            if guid not in parts and (
                0 < total <= _XMP_MAX and len(parts) < _XMP_EXT_MAX_GUIDS and used + total <= _XMP_EXT_BUDGET
            ):
                parts[guid] = (total, [])
                used += total
            if guid in parts:
                parts[guid][1].append((offset, bytes(body[40:])))
        spans.append((start, end))

    pos = 2
    while pos + 4 <= len(data):
        if data[pos] != 0xFF:
            break
        marker = data[pos + 1]
        if marker == 0xFF:  # 詰め物の 0xFF
            pos += 1
            continue
        if marker in (0x01, 0xD8) or 0xD0 <= marker <= 0xD7:  # 長さを持たない印
            pos += 2
            continue
        if marker in (0xD9, 0xDA):
            break
        end = pos + 2 + int.from_bytes(data[pos + 2 : pos + 4], "big")
        if end > len(data):
            break
        if marker == 0xE1:
            take(pos, end)
        pos = end
    # たどれた所より後ろは、区切りの印（0xFFE1・長さ・Extended XMP の印）を探して読む
    sig = len(_XMP_EXT_SIG)
    at = data.find(_XMP_EXT_SIG, pos)
    while at >= 0:
        start, nxt = at - 4, at + 1
        if start >= pos and data[start : start + 2] == b"\xff\xe1":
            end = start + 2 + int.from_bytes(data[start + 2 : at], "big")
            if at + sig <= end <= len(data):
                take(start, end)
                nxt = end
        at = data.find(_XMP_EXT_SIG, nxt)
    if not spans:
        return data, []
    packets = []
    runs_left = _XMP_EXT_MAX_RUNS
    for total, chunks in parts.values():
        pieces, runs = _xmp_fragments(total, chunks, runs_left)
        runs_left -= runs
        packets += pieces
    cleaned = bytearray(data)
    for start, end in spans:
        cleaned[start:end] = b" " * (end - start)
    return bytes(cleaned), packets


def _xmp_fragments(total: int, chunks: list[tuple[int, bytes]], runs_left: int) -> tuple[list[bytes], int]:
    """Extended XMP の1つの GUID の区切りを位置へ並べる。返り値は（塊の並び, 使った部分の数）。

    全体がそろえばその塊を1つ返す。欠けた所があれば、欠けた所を空白で埋めた全体（頭と終わりの印が残っていれば、
    閉じ札が本物の開き札と対応するので、これがいちばんよく読める）に加えて、続いた部分ごとに _XMP_FRAGMENT_HEAD・
    _XMP_FRAGMENT_TAIL で包んだものを返す（塊の頭の名前空間の宣言・印が欠けても、項目の要素を読めるように）。
    部分は UTF-8 として読めないバイト（境目で切れた字など）を捨て、包んで _XMP_MAX に収まる長さまでにする。
    部分は runs_left 個まで。位置が全体の長さをはみ出す区切りは捨てる。
    """
    buf = bytearray(b" " * total)
    covered = []
    for offset, chunk in chunks:
        if chunk and offset + len(chunk) <= total:
            buf[offset : offset + len(chunk)] = chunk
            covered.append((offset, offset + len(chunk)))
    runs: list[list[int]] = []
    for start, end in sorted(covered):
        if runs and start <= runs[-1][1]:
            runs[-1][1] = max(runs[-1][1], end)
        else:
            runs.append([start, end])
    if runs == [[0, total]]:
        return [bytes(buf)], 0
    if not runs:
        return [], 0
    pieces = [bytes(buf)]
    room = _XMP_MAX - len(_XMP_FRAGMENT_HEAD) - len(_XMP_FRAGMENT_TAIL)
    for start, end in runs[: max(runs_left, 0)]:
        # 先に切ってから読み直す（読み直してから切ると字の途中で切れ、残った半端なバイトで部分全体が読めなくなる）
        text = bytes(buf[start:end])[:room].decode("utf-8", "ignore").encode("utf-8")
        pieces.append(_XMP_FRAGMENT_HEAD + text + _XMP_FRAGMENT_TAIL)
    return pieces, len(pieces) - 1


def _xmp_value(el) -> str:
    """XMP の項目の値（属性の値・rdf:Alt／Seq／Bag の中の rdf:li を含む）を1つの文字列にする。"""
    return " ".join(t.strip() for t in el.itertext() if t and t.strip())


def _xmp_contact_text(el) -> str:
    """作成者の連絡先の中の項目を「項目名：値」の行にする（中の項目は属性で書く道具と要素で書く道具がある）。"""
    lines = []
    for node in el.iter():
        for name, value in node.attrib.items():
            label = _XMP_CONTACT_LABELS.get(name.rsplit("}", 1)[-1])
            if label and value.strip():
                lines.append(f"{label}：{value.strip()}")
        if node is el or not isinstance(node.tag, str):
            continue
        label = _XMP_CONTACT_LABELS.get(node.tag.rsplit("}", 1)[-1])
        value = _xmp_value(node)
        if label and value:
            lines.append(f"{label}：{value}")
    return "\n".join(lines)


def _is_non_face_region(desc) -> bool:
    """mwg-rs の領域（rdf:Description）が人の顔でないか（Type が Face 以外。Pet・Focus・BarCode）。

    Type は属性で書く形と要素で書く形がある。Type の無い領域は人の顔とみなす。
    """
    if desc is None:
        return False
    kind = desc.get(f"{{{_NS_MWG_RS}}}Type")
    if kind is None:
        child = desc.find(f"{{{_NS_MWG_RS}}}Type")
        kind = child.text if child is not None else None
    kind = (kind or "").strip()
    return bool(kind) and kind.lower() != "face"


def _person_name_like(value: str) -> bool:
    """写っている人の値を「氏名」の列の値として検査してよいか（名前でない定型・文のような長い値は除く）。"""
    return (
        len(value) <= (_XMP_PERSON_MAX_ASCII if value.isascii() else _XMP_PERSON_MAX)
        and not any(c in value for c in "。、.!?！？")
        and not _XMP_PERSON_PLACEHOLDER.fullmatch(value.strip())
    )


def xmp_fields(packet: bytes) -> list[tuple[str, str]]:
    """XMP の塊から、人が書き込む文字の項目を（場所の名前, 値）の並びで返す。読めなければ空。

    実体の展開・外の参照はしない（写真に埋め込まれた XML は信用しない）。項目は要素で書く形
    （<dc:creator><rdf:Seq><rdf:li>…）と、rdf:Description の属性で書く形（photoshop:Credit="…"）の両方を読む。
    """
    from lxml import etree

    parser = etree.XMLParser(resolve_entities=False, no_network=True, huge_tree=False, recover=True)
    try:
        root = etree.fromstring(packet, parser)
    except (etree.XMLSyntaxError, ValueError):
        return []
    if root is None:
        return []
    out = []

    def add(label: str, value: str) -> None:
        # 同じ値を属性と要素の両方に書く道具がある。同じ（場所, 値）は1つにする
        if value and (label, value) not in out:
            out.append((label, value))

    for el in root.iter():
        if not isinstance(el.tag, str):  # コメント・処理命令
            continue
        for name, value in el.attrib.items():
            ns, _, local = name[1:].partition("}") if name.startswith("{") else ("", "", name)
            label = _XMP_TEXT_FIELDS.get((ns, local))
            if label and not (ns == _NS_MWG_RS and _is_non_face_region(el)):
                add(label, value.strip())
        ns, _, local = el.tag[1:].partition("}") if el.tag.startswith("{") else ("", "", el.tag)
        if (ns, local) == _XMP_CONTACT:
            add("作成者の連絡先", _xmp_contact_text(el))
            continue
        label = _XMP_TEXT_FIELDS.get((ns, local))
        if label and not (ns == _NS_MWG_RS and _is_non_face_region(el.getparent())):
            add(label, _xmp_value(el))
    return out


def scan_xmp(data: bytes, item: ItemResult, col: Collector, extra=None) -> int:
    """写真の XMP（Adobe などの道具・Windows のフォトが書く写真の情報）のうち人が書き込む文字を検査する。

    extra は PIL が画像の情報として解いて返した XMP（PNG の圧縮した iTXt などはバイト列のままでは探せない）。
    EXIF と同じ値を両方に書く道具が多いので、EXIF で数えた値は数え直さない（skip_seen）。
    写っている人（顔のタグ）は「氏名」の列の値として検査する（姓名だけで書かれるため）。
    JPEG の Extended XMP（64KB を超えて分けたもの）は組み直して読む（_jpeg_extended_xmp）。
    返り値は検査した文字の項目の数。
    """
    data, extended = _jpeg_extended_xmp(data)
    packets = _xmp_packets(data)
    for packet in extended:
        packets += [p for p in _xmp_packets(packet) if p not in packets]
    if extra:
        if isinstance(extra, str):
            extra = extra.encode("utf-8", "replace")
        packets += [p for p in _xmp_packets(bytes(extra)) if p not in packets]
    fields = []
    for packet in packets:
        fields += [f for f in xmp_fields(packet) if f not in fields]
    for label, text in fields:
        header = "氏名" if label == _XMP_PERSON_LABEL and _person_name_like(text) else None
        col.add_text(text[:10000], f"XMP {label}", header=header, method="XMP", skip_seen=True)
    if fields:
        labels = "・".join(dict.fromkeys(label for label, _ in fields))
        item.notes.append(f"写真の情報（XMP）の文字 {len(fields)} 項目（{labels}）も検査した")
    return len(fields)


def _pil_xmp(im):
    """PIL が開いた画像の情報に入っている XMP（無ければ None）。版によって鍵の名前が違う。"""
    info = getattr(im, "info", None) or {}
    return info.get("xmp") or info.get("XML:com.adobe.xmp")


def _metadata_label(exif_fields: int, xmp_count: int) -> str:
    """小さな画像の検査の方法の頭に付ける「写真の情報（EXIF・XMP）」の名前。"""
    kinds = [name for name, n in (("EXIF", exif_fields), ("XMP", xmp_count)) if n]
    return f"写真の情報（{'・'.join(kinds)}）"


def exif_from_raw(data: bytes):
    """PIL で開けない画像（HEIC・AVIF）の中の EXIF の塊を探して読む。見つからない・読めなければ None。

    HEIF は EXIF を「Exif\\0\\0」に続く TIFF の形で持つ。箱の作りを全部たどらず、その印を先頭 4MB から探す
    （後ろに置く書き手・印を付けない書き手のものは見つけられない）。
    """
    from PIL import Image

    head = bytes(data[:_EXIF_SCAN_HEAD])
    for mark in (b"Exif\x00\x00MM\x00*", b"Exif\x00\x00II*\x00"):
        pos = head.find(mark)
        if pos < 0:
            continue
        exif = Image.Exif()
        try:
            exif.load(head[pos : pos + 1024 * 1024])
        except Exception:
            return None
        return exif
    return None


# 画像が開けない・途中で切れているときの次の手（PDF の「別名で保存した写しを検査」と同じ形）
IMAGE_BROKEN_HELP = (
    "画像を表示できるソフトで開けるなら、PNG か JPEG で別名で保存した写しを検査してください。"
    "開けなければ元のファイルを取り直してください"
)
# このツールでは開けない暗号化（鍵と証明書・暗号化メール）の次の手
ENCRYPTED_DATA_HINT = (
    "作ったアプリ（証明書の管理・メールのソフト）で開いて中身を確かめるか、要らなければ削除・移動してください"
)


_TEXT_HINT_PX = 640  # 判定は灰色で、長い辺をこの画素まで縮めてから行う（12MP の JPEG で約 65ms）


def text_hint(data: bytes) -> float | None:
    """画像に文字がありそうな度合い（0〜1・大きいほど文字が多そう）を、OCR を使わずに軽く見積もる。

    くっきりした縁の画素の割合に、背景（最も多い明るさの近く）が占める割合の強さを掛ける。
    文書・画面の写しは白地に細い線が多く、写真はなだらかで背景が一色でないので小さくなる。
    要目視の画像を見る順に使うだけで、要目視から外すことはしない。開けない・計れないときは None。
    """
    import io

    from PIL import Image, ImageFilter

    try:
        with Image.open(io.BytesIO(data)) as im:
            im.draft("L", (_TEXT_HINT_PX, _TEXT_HINT_PX))  # JPEG は縮めて読む（それ以外の形式では何もしない）
            g = im.convert("L")  # 複数のページ・コマを持つ画像は最初の1枚で見る
        g.thumbnail((_TEXT_HINT_PX, _TEXT_HINT_PX))
        w, h = g.size
        if w < 3 or h < 3:
            return None
        # 縁の検出は画像の外周を縁と数えるので、外周の1画素を除く
        edges = g.filter(ImageFilter.FIND_EDGES).crop((1, 1, w - 1, h - 1))
        strong = sum(edges.histogram()[96:]) / ((w - 2) * (h - 2))
        hist = g.histogram()
        peak = max(range(256), key=hist.__getitem__)
        background = sum(hist[max(0, peak - 12) : peak + 13]) / (w * h)
        return round(strong * max(0.0, (background - 0.4) / 0.6), 4)
    except Exception:  # 度合いは並べ替えの手がかりにすぎないので、計れなければ付けない
        return None


def text_hint_label(hint: float | None) -> str:
    """理由の文に添える「文字のありそうな度合い」の一言。計れなかったときは空。"""
    if hint is None:
        return ""
    from ..models import TEXT_HINT_HIGH, TEXT_HINT_MID

    level = "高" if hint >= TEXT_HINT_HIGH else "中" if hint >= TEXT_HINT_MID else "低"
    return f"（文字のありそうな度合い: {level}）"


def _ocr_skipped(item: ItemResult, data: bytes, reason: str) -> Uncheckable:
    """OCR を使わずに要目視にするときの例外を作る。見る順の手がかりに、文字のありそうな度合いを付ける。"""
    item.text_hint = text_hint(data)
    return Uncheckable(reason + text_hint_label(item.text_hint))


def handle_image(ctx: ScanContext, blob: Blob, item: ItemResult, col: Collector, depth: int) -> None:
    from PIL import Image

    data = blob.read_all()
    import io

    from .. import ocr

    if ocr.is_jpeg_xr(data):
        _handle_jpeg_xr(ctx, data, item, col)
        return
    try:
        with Image.open(io.BytesIO(data)) as im:
            w, h = im.size
            frames = getattr(im, "n_frames", 1)
            try:
                exif = im.getexif()
            except Exception:  # 壊れた EXIF は読まない（画像の文字の検査は続ける）
                exif = None
            pil_xmp = _pil_xmp(im)
            photo = im.format in PHOTO_FORMATS
    except Exception as e:
        raise Uncheckable(f"画像を開けなかった（壊れているか未対応の形式）。{IMAGE_BROKEN_HELP}（詳細: {e}）")
    if photo:
        # 対処（remedy_photo）で写真の情報を消せるよう、EXIF・XMP の検出の位置を集める（画像の中の文字の OCR は集めない）
        col.pos_layout = "photo"
        col.pos_sheet = PHOTO_SHEET
        col.cell_pos = (1, 0)
    exif_fields = scan_exif(exif, item, col)  # 写真の情報は、OCR を使わない・小さな画像でも読む
    if photo:
        col.cell_pos = (2, 0)
    xmp_count = scan_xmp(data, item, col, pil_xmp)
    col.cell_pos = None
    if max(w, h) < ctx.options.min_image_px:
        item.method = f"{w}×{h}px の小さな画像（文字を読み取れる大きさでないため検査不要）"
        if exif_fields or xmp_count:
            item.method = (
                f"{_metadata_label(exif_fields, xmp_count)}・{w}×{h}px の小さな画像"
                "（画像の中の文字は読み取れる大きさでないため検査不要）"
            )
        return
    if not ctx.options.ocr:
        raise _ocr_skipped(
            item, data, f"OCR を無効にして実行したため画像の中の文字を検査していない（要目視。{OCR_OFF_HINT}）"
        )
    if not ocr.is_available():
        raise _ocr_skipped(
            item, data, f"OCR が使えないため画像の中の文字を検査できない（要目視）。{ocr.unavailable_reason()}"
        )
    try:
        text = ocr.ocr_image_bytes(data)
    except ValueError as e:  # 頭は読めたが中身が途中で切れている等（そのままだと「読み取り中にエラー」になる）
        if "画素数が大きすぎる" in str(e):
            raise Uncheckable(f"画像の画素数が大きすぎるため検査していない。{IMAGE_TOO_LARGE_HINT}（詳細: {e}）")
        detail = str(e).removeprefix(
            "画像を読み込めませんでした（壊れている可能性があります）: "
        )  # 同じ言い回しを重ねない
        raise Uncheckable(
            f"画像を読み込めなかった（途中で切れているか壊れている可能性）。{IMAGE_BROKEN_HELP}（詳細: {detail}）"
        )
    item.method = f"OCR（{w}×{h}px・{frames}ページ）"
    item.notes.append("画像の文字は OCR で読み取った（手書き・かすれ・小さい文字は読み落としうる）")
    col.add_lines(text, location_prefix="OCR ", method="OCR", ocr=True)


def _handle_jpeg_xr(ctx: ScanContext, data: bytes, item: ItemResult, col: Collector) -> None:
    """JPEG XR（HD Photo。PowerPoint・Word で画像に効果をかけたときに残る元の画像 .wdp など）を OCR で検査する。

    PIL では開けないので、Windows の画像の部品（WIC）で開く。WIC は OCR と同じ WinRT で呼ぶので、OCR が使えないときは
    大きさも分からず、検査できない理由を OCR が使えないことにする。
    """
    from .. import ocr

    scan_xmp(data, item, col)  # 写真の情報は、OCR を使わなくても読む
    if not ctx.options.ocr:
        raise Uncheckable(
            f"OCR を無効にして実行したため画像（JPEG XR）の中の文字を検査していない（要目視。{OCR_OFF_HINT}）"
        )
    if not ocr.is_available():
        raise Uncheckable(
            "OCR が使えないため画像（JPEG XR）の中の文字を検査できない（要目視。JPEG XR は Windows の部品で開くため、"
            f"OCR が使えないと開けない）。{ocr.unavailable_reason()}"
        )
    try:
        img = ocr.open_with_wic(data)
    except ValueError as e:
        if "画素数が大きすぎる" in str(e):
            raise Uncheckable(
                f"画像（JPEG XR）の画素数が大きすぎるため検査していない。{IMAGE_TOO_LARGE_HINT}（詳細: {e}）"
            )
        raise Uncheckable(f"画像（JPEG XR）を開けなかった。{IMAGE_BROKEN_HELP}（詳細: {e}）")
    w, h = img.size
    if max(w, h) < ctx.options.min_image_px:
        item.method = f"{w}×{h}px の小さな画像（文字を読み取れる大きさでないため検査不要）"
        return
    text = ocr.ocr_pil_image(img)
    item.method = f"OCR（JPEG XR・{w}×{h}px）"
    item.notes.append("画像の文字は OCR で読み取った（手書き・かすれ・小さい文字は読み落としうる）")
    col.add_lines(text, location_prefix="OCR ", method="OCR", ocr=True)


# 名前は Microsoft Store の日本語の表示（2026-11 に確かめた）。HEVC は有料のことがある
HEIF_HELP = (
    "Microsoft Store から「HEIF 画像表示オプション」を入れるか、JPEG に変換すれば検査できる。"
    "HEIC は「HEVC ビデオ拡張機能」（有料のことがある）、AVIF は「AV1 ビデオ拡張機能」も要る"
)
# WIC が「その形式を開く部品が無い」ときの値（WINCODEC_ERR_COMPONENTNOTFOUND = 0x88982F50 を符号つきで表したもの）
_WIC_COMPONENT_NOT_FOUND = "-2003292336"
_WIN_ERROR = re.compile(r"\[WinError -?\d+\][^\n]*")


def _open_heif_with_pillow(data: bytes):
    """pillow-heif（任意の追加。入れると Windows の拡張が無い PC でも HEIC を読める）か、Pillow 自身の AVIF の部品で開く。

    開ける部品が無ければ None。AVIF は pillow-heif が無くても Pillow が開ける（配布版の exe にも入っている）。
    どちらで開いたかは、返した画像の format（Pillow 自身なら "AVIF"）で分かる。
    """
    from PIL import Image, UnidentifiedImageError, features

    try:
        import pillow_heif
    except (ImportError, OSError):  # 入っていない・中の DLL を読み込めない
        pillow_heif = None
    try:
        formats = ["AVIF"] if features.check_module("avif") else []
    except ValueError:  # Pillow 11.2 より前（AVIF の部品を知らない）
        formats = []
    if pillow_heif is not None:
        pillow_heif.register_heif_opener()
        formats.append("HEIF")  # HEIC の箱（mif1）は Pillow の AVIF の部品が断ってから、こちらで開く
    if not formats:
        return None
    try:
        img = Image.open(io.BytesIO(data), formats=formats)
    except UnidentifiedImageError:
        if "AVIF" in formats and _ftyp_brands(data) & {b"avif", b"avis"}:
            # AVIF の印があるのに Pillow の AVIF の部品が断った（途中で切れている・作りが壊れている）。
            # 「開ける部品が無い」（None）にすると拡張の入れ方を案内してしまうので、壊れている側へ回す
            raise ValueError("AVIF の作りを読めない（途中で切れているか壊れている）") from None
        if pillow_heif is None:  # pillow-heif が無く、AVIF でもない（HEIC）
            return None
        raise
    img.load()
    return img


def _ftyp_brands(data: bytes) -> set[bytes]:
    """先頭の ftyp の箱の主の銘柄と互換の銘柄。ftyp が無ければ空。"""
    if data[4:8] != b"ftyp":
        return set()
    end = min(len(data), int.from_bytes(data[0:4], "big"))
    return {data[8:12]} | {data[i : i + 4] for i in range(16, end - 3, 4)}


def _open_avif_copy_with_pillow(data: bytes):
    """主の画像の番号を替えた AVIF の写しを Pillow で開く。開けなければ ValueError（Windows の部品と同じ）。"""
    try:
        img = _open_heif_with_pillow(data)
    except Exception as e:  # Pillow の中の失敗（壊れている・未対応の符号化・画素数が大きすぎる）
        raise ValueError(str(e)) from None
    if img is None:
        raise ValueError("Pillow で開けない")
    return img


def _scan_heif_metadata(blob: Blob, item: ItemResult, col: Collector) -> bool:
    """HEIF（HEIC・AVIF）の箱の作りをたどって、EXIF・XMP の項目を読んで検査する。たどれなければ False。

    たどれたら、対処（remedy_photo）で写真の情報を消せるよう検出の位置を集める。項目の一覧に無い置き方
    （EXIF の項目が無い・XMP を別の箱に置く書き手）は、前からの印探し（exif_from_raw・scan_xmp）で補う。
    """
    from PIL import Image

    from .. import heif

    try:
        with blob.open() as f:
            if not heif.is_heif(f.read(64)):
                return False
            layout = heif.read_layout(f, blob.size)
            payloads = [(m.kind, heif.read_payload(f, m)) for m in layout.items]
    except (heif.HeifError, OSError):
        return False
    exif = None
    for kind, payload in payloads:
        tiff = heif.exif_tiff(payload) if kind == "exif" else None
        if tiff:
            exif = Image.Exif()
            try:
                exif.load(tiff)
            except Exception:  # 壊れた EXIF は読まない（画像の文字の検査は続ける）
                exif = None
            break
    xmp = b"\n".join(p for kind, p in payloads if kind == "xmp")
    head = None
    if exif is None or not xmp:
        head = blob.head(_EXIF_SCAN_HEAD)
    col.pos_layout = "photo"
    col.pos_sheet = PHOTO_SHEET
    col.cell_pos = (1, 0)
    scan_exif(exif if exif is not None else exif_from_raw(head), item, col)
    col.cell_pos = (2, 0)
    scan_xmp(xmp or head, item, col)
    col.cell_pos = None
    return True


def handle_image_unsupported(ctx: ScanContext, blob: Blob, item: ItemResult, col: Collector, depth: int) -> None:
    """HEIC・AVIF（iPhone の写真など）を OCR で検査する。

    まず Windows の画像の部品（WIC・Windows の HEIF の拡張）で開き、開けなければ pillow-heif（入っていれば）か、
    AVIF なら Pillow 自身の部品で開く。どれでも開けなければ、入れ方を添えて検査できない項目にする。
    pillow-heif は必須の依存にしない（配布の wheel が GPLv2 の x265 を含むため、配布版の exe には入れていない）。
    主の画像のほかに単独で見せる画像（連写・画像の集まり）も読む（``heif.read_images``）。Windows の部品は主の画像しか
    開けないので、主の画像の番号（pitm）だけを替えた写しを開く。pillow-heif は画像を順に開ける（seek）。
    縮小版・奥行きなどの補助の画像・格子の区画は読まない。開けない画像が残れば一部だけ検査したことにする。
    """
    from PIL import Image

    from .. import heif, ocr

    if not _scan_heif_metadata(blob, item, col):  # 写真の情報は、OCR を使わなくても読む
        head = blob.head(_EXIF_SCAN_HEAD)
        scan_exif(exif_from_raw(head), item, col)
        scan_xmp(head, item, col)
    if not ctx.options.ocr:
        raise Uncheckable(
            f"OCR を無効にして実行したため画像（HEIC/AVIF）の中の文字を検査していない（要目視。{OCR_OFF_HINT}）"
        )
    if not ocr.is_available():
        raise Uncheckable(
            f"OCR が使えないため画像（HEIC/AVIF）の中の文字を検査できない（要目視）。{ocr.unavailable_reason()}"
        )
    data = blob.read_all()
    how = "Windows の部品"
    try:
        img = ocr.open_with_wic(data)
    except ValueError as e:
        wic_error = str(e)
        if "画素数が大きすぎる" in wic_error:  # 拡張を入れても直らないので、入れ方を案内しない
            raise Uncheckable(
                f"画像（HEIC/AVIF）の画素数が大きすぎるため検査していない。{IMAGE_TOO_LARGE_HINT}（詳細: {wic_error}）"
            )
        no_codec = _WIC_COMPONENT_NOT_FOUND in wic_error
        detail = _WIN_ERROR.search(wic_error)
        detail = f"（詳細: {detail.group(0)}）" if detail else ""
        try:
            img = _open_heif_with_pillow(data)
        except Image.DecompressionBombError as pe:
            raise Uncheckable(
                f"画像（HEIC/AVIF）の画素数が大きすぎるため検査していない。{IMAGE_TOO_LARGE_HINT}（詳細: {pe}）"
            )
        except Exception as pe:  # pillow-heif・Pillow の AVIF の部品の中の失敗（壊れている・未対応の符号化）
            help_text = f"。{HEIF_HELP}" if no_codec else f"。{IMAGE_BROKEN_HELP}"
            raise Uncheckable(f"画像（HEIC/AVIF）を開けなかった（壊れている可能性。要目視）{help_text}（詳細: {pe}）")
        how = "Pillow の AVIF の部品" if getattr(img, "format", None) == "AVIF" else "pillow-heif"
        if img is None:
            if no_codec:
                raise Uncheckable(
                    f"この PC の Windows では画像（HEIC/AVIF）を開けないため検査できない（要目視）。{HEIF_HELP}"
                )
            raise Uncheckable(
                "画像（HEIC/AVIF）を開けなかった（壊れているか、この PC の Windows では開けない符号化。要目視）。"
                f"壊れていなければ、{HEIF_HELP}{detail}"
            )
        if how == "Pillow の AVIF の部品":
            # Pillow の AVIF の部品は向き（irot・imir）を EXIF の向きに写すだけなので、ほかの部品と同じく向きを直した大きさにする
            from PIL import ImageOps

            img = ImageOps.exif_transpose(img) or img
    w, h = img.size
    read = 0  # OCR で読んだ画像の数
    if max(w, h) >= ctx.options.min_image_px:
        col.add_lines(ocr.ocr_pil_image(img), location_prefix="OCR ", method="OCR", ocr=True)
        read += 1
    if how == "pillow-heif":
        others, failed, total = _ocr_heif_others(ctx, blob, data, img, col)
    elif how == "Windows の部品":
        others, failed, total = _ocr_heif_others(ctx, blob, data, None, col)
    else:
        # Pillow 自身の AVIF の部品は主の画像しか開かないので、Windows の部品と同じく主の画像の番号を替えた写しを開く
        others, failed, total = _ocr_heif_others(ctx, blob, data, None, col, open_copy=_open_avif_copy_with_pillow)
    read += others
    skipped = max(0, total - heif.MAX_OTHER_IMAGES)
    lost = []
    if failed:
        lost.append(f"開けなかった画像 {failed} 枚")
    if skipped:
        lost.append(f"枚数が多いため読まなかった画像 {skipped} 枚")
    if read:
        size = f"主の画像 {w}×{h}px・ほか {total} 枚" if total else f"{w}×{h}px"
        item.method = f"OCR（HEIC/AVIF・{size}・{how}で開いた）"
        item.notes.append("画像の文字は OCR で読み取った（手書き・かすれ・小さい文字は読み落としうる）")
        done = "読めた画像は検査した"
    else:
        size = f"{w}×{h}px ほか {total} 枚の" if total else f"{w}×{h}px の"
        need = "）" if lost else "ため検査不要）"  # 読んでいない画像が残るときは「検査不要」と書かない
        item.method = f"{size}小さな画像（文字を読み取れる大きさでない{need}"
        done = "開けた画像は小さく、文字を読み取れる大きさでない"
    if lost:
        raise PartialScan(
            f"HEIC/AVIF の中の画像のうち、{'・'.join(lost)}がある（要目視。{done}）。"
            "Windows のフォトは代表の1枚しか見せないので、iPhone・Mac の写真のアプリか、複数の画像を書き出せる"
            "変換の道具で1枚ずつ JPEG に書き出せば検査できる"
        )


def _ocr_heif_others(
    ctx: ScanContext, blob: Blob, data: bytes, pil_img, col: Collector, open_copy=None
) -> tuple[int, int, int]:
    """HEIF の主の画像以外に単独で見せる画像（連写・画像の集まり）を OCR で読む。（読んだ数・開けなかった数・主の画像以外の総数）。

    pil_img は pillow-heif で開いた画像（無ければ open_copy（既定は Windows の部品）で、主の画像の番号だけを替えた写しを開く）。
    読むのは ``heif.MAX_OTHER_IMAGES`` 枚まで。小さな画像は読んだ数にも開けなかった数にも数えない。
    作りを読めない HEIF は、前と同じく主の画像だけを読む。
    """
    from .. import heif, ocr

    read = failed = 0
    try:
        with blob.open() as f:
            images = heif.read_images(f, blob.size)
    except (heif.HeifError, OSError):
        images = None
    if pil_img is not None:
        # pillow-heif（libheif）は、隠した・縮小版・補助・部品の画像を除いた画像（images.top_level と同じもの）を
        # 一覧の順に返す（2026-12-09 に確かめた）。主の画像の別の版・同じ置き場の画像は除かないので、数と主の画像の
        # 位置が合えば read_images の除き方を当てる。合わなければ全部を読む
        count = getattr(pil_img, "n_frames", 1)
        first = pil_img.tell()
        if images and len(images.top_level) == count and images.top_level[first : first + 1] == [images.primary]:
            wanted = set(images.others)
            frames = [i for i, item_id in enumerate(images.top_level) if item_id in wanted]
            total = len(images.others) + images.skipped
        else:
            frames = [i for i in range(count) if i != first]
            total = len(frames)
            if images and len(images.others) + images.skipped > total:
                # 開いた部品が作りより少なく数えた（主の画像しか数えない部品）。数えなかった画像は
                # 開けなかった画像にする（黙って抜けないように）
                total = len(images.others) + images.skipped
                failed = min(total, heif.MAX_OTHER_IMAGES) - min(len(frames), heif.MAX_OTHER_IMAGES)
        for n, i in enumerate(frames[: heif.MAX_OTHER_IMAGES], start=2):
            try:
                pil_img.seek(i)
                pil_img.load()
            except Exception:  # pillow-heif の中の失敗（壊れている・未対応の符号化）
                failed += 1
                continue
            read += _ocr_heif_one(ctx, pil_img, n, col)
        return read, failed, total
    if images is None:
        return 0, 0, 0
    open_copy = open_copy or ocr.open_with_wic
    for n, item_id in enumerate(images.others, start=2):
        try:
            img = open_copy(heif.with_primary(data, images, item_id))
        except (ValueError, heif.HeifError):
            failed += 1
            continue
        read += _ocr_heif_one(ctx, img, n, col)
    return read, failed, len(images.others) + images.skipped


def _ocr_heif_one(ctx: ScanContext, img, n: int, col: Collector) -> int:
    """HEIF の n 枚目の画像を OCR で読む。小さくて読まなければ 0、読めば 1。"""
    from .. import ocr

    if max(img.size) < ctx.options.min_image_px:
        return 0
    col.add_lines(ocr.ocr_pil_image(img), location_prefix=f"OCR 画像{n} ", method="OCR", ocr=True)
    return 1


def handle_out_of_scope(ctx: ScanContext, blob: Blob, item: ItemResult, col: Collector, depth: int) -> None:
    if item.kind == "実行ファイル":
        # 自己解凍形式・インストーラーは、実行ファイルの後ろに書庫を持つ。7-Zip で開けるなら中身を検査する
        from .archive import SEVENZIP_HINT, _decode_7z, _run_7z, find_7z, handle_with_7z_exe

        exe = find_7z(ctx.options.sevenzip)
        if exe:
            r = _run_7z(
                exe, ["l", "-slt", "-sccUTF-8", "-pPII_CHECKER_NO_PASSWORD", ctx.blob_as_path(blob)], timeout=600
            )
            out = _decode_7z(r.stdout)
            head = out.split("----------", 1)[0]
            types = re.findall(r"^Type = (.+)$", head, re.M)
            archive_types = [t.strip() for t in types if t.strip() not in ("PE", "ELF", "MachO", "TE", "COFF", "Mub")]
            if archive_types:
                item.kind = f"自己解凍形式・インストーラー（{archive_types[-1]}）"
                return handle_with_7z_exe(ctx, blob, item, col, depth, kind="sfx")
        else:
            raise Uncheckable(
                f"実行ファイルの中に圧縮ファイル（自己解凍形式）が無いかを確かめるには 7-Zip が要る（{SEVENZIP_HINT}）"
            )
    raise OutOfScope(f"{item.kind}は文字情報を持たない形式として対象外（中の映像・音声・プログラムは検査していない）")


# numpy の型の文字のうち、数を表すもの（利用者に見せる呼び名）
NPY_NUMERIC_KINDS = {
    "b": "真偽",
    "?": "真偽",
    "i": "整数",
    "u": "整数",
    "f": "小数",
    "c": "複素数",
    "m": "時間の長さ",
    "M": "日時",
}
NPY_CHUNK_BYTES = 4 * 1024 * 1024
NPY_MAX_WIDTH = 64 * 1024 * 1024  # 文字の配列の1要素の幅の上限（これを超える頭は壊れているとみなす）


def handle_npy(ctx: ScanContext, blob: Blob, item: ItemResult, col: Collector, depth: int) -> None:
    """numpy の .npy（.npz の中身も）。数の配列は文字を含まないので対象外、文字の配列は要素ごとに検査する。

    以前は形式不明として扱い、中身の数がばらけていると「圧縮または暗号化されている」で検査不能になっていた
    （実物の F の検査で 628 件）。型の分からないもの（object の pickle・構造体の型）・頭が壊れているもの・
    頭に書いた大きさと本体の大きさが合わないもの（後ろに別の中身を足したもの）は、今までどおり形式不明の読み方。
    """
    import ast
    import re
    import struct

    head = blob.head(65536)
    try:
        major = head[6]
        if major == 1:
            (hlen,) = struct.unpack("<H", head[8:10])
            start = 10
        else:
            (hlen,) = struct.unpack("<I", head[8:12])
            start = 12
        raw = head[start : start + hlen].decode("utf-8" if major >= 3 else "latin1")
        meta = ast.literal_eval(raw.strip())
        descr, shape = meta["descr"], tuple(int(n) for n in meta["shape"])
    except Exception:  # noqa: BLE001  頭が壊れている・読めない形は、形式不明と同じ読み方へ
        return handle_unknown(ctx, blob, item, col, depth)
    m = re.fullmatch(r"([<>|=])([a-zA-Z?])(\d+)(\[\w+\])?", descr) if isinstance(descr, str) else None
    if not m:
        return handle_unknown(ctx, blob, item, col, depth)  # 構造体の型（列の並び）・object（pickle）など
    order, kind, size = m.group(1), m.group(2), int(m.group(3))
    count = 1
    for n in shape:
        count *= n
    shape_text = "×".join(str(n) for n in shape) if shape else "1"
    body = start + hlen
    if kind in NPY_NUMERIC_KINDS:
        if blob.size != body + count * size:
            return handle_unknown(ctx, blob, item, col, depth)  # 頭の記述と合わない（壊れている・別の中身がある）
        if kind in "iu" and size == 1:
            # 1バイトの整数の配列には文字のバイト列をそのまま詰められる（評価の指摘）。言い切らずに文字として読む
            return handle_unknown(ctx, blob, item, col, depth)
        item.method = f"numpy の配列の頭を読んだ（型 {descr}・形 {shape}）"
        raise OutOfScope(f"数だけの配列（numpy の .npy・{NPY_NUMERIC_KINDS[kind]}・{shape_text} 個）で、文字を含まない")
    if kind not in "SU":
        return handle_unknown(ctx, blob, item, col, depth)
    width = size * (4 if kind == "U" else 1)
    if width > NPY_MAX_WIDTH or blob.size > body + count * width:
        return handle_unknown(ctx, blob, item, col, depth)
    if width <= 0 or count == 0:
        item.method = f"numpy の文字の配列（型 {descr}・形 {shape}・要素なし）"
        return
    enc = ("utf-32-be" if order == ">" else "utf-32-le") if kind == "U" else None
    per = max(1, NPY_CHUNK_BYTES // width)
    index = 0
    rest = b""
    with blob.open() as f:
        f.seek(body)
        while index < count:
            data = f.read(width * min(per, count - index))
            if not data:
                break
            usable = len(data) - len(data) % width
            rest = data[usable:]
            for off in range(0, usable, width):
                text = _npy_cell_text(data[off : off + width], enc)
                if text:
                    col.add_text(text, f"要素 {index + 1}", method="numpy の文字の配列")
                index += 1
            if rest:
                break
    if rest:
        text = _npy_cell_text(rest, enc)  # 途中で切れた最後の要素も、読める分は検査する
        if text:
            col.add_text(text, f"要素 {index + 1}", method="numpy の文字の配列")
    item.method = f"numpy の文字の配列（型 {descr}・形 {shape}・{index:,}件）"
    if index < count:
        raise PartialScan(
            f"ファイルが途中で切れていた（{count:,} 件のうち {index:,} 件まで読めた。読めた分は検査した）"
        )


def _npy_cell_text(cell: bytes, enc: str | None) -> str:
    if enc:
        cell = cell[: len(cell) - len(cell) % 4]
        return cell.decode(enc, "replace").rstrip("\x00")
    cell = cell.rstrip(b"\x00")
    try:
        return cell.decode("utf-8")
    except UnicodeDecodeError:
        return cell.decode("cp932", "replace")


def handle_unknown(ctx: ScanContext, blob: Blob, item: ItemResult, col: Collector, depth: int) -> None:
    head = blob.head(1024 * 1024)
    e = entropy(head)
    if e > 7.2 and len(head) > 4096:
        if head.startswith(b"PAR1"):
            # 頭は parquet なのに尾の定義が無い（書き出しの途中で止まった .part・途中で切れたコピー）
            raise Uncheckable(
                "Parquet の表の書きかけか途中で切れたもの（末尾にある表の定義が無い）で、中身が圧縮されているため"
                "文字を取り出せない（元の完全なファイルを検査する）"
            )
        raise Uncheckable(
            f"形式不明で、中身が圧縮または暗号化されている（エントロピー {e:.2f}/8）ため文字を取り出せない"
        )
    with blob.open() as f:
        # BOM の無い UTF-16BE の日本語も拾う（重いので、ほかの生データ走査では読まない）
        for s in iter_strings_chunked(f.read, big_endian=True):
            col.add_text(s, "生データ", method="生データ走査")
    item.method = f"生データ走査（UTF-16LE/BE・cp932・UTF-8 の文字列を抽出・エントロピー {e:.2f}）"
    raise PartialScan(
        "形式が分からないため、文字として読める部分だけを検査した（独自形式の中の数値や圧縮された部分は読めない）"
    )


DER_OID_ENVELOPED = bytes.fromhex("06092a864886f70d010703")  # PKCS#7 の EnvelopedData（暗号化したデータ）
DER_OID_ENCRYPTED = bytes.fromhex("06092a864886f70d010706")  # PKCS#7 の EncryptedData


def handle_der(ctx: ScanContext, blob: Blob, item: ItemResult, col: Collector, depth: int) -> None:
    """証明書・電子署名（DER）。名前・メールなどの文字は圧縮されずに入っているので、文字の部分を全部読む。

    鍵と署名の値が乱数に近いので、形式不明の読み方ではエントロピーで「圧縮または暗号化」とみなされて検査不能になっていた
    （実物の F の検査で MSI の DigitalSignature・証明書 約 30 件）。
    鍵と証明書をパスワードで包んだもの（PKCS#12・.pfx/.p12）と、暗号化したデータ（S/MIME の .p7m など）は、
    文字の部分を読んでも中身が読めないので、検査したことにせず検査不能にする。
    """
    head = blob.head(256)
    inner = head[4:] if head[1] == 0x82 else head[5:]
    if inner.startswith(b"\x02\x01\x03"):  # PFX の版 3
        raise Uncheckable(
            "パスワードで守られた鍵と証明書のファイル（.pfx・.p12）で、中身が暗号化されているため検査できない"
            f"（要目視）。{ENCRYPTED_DATA_HINT}"
        )
    if DER_OID_ENVELOPED in head or DER_OID_ENCRYPTED in head:
        raise Uncheckable(
            "暗号化されたデータ（暗号化メールの .p7m など）で、中身が暗号化されているため検査できない"
            f"（要目視）。{ENCRYPTED_DATA_HINT}"
        )
    with blob.open() as f:
        for s in iter_strings_chunked(f.read):
            col.add_text(s, "証明書・署名の文字", method="DER の文字の部分")
    item.method = "証明書・電子署名（DER）の文字の部分（名前・メール・組織名など）を読んだ"
    item.notes.append("鍵と署名の値（数のデータ）は検査していない")


def handle_stl(ctx: ScanContext, blob: Blob, item: ItemResult, col: Collector, depth: int) -> None:
    """バイナリの STL（3D プリンタ・CAD の形）。文字を持てるのは先頭 80 バイトの見出しだけなので、そこを読む。

    残りは三角形の頂点の小数の並びで、形式不明の読み方ではエントロピーで「圧縮または暗号化」とみなされて
    検査不能になっていた（実物の F の検査で 102 件。3D プリンタのプロジェクト（.3mf・.cxprj）の中の .stl も同じ）。
    """
    from ..sniff import STL_HEADER

    head = blob.head(STL_HEADER + 4)
    text = head[:STL_HEADER].rstrip(b"\x00 ")
    if text:
        try:
            col.add_text(text.decode("utf-8"), "見出し", method="STL の見出し")
        except UnicodeDecodeError:
            col.add_text(text.decode("cp932", "replace"), "見出し", method="STL の見出し")
    count = int.from_bytes(head[STL_HEADER:], "little")
    item.method = f"3D モデル（STL・三角形 {count:,} 個）の見出しを読んだ"
    item.notes.append("形の数値（三角形の頂点・色の値）は文字を含まないので検査していない")


REGION_MAX_CHUNK = 16 * 1024 * 1024  # 塊1つの展開後の上限（ふつうは数 MB 以下。細工した圧縮で膨らみ続けないように）
NBT_MAX_DEPTH = 512  # Minecraft 自身の入れ子の上限
NBT_FIXED = {1: 1, 2: 2, 3: 4, 4: 8, 5: 4, 6: 8}  # 数の型の大きさ（byte・short・int・long・float・double）
NBT_ARRAYS = {7: 1, 11: 4, 12: 8}  # 数の配列の型の1要素の大きさ（byte・int・long の配列）
# 1つずつ歩く要素の数の上限。実物の塊は展開後でも最大 約 170KB（要素は多くて数万）なので、十分に余裕がある。
# 細工した塊（空の複合・空の文字が何百万も並ぶもの）で1ファイルの検査が何時間も止まらないようにする
NBT_MAX_STEPS_CHUNK = 1_000_000
NBT_MAX_STEPS_FILE = 20_000_000
# 検査に回す文字の数の上限（1つずつ検出の処理を通すので、要素よりずっと重い）。実物は1ファイル最大 約2.7万・1塊 最大 117
NBT_MAX_TEXTS_CHUNK = 20_000
NBT_MAX_TEXTS_FILE = 500_000


class NbtTooLarge(ValueError):
    """NBT の要素が多すぎて、決めた手間の内に読み終えられない。"""


def nbt_strings(data: bytes, budget: list[int] | None = None):
    """NBT（Minecraft のデータの形・大きい順の数）の中の文字の値（TAG_String）だけを順に返す。

    ブロックの並びなどの数の配列を文字として読むと「333333333333」のような並びがマイナンバーの形に当たるので、
    数の部分は読み飛ばす。項目の名前（キー）は決まった英語なので返さない。形が壊れていれば ValueError。
    budget（[残り]）を渡すと、ファイル全体で歩ける要素の数をそこから引き、尽きたら NbtTooLarge。
    """
    pos = 0
    end = len(data)
    steps = NBT_MAX_STEPS_CHUNK

    def take(n: int) -> bytes:
        nonlocal pos
        if n < 0 or pos + n > end:
            raise ValueError("NBT が途中で切れている")
        chunk = data[pos : pos + n]
        pos += n
        return chunk

    def text() -> str:
        raw = take(int.from_bytes(take(2), "big"))
        return raw.decode("utf-8", "replace")  # Java の修正 UTF-8 も、ふつうの文字なら UTF-8 と同じ

    # (型, 残りの数) の積み上げで歩く。複合（10）は名前つきの項目が End（0）まで、一覧（9）は同じ型が数だけ並ぶ
    tag = take(1)[0]
    if tag != 10:
        raise ValueError("NBT の先頭が複合の型ではない")
    text()  # 根の名前
    stack: list[list[int]] = [[10, -1]]
    while stack:
        if len(stack) > NBT_MAX_DEPTH:
            raise ValueError("NBT の入れ子が深すぎる")
        steps -= 1
        if budget is not None:
            budget[0] -= 1
            if budget[0] < 0:
                raise NbtTooLarge("ファイル全体の要素が多すぎる")
        if steps < 0:
            raise NbtTooLarge("塊の要素が多すぎる")
        frame = stack[-1]
        if frame[0] == 10:
            tag = take(1)[0]
            if tag == 0:
                stack.pop()
                continue
            text()  # 項目の名前
        else:
            if frame[1] == 0:
                stack.pop()
                continue
            frame[1] -= 1
            tag = frame[0] - 100  # 一覧は要素の型に 100 を足して積んでいる
        if tag in NBT_FIXED:
            take(NBT_FIXED[tag])
        elif tag in NBT_ARRAYS:
            take(int.from_bytes(take(4), "big", signed=True) * NBT_ARRAYS[tag])
        elif tag == 8:
            s = text()
            if s:
                yield s
        elif tag == 9:
            inner = take(1)[0]
            count = int.from_bytes(take(4), "big", signed=True)
            if count > 0:
                if inner == 0 or inner > 12:
                    raise ValueError("NBT の一覧の型が不正")
                if inner in NBT_FIXED:
                    take(
                        count * NBT_FIXED[inner]
                    )  # 数の一覧は1要素ずつ歩かず、まとめて読み飛ばす（細工で遅くさせない）
                else:
                    stack.append([inner + 100, count])
        elif tag == 10:
            stack.append([10, -1])
        else:
            raise ValueError(f"NBT の型が不正（{tag}）")


def handle_region(ctx: ScanContext, blob: Blob, item: ItemResult, col: Collector, depth: int) -> None:
    """Minecraft のワールドの region（.mca・.mcr）。塊ごとに展開し、中の文字（看板・本・名前など）を検査する。

    塊は gzip・zlib で圧縮されているので、形式不明の読み方ではエントロピーで検査不能になっていた
    （実物の F の検査で 96 件・git の履歴の中にも同じものがある）。LZ4・独自の圧縮と、別ファイル（.mcc）に
    置いた大きな塊は読めないので、残ったら一部だけ検査したことにする。
    """
    import zlib

    from ..sniff import REGION_SECTOR, region_chunks

    used = region_chunks(blob, blob.head(2 * REGION_SECTOR))
    if not used:
        return handle_unknown(ctx, blob, item, col, depth)
    done = 0
    skipped: dict[str, int] = {}
    budget = [NBT_MAX_STEPS_FILE]
    texts_left = [NBT_MAX_TEXTS_FILE]
    too_many = "要素が多すぎて読み切れなかった塊"
    with blob.open() as f:
        for index, offset, count in used:
            if budget[0] <= 0:
                skipped[too_many] = skipped.get(too_many, 0) + 1
                continue
            f.seek(offset * REGION_SECTOR)
            top = f.read(5)
            length = int.from_bytes(top[:4], "big") if len(top) == 5 else 0
            kind = top[4] if len(top) == 5 else 0
            if not 1 <= length <= count * REGION_SECTOR:
                skipped["壊れた塊"] = skipped.get("壊れた塊", 0) + 1
                continue
            if kind & 0x80:
                skipped["別ファイル（.mcc）に置いた大きな塊"] = skipped.get("別ファイル（.mcc）に置いた大きな塊", 0) + 1
                continue
            data = f.read(length - 1)
            try:
                if kind in (1, 2):
                    # 1 は gzip（wbits 31）・2 は zlib。どちらも上限までしか展開しない
                    raw = zlib.decompressobj(31 if kind == 1 else 15).decompress(data, REGION_MAX_CHUNK)
                elif kind == 3:
                    raw = data
                else:
                    skipped["LZ4・独自の圧縮の塊"] = skipped.get("LZ4・独自の圧縮の塊", 0) + 1
                    continue
            except (OSError, EOFError, zlib.error):
                skipped["壊れた塊"] = skipped.get("壊れた塊", 0) + 1
                continue
            # 同じ文字は塊ごとに1回だけ検査する（別の塊にあれば、その塊の場所でも出す）
            where = f"塊（チャンク） ({index % 32}, {index // 32})"
            seen: set[str] = set()
            try:
                for s in nbt_strings(raw, budget):
                    if s not in seen:
                        if len(seen) >= NBT_MAX_TEXTS_CHUNK or texts_left[0] <= 0:
                            raise NbtTooLarge("文字の値が多すぎる")
                        seen.add(s)
                        texts_left[0] -= 1
                        col.add_text(s, where, method="region の塊の文字")
            except NbtTooLarge:
                if texts_left[0] <= 0:
                    budget[0] = 0  # 文字の残りが尽きたら、後の塊は読まずに数える
                skipped[too_many] = skipped.get(too_many, 0) + 1
                continue
            except ValueError:
                # 途中で壊れていても、そこまでに読めた文字は検査した（読めた塊には数えない）
                skipped["壊れた塊"] = skipped.get("壊れた塊", 0) + 1
                continue
            done += 1
    item.method = f"Minecraft の region の塊（チャンク）を展開して中の文字を読んだ（{done}/{len(used)} 個）"
    item.notes.append("ブロック・座標などの数値は文字を含まないので検査していない")
    if skipped:
        detail = "・".join(f"{k} {n} 個" for k, n in skipped.items())
        remedy = "ワールドをゲームで開いて保存し直すか、看板・本などを目で確かめる"
        if done == 0:
            raise Uncheckable(f"region の塊（チャンク）を1つも最後まで読めなかった（{detail}）。{remedy}")
        raise PartialScan(
            f"region の塊（チャンク）のうち読めないものがあった（{detail}）。読めた塊は検査した。{remedy}"
        )


def handle_bitlocker(ctx: ScanContext, blob: Blob, item: ItemResult, col: Collector, depth: int) -> None:
    raise Uncheckable("BitLocker で暗号化されたボリュームのため中身を検査できない（回復キーで解除してから再検査）")


def handle_split_volume(ctx: ScanContext, blob: Blob, item: ItemResult, col: Collector, depth: int) -> None:
    if depth > 0 or not blob.path:
        # アーカイブ等の中の続きは、1つ目の有無も中身も確かめられない（中身同士をつないで展開しない）
        raise Uncheckable(
            "アーカイブ等の中にある分割アーカイブの続き。中身を検査できないため、1つ目と一緒に取り出してから検査する"
        )
    if blob.path and depth == 0:
        import glob as _glob
        import os as _os

        base = blob.display  # 写しではなく元のパスで、1つ目が同じフォルダにあるかを見る
        m = (
            re.search(r"\.(\d{3})$", base)
            or re.search(r"\.[zZ](\d{2})$", base)
            or re.search(r"\.part(\d+)\.rar$", base, re.I)
            or re.search(r"\.[rR](\d{2})$", base)  # 古い形式の RAR 分割（1つ目は .rar）
        )
        stem = base[: m.start()] if m else base
        firsts = [
            stem + ".001",
            stem + ".zip",
            stem + ".part1.rar",
            stem + ".part01.rar",
            stem + ".rar",
            stem + ".7z.001",
        ]
        firsts += _glob.glob(_glob.escape(stem) + ".part*1.rar")
        if not any(_os.path.exists(p) for p in firsts if p != base):
            raise Uncheckable(
                "分割アーカイブの続きだが、1つ目のファイルが同じフォルダに無いため中身を検査できない。"
                "1つ目（.001・.zip・.part1.rar 等）を同じフォルダに置いて再検査してください"
            )
    raise OutOfScope(
        "分割アーカイブの2つ目以降。中身は1つ目（.001・.zip・.part1.rar 等）を展開するときに一緒に検査する"
    )
