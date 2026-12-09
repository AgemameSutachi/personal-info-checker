"""閉じていない引用符を含む CSV を見分けて読み直し、簡易検査にする試験。

前は、途中の閉じない引用符（「"東京都港区,メモ」）が後ろの行を1つのセルに呑み、そこに書かれた氏名を
取りこぼしたまま「検査済み」になっていた（試しの表で氏名 22 件 → 2 件）。
"""

from __future__ import annotations

import io
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from pii_checker.engine import scan_file  # noqa: E402
from pii_checker.formats import misc  # noqa: E402
from pii_checker.models import ScanOptions, Status  # noqa: E402

HEAD = ["氏名,電話,住所,備考", "山田太郎,090-1234-5678,東京都千代田区丸の内1-1,特になし"]
TAIL = [f"鈴木{i}子,080-2222-{3000 + i},大阪府大阪市北区梅田2-{i},なし" for i in range(5)]
QUOTED_TAIL = [f'鈴木{i}子,080-2222-{3000 + i},"大阪府大阪市北区梅田2-{i}",なし' for i in range(5)]
BAD = '佐藤次郎,070-4444-5555,"東京都港区,メモ'


def _scan(tmp_path, lines: list[str], name: str = "list.csv"):
    p = tmp_path / name
    p.write_bytes(("\n".join(lines) + "\n").encode("utf-8"))
    return scan_file(str(p), ScanOptions(temp_dir=str(tmp_path))).items[0]


def _names(item) -> int:
    return item.finding_counts.get("name", 0)


def test_plain_csv_is_scanned(tmp_path):
    top = _scan(tmp_path, HEAD + TAIL)
    assert top.status == Status.SCANNED, (top.status, top.reason)
    assert _names(top) == 6


@pytest.mark.parametrize("huge", [False, True])
def test_unclosed_quote_mid_file_rereads_rows(tmp_path, monkeypatch, huge):
    """途中の閉じない引用符の後ろの行も読み、簡易検査にして場所つきの理由を出す（巨大な表の経路も同じ）。"""
    if huge:
        monkeypatch.setattr(misc, "TEXT_READ_ALL_LIMIT", 10)
    top = _scan(tmp_path, HEAD + [BAD] + TAIL)
    assert top.status == Status.PARTIAL, (top.status, top.reason)
    assert "1 か所あった（テキストとして開いたときの 3行目から 6 行）" in top.reason, top.reason
    assert _names(top) == 7


@pytest.mark.parametrize(
    "lines",
    [
        pytest.param(HEAD + [BAD] + QUOTED_TAIL, id="後ろの囲んだセルで閉じる"),
        pytest.param(["顧客一覧"] + HEAD + [BAD] + TAIL + [BAD] + TAIL, id="先頭の題の行"),
        pytest.param(["sep=,"] + HEAD + [BAD] + TAIL, id="sep="),
        pytest.param(
            ["氏名,電話,住所,備考,予備1,予備2"] + HEAD[1:] + [BAD] + TAIL + [BAD] + TAIL,
            id="末尾の空の列を省いた行",
        ),
        pytest.param(HEAD + TAIL[:-1] + [BAD, "渡辺直子,080-9999-0000,京都府京都市1-1,なし"], id="終わりから2行目"),
        pytest.param(['氏名,電話,"住所,備考'] + HEAD[1:] + TAIL, id="見出しの行で開く"),
        pytest.param(['氏名,電話,"住所,備考'] + HEAD[1:] + QUOTED_TAIL, id="見出しの行で開き後ろで閉じる"),
        pytest.param(HEAD + [BAD, '高田三郎,070-6666-7777,"東京都新宿区,メモ'] + TAIL, id="閉じない引用符が続けて2行"),
        pytest.param(
            HEAD[:1] + [f'鈴木{i}子,080-2222-{3000 + i},"大阪府北区梅田2-{i},なし' for i in range(8)],
            id="全部の行の住所が開いたまま",
        ),
        pytest.param(
            HEAD[:1] + [f'"鈴木{i}子,080-2222-{3000 + i},大阪府北区梅田2-{i},なし' for i in range(4)],
            id="全部の行の1列目が開いたまま",
        ),
        pytest.param(
            HEAD[:1] + [f'鈴木{i}子,"080-2222-{3000 + i},大阪府北区梅田2-{i},なし' for i in range(4)],
            id="全部の行の2列目が開いたまま",
        ),
        pytest.param(
            ["氏名,電話,住所"] + [f'鈴木{i}子,080-2222-{3000 + i},"大阪府北区梅田2-{i}' for i in range(6)],
            id="3列の表で全部の行の最後の列が開いたまま",
        ),
    ],
)
def test_swallow_variants_are_reread(tmp_path, lines):
    """評価で見つけた、前の判定（セルの中の行の区切りの数・1行目の列数）では読み直せなかった形。"""
    top = _scan(tmp_path, lines)
    assert top.status == Status.PARTIAL, (top.status, top.reason)
    assert "1つのセルにまとまっていた" in top.reason, top.reason
    assert _names(top) == sum(1 for ln in lines if ln.lstrip('"')[:1] in "山鈴佐渡高")


@pytest.mark.parametrize("huge", [False, True])
def test_unclosed_quote_on_last_line(tmp_path, monkeypatch, huge):
    if huge:
        monkeypatch.setattr(misc, "TEXT_READ_ALL_LIMIT", 10)
    top = _scan(tmp_path, HEAD + TAIL + ['佐藤次郎,070-4444-5555,"東京都港区芝公園4-2'])
    assert top.status == Status.PARTIAL, (top.status, top.reason)
    assert "8行目で開いた引用符がファイルの終わりまで閉じていない" in top.reason, top.reason
    assert _names(top) == 7


@pytest.mark.parametrize(
    "lines",
    [
        pytest.param(
            HEAD + ['佐藤次郎,070-4444-5555,"東京都港区\n芝公園4-2\n2階","メモ, a, b\nc, d, e\nf"'] + TAIL,
            id="住所とメモの複数行のセル",
        ),
        pytest.param(HEAD + ['"佐藤\n次郎",070-4444-5555,東京都港区,なし'] + TAIL, id="1列目の複数行のセル"),
        pytest.param(
            [
                "name,phone,addr",
                'Taro,090-1234-5678,"12 Main St, Apt 4, Springfield\nIL, 62701, USA\nPO Box 3, Suite 2, Floor 1"',
                "Jiro,080-2222-3333,x",
            ],
            id="3列の表の英語の住所",
        ),
        pytest.param(HEAD + ['佐藤次郎,070-4444-5555,東京都港区,5"の画面'] + TAIL, id="途中の囲みでない引用符"),
        pytest.param(HEAD + TAIL + ['佐藤次郎,070-4444-5555,東京都港区,5"の画面'], id="最後の行の囲みでない引用符"),
        pytest.param(
            HEAD + ['佐藤次郎,070-4444-5555,東京都港区,"メモ, a, b\nc, d, e\nf, g, h"'] + TAIL,
            id="閉じの行に区切りがあるメモ",
        ),
        pytest.param(
            HEAD + ['"佐藤次郎\n(サトウ)",070-4444-5555,東京都港区,"メモ1\nメモ2"'] + TAIL,
            id="先頭と最後の列が複数行のセル",
        ),
        pytest.param(HEAD + ['"東京都\n",070-4444-5555,東京都港区,なし'] + TAIL, id="改行で終わるセル"),
        pytest.param(
            HEAD + ['佐藤次郎,"メモ,""x""\nend ""y"", z",070-4444-5555,なし'] + TAIL,
            id="複数行のセルの中の二重の引用符",
        ),
    ],
)
def test_valid_csv_is_not_flagged(tmp_path, lines):
    """正しい複数行のセル・囲みでない引用符は読み直さず、理由にもしない。"""
    top = _scan(tmp_path, lines)
    assert top.status == Status.SCANNED, (top.status, top.reason)


def test_rows_helper_records_place_and_rereads():
    stats: dict = {}
    text = "\n".join(HEAD + [BAD] + TAIL) + "\n"
    rows = list(misc.csv_rows_repaired(io.StringIO(text), ",", stats))
    assert stats == {"repaired": [(3, 6)]}
    assert len(rows) == 8
    assert rows[-1][0] == "鈴木4子"
