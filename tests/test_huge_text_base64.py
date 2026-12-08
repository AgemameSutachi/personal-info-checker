"""64MB を超えるテキスト（少しずつ読む経路）でも、埋め込まれた base64 を開いて検査する試験。

それまでは丸ごと読める大きさのときだけ開き、巨大なログ・JSON・メールの書き出しの添付を見落としていた。
MIME の 76 文字ごとの行は、少しずつ読む区切り（5000 行ごと）をまたいでも1つの塊につなぐ。
"""

from __future__ import annotations

import base64
import io
import json
import random
import zipfile

import pytest

from pii_checker import engine
from pii_checker.formats import misc
from pii_checker.models import ItemResult, ScanOptions, Status

SECRET = "連絡先 携帯 090-1234-5678 東京都千代田区丸の内9-9-9 山田 太郎 様\n" * 3


def _zip_bytes() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("memo.txt", SECRET)
    return buf.getvalue()


def _mime_lines(data: bytes) -> list[str]:
    s = base64.b64encode(data).decode()
    return [s[i : i + 76] for i in range(0, len(s), 76)]


def _scan(tmp_path, name: str, text: str, monkeypatch, limit: int | None = 10):
    if limit is not None:
        monkeypatch.setattr(misc, "TEXT_READ_ALL_LIMIT", limit)
    p = tmp_path / name
    p.write_bytes(text.encode("utf-8"))
    ctx = engine.ScanContext(str(p), ScanOptions(temp_dir=str(tmp_path)), [])
    item = ItemResult(path=str(p), kind="テキスト", status=Status.PENDING)
    col = engine.Collector(item, 20)
    blob = engine.Blob(display=str(p), path=str(p))
    misc.handle_text(ctx, blob, item, col, 0)
    return ctx, item


def _nested_phones(ctx) -> list[ItemResult]:
    return [it for it in ctx.items if "base64 の埋め込み" in it.path and it.finding_counts.get("phone")]


def _mail_log(filler: int) -> str:
    """区切り（5000 行）をまたぐ位置に MIME の添付を置いたメールの書き出し。"""
    lines = [f"Received: from host{i} by mx; id {i}" for i in range(filler)]
    lines += ["Content-Type: application/zip", "Content-Transfer-Encoding: base64", ""]
    lines += _mime_lines(_zip_bytes())
    lines += ["", "--boundary--"]
    return "\n".join(lines) + "\n"


def test_mime_block_across_chunk_boundary(tmp_path, monkeypatch):
    """少しずつ読む経路で、区切りをまたぐ MIME の添付（zip）を1つの塊として開き、中の電話を拾う。"""
    text = _mail_log(4995)
    ctx, item = _scan(tmp_path, "export.log", text, monkeypatch)
    assert "少しずつ読み取り" in item.method
    assert len(_nested_phones(ctx)) == 1
    assert any("base64 で埋め込まれた中身 1 件" in n for n in item.notes)
    assert item.status != Status.PARTIAL


def test_same_text_read_all_gives_same_result(tmp_path, monkeypatch):
    """陽性対照: 丸ごと読む経路でも同じ1件を開く（読み方で結果が変わらない）。"""
    ctx, item = _scan(tmp_path, "export.log", _mail_log(4995), monkeypatch, limit=None)
    assert "少しずつ" not in item.method
    assert len(_nested_phones(ctx)) == 1


def test_inline_value_in_huge_json(tmp_path, monkeypatch):
    """JSON Lines の値に入った base64（1行の中の長い並び）も開く。"""
    att = base64.b64encode(SECRET.encode("utf-8")).decode()
    rows = [json.dumps({"id": i, "memo": "なし"}) for i in range(100)]
    rows.append(json.dumps({"id": 100, "attachment": att}))
    ctx, item = _scan(tmp_path, "records.jsonl", "\n".join(rows) + "\n", monkeypatch)
    assert "少しずつ読み取り" in item.method
    assert len(_nested_phones(ctx)) == 1


def test_cell_in_huge_csv(tmp_path, monkeypatch):
    """巨大な表の経路でも、セルの base64 を開く（表の検出も残る）。"""
    att = base64.b64encode(_zip_bytes()).decode()
    text = "id,氏名,添付\n" + "".join(f"{i},佐藤 花子,{att if i == 7 else 'なし'}\n" for i in range(20))
    ctx, item = _scan(tmp_path, "list.csv", text, monkeypatch)
    assert "巨大な表" in item.method
    assert len(_nested_phones(ctx)) == 1
    assert item.finding_counts.get("name")


def test_block_over_cap_is_reported(tmp_path, monkeypatch):
    """上限を超える塊は開かず、簡易検査の理由に書く（本文の検出は残す）。"""
    monkeypatch.setattr(misc, "B64_BLOCK_MAX_CHARS", 300)
    text = "電話 090-1111-2222\n" + _mail_log(10)
    with pytest.raises(engine.PartialScan, match="大きすぎる"):
        _scan(tmp_path, "export.log", text, monkeypatch)


def test_block_under_cap_after_big_one_still_opens(tmp_path, monkeypatch):
    """大きすぎる塊の後の別の塊は、つなぎを持ち越さず普通に開く。"""
    big = _mime_lines(random.Random(0).randbytes(600))  # 上限を超える塊（中身は検査対象でない乱数）
    small = _mime_lines(SECRET.encode("utf-8"))
    monkeypatch.setattr(misc, "B64_BLOCK_MAX_CHARS", max(len("".join(small)) + 10, 500))
    text = "\n".join(["head"] + big + ["", "mid"] + small + ["", "tail"]) + "\n"
    p = tmp_path / "two.log"
    p.write_bytes(text.encode("utf-8"))
    monkeypatch.setattr(misc, "TEXT_READ_ALL_LIMIT", 10)
    ctx = engine.ScanContext(str(p), ScanOptions(temp_dir=str(tmp_path)), [])
    item = ItemResult(path=str(p), kind="テキスト", status=Status.PENDING)
    col = engine.Collector(item, 20)
    with pytest.raises(engine.PartialScan, match="1 件は大きすぎる"):
        misc.handle_text(ctx, engine.Blob(display=str(p), path=str(p)), item, col, 0)
    assert len(_nested_phones(ctx)) == 1


def test_crlf_split_at_sample_end_keeps_block(tmp_path, monkeypatch):
    """CRLF のファイルで、先頭の見本（約 105 万字）の終わりが CR と LF の間に当たっても、添付を2つに割らない。"""
    mime = _mime_lines(_zip_bytes())
    assert len(mime) >= 4
    j = 2  # 3行目の CR を見本の最後の字にする
    head_len = 1024 * 1024 - 1 - 76 - j * 78
    head = ("x " * head_len)[: head_len - 2] + "\r\n"  # 空白を挟む（x だけの行は base64 の行に見える）
    text = head + "".join(s + "\r\n" for s in mime) + "\r\nend\r\n"
    assert text[1024 * 1024 - 1] == "\r" and len(mime[j]) == 76
    p = tmp_path / "crlf.log"
    p.write_bytes(text.encode("ascii"))
    monkeypatch.setattr(misc, "TEXT_READ_ALL_LIMIT", 10)
    ctx = engine.ScanContext(str(p), ScanOptions(temp_dir=str(tmp_path)), [])
    item = ItemResult(path=str(p), kind="テキスト", status=Status.PENDING)
    misc.handle_text(ctx, engine.Blob(display=str(p), path=str(p)), item, engine.Collector(item, 20), 0)
    assert len(_nested_phones(ctx)) == 1


def test_huge_sql_value(tmp_path, monkeypatch):
    """巨大な SQL の経路でも、INSERT の値の base64 を開く。"""
    att = base64.b64encode(_zip_bytes()).decode()
    text = "CREATE TABLE t (id int, memo text);\n" + "".join(
        f"INSERT INTO t VALUES ({i}, '{att if i == 3 else 'なし'}');\n" for i in range(10)
    )
    ctx, item = _scan(tmp_path, "dump.sql", text, monkeypatch)
    assert "巨大な SQL" in item.method
    assert len(_nested_phones(ctx)) == 1


@pytest.mark.parametrize("kind", ["uuid", "hex"])
def test_long_id_list_is_not_reported_as_big_base64(tmp_path, monkeypatch, kind):
    """UUID・16進のハッシュを1行に1つ並べた一覧は、上限を超えても「大きすぎる base64」と数えない（検査済みのまま）。"""
    import uuid

    monkeypatch.setattr(misc, "B64_BLOCK_MAX_CHARS", 1000)
    ids = [str(uuid.uuid4()) if kind == "uuid" else uuid.uuid4().hex for _ in range(200)]
    ctx, item = _scan(tmp_path, "ids.txt", "\n".join(ids) + "\n", monkeypatch)
    assert "少しずつ読み取り" in item.method
    assert not any("base64" in n for n in item.notes)


def test_cr_only_newlines_in_sample(tmp_path, monkeypatch):
    """CR だけの改行（古い Mac の形）のファイルでも、先頭の見本の中の添付を行ごとにつないで開く。"""
    text = "\r".join(["head"] + _mime_lines(_zip_bytes()) + ["", "tail"]) + "\r"
    ctx, item = _scan(tmp_path, "mac.log", text, monkeypatch)
    assert "少しずつ読み取り" in item.method
    assert len(_nested_phones(ctx)) == 1
