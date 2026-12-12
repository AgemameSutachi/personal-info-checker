"""ダミー化した写し（pii_checker.dummy_copy・コマンドの dummy・画面の /api/dummy）の試験。

個人情報は作り物だけを使う。ファイルは pytest の一時フォルダに作る（試験が終われば消える）。
"""

from __future__ import annotations

import csv
import hashlib
import json
import socket
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from pii_checker import dummy_copy as dc  # noqa: E402
from pii_checker.remedy_write import DummyMaker, RemedyError, label_suffix  # noqa: E402

LINES = [
    "担当者: 山田太郎 様",
    "電話: 03-1234-5678",
    "メール: taro.yamada@example.co.jp",
    "住所: 東京都千代田区丸の内一丁目2番3号",
    "山田太郎 様への連絡は、電話 03-1234-5678 まで。",
]
TOKEN = "dummy-test-token"


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _txt(folder: Path, name: str = "memo.txt") -> Path:
    p = folder / name
    p.write_text("\n".join(LINES) + "\n", encoding="utf-8")
    return p


def _csv(folder: Path) -> Path:
    p = folder / "list.csv"
    p.write_bytes(
        "氏名,電話番号,メール,備考\r\n山田太郎,03-1234-5678,taro.yamada@example.co.jp,特になし\r\n"
        "佐藤花子,090-9876-5432,hanako@example.com,山田太郎の後任\r\n".encode("cp932")
    )
    return p


def _run(paths, **kw):
    return dc.make_dummy_copies([str(p) for p in paths], runner=dc.inline_runner, **kw)


# ---------------------------------------------------------------- 部品


def test_label_suffix_is_letters_like_spreadsheet_columns():
    assert [label_suffix(n) for n in (0, 1, 25, 26, 27, 701, 702)] == ["A", "B", "Z", "AA", "AB", "ZZ", "AAA"]


def test_parse_types_accepts_labels_keys_and_aliases():
    assert dc.parse_types("氏名,電話番号") == ["name", "phone"]
    assert dc.parse_types("名前、メール") == ["name", "email"]
    assert dc.parse_types(["name", "phone", "name"]) == ["name", "phone"]
    assert dc.parse_types("全部") is None
    assert dc.parse_types("") is None
    assert dc.parse_types(None) is None
    with pytest.raises(RemedyError, match="知らない種類です: 好きな色"):
        dc.parse_types("氏名,好きな色")


def test_parse_ranks():
    assert dc.parse_ranks("高,中") == [3, 2]
    assert dc.parse_ranks([1, "3"]) == [1, 3]
    assert dc.parse_ranks(None) is None
    with pytest.raises(RemedyError, match="知らない確度"):
        dc.parse_ranks("最高")


def test_label_maker_keeps_same_value_same_label_and_honorific():
    m = DummyMaker("label")
    assert m.make("name", "山田太郎 様") == "人名A 様"
    assert m.make("name", "山田 太郎") == "人名A"  # 空白の有無・敬称は同じ人として数える
    assert m.make("name", "佐藤花子") == "人名B"
    assert m.make("phone", "03-1234-5678") == "電話番号A"
    assert m.make("phone", "0312345678") == "電話番号A"
    # 2回目の読みで「利用者の規則」の種類で来た値は、覚えた種類の記号にそろえる
    assert m.make("custom", "山田太郎") == "人名A"
    assert m.originals["人名A"] == ("name", "山田太郎")
    # 記号の対応を次の DummyMaker に渡すと、続きの記号を振る
    m2 = DummyMaker("label", labels=m.labels)
    assert m2.make("name", "佐藤花子") == "人名B"
    assert m2.make("name", "鈴木一郎") == "人名C"


def test_label_maker_keeps_hiragana_sama():
    """ひらがなの敬称「さま」も残し、「様」の形と同じ人として数える。"""
    m = DummyMaker("label")
    assert m.make("name", "山田太郎さま") == "人名Aさま"
    assert m.make("name", "山田太郎 様") == "人名A 様"
    assert m.originals["人名A"] == ("name", "山田太郎")


def test_label_maker_keeps_sensei():
    """敬称「先生」も残し、「様」の形と同じ人として数える。"""
    m = DummyMaker("label")
    assert m.make("name", "山田太郎先生") == "人名A先生"
    assert m.make("name", "山田太郎 様") == "人名A 様"
    assert m.originals["人名A"] == ("name", "山田太郎")


def test_output_name(tmp_path):
    src = tmp_path / "顧客一覧.xlsx"
    assert dc.output_name(str(src)) == str(tmp_path / "顧客一覧（ダミー化）.xlsx")
    assert dc.output_name(str(src), n=2) == str(tmp_path / "顧客一覧（ダミー化 2）.xlsx")
    assert dc.output_name(str(src), out_dir=r"D:\out").endswith("顧客一覧（ダミー化）.xlsx")


# ---------------------------------------------------------------- 写しを作る


def test_text_copy_replaces_all_and_keeps_original(tmp_path):
    src = _txt(tmp_path)
    before = _sha(src)
    out = _run([src])
    r = out["results"][0]
    assert r["error"] is None
    assert r["output"] == str(tmp_path / "memo（ダミー化）.txt")
    assert _sha(src) == before  # 元のファイルは変えない
    text = Path(r["output"]).read_text(encoding="utf-8")
    assert text == (
        "担当者: 人名A 様\n電話: 電話番号A\nメール: メールアドレスA\n住所: 住所A\n"
        "人名A 様への連絡は、電話 電話番号A まで。\n"
    )
    assert r["remaining"]["selected"] == 0
    assert out["map_path"] is None
    assert sorted(p.name for p in tmp_path.iterdir()) == ["memo.txt", "memo（ダミー化）.txt"]  # 対応表は既定で残さない


def test_only_selected_types_are_replaced(tmp_path):
    src = _txt(tmp_path)
    r = _run([src], types=["name", "phone"])["results"][0]
    text = Path(r["output"]).read_text(encoding="utf-8")
    assert "人名A 様" in text and "電話番号A" in text
    assert "taro.yamada@example.co.jp" in text
    assert "東京都千代田区丸の内一丁目2番3号" in text
    assert set(r["replaced"]) == {"name", "phone"}


def test_csv_keeps_encoding_newlines_and_sweeps_other_occurrences(tmp_path):
    src = _csv(tmp_path)
    r = _run([src])["results"][0]
    data = Path(r["output"]).read_bytes()
    assert b"\r\n" in data and b"\n\n" not in data
    text = data.decode("cp932")  # 元と同じ文字コードのまま
    assert text.splitlines() == [
        "氏名,電話番号,メール,備考",
        "人名A,電話番号A,メールアドレスA,特になし",
        "人名B,電話番号B,メールアドレスB,人名Aの後任",  # 検出の規則に当たらない「山田太郎の後任」も、見つけた値なので置き換える
    ]
    assert r["swept"] == 1


def test_same_value_same_label_across_files_and_map_on_request(tmp_path):
    a = _csv(tmp_path)
    b = tmp_path / "note.txt"
    b.write_text("引き継ぎ: 佐藤花子 さんへ。山田太郎の資料を渡す。\n", encoding="utf-8")
    out = _run([a, b], save_map=True)
    text = Path(out["results"][1]["output"]).read_text(encoding="utf-8")
    assert text == "引き継ぎ: 人名B さんへ。人名Aの資料を渡す。\n"  # 前のファイルで振った記号にそろえる
    with open(out["map_path"], encoding="utf-8-sig", newline="") as f:
        rows = list(csv.reader(f))
    assert rows[0] == ["ダミー", "種類", "元の値"]
    assert ["人名A", "氏名", "山田太郎"] in rows and ["電話番号B", "電話番号", "090-9876-5432"] in rows
    assert Path(out["map_path"]).name.startswith("ダミー化の対応表_")


def test_does_not_overwrite_existing_copy(tmp_path):
    src = _txt(tmp_path)
    first = _run([src])["results"][0]["output"]
    Path(first).write_text("前の写し", encoding="utf-8")
    second = _run([src])["results"][0]["output"]
    assert second == str(tmp_path / "memo（ダミー化 2）.txt")
    assert Path(first).read_text(encoding="utf-8") == "前の写し"


def test_out_dir_and_nothing_found(tmp_path):
    out_dir = tmp_path / "渡す"
    out_dir.mkdir()
    clean = tmp_path / "clean.txt"
    clean.write_text("会議は来週の月曜に行います。\n", encoding="utf-8")
    out = _run([_txt(tmp_path), clean], out_dir=str(out_dir))
    assert out["results"][0]["output"] == str(out_dir / "memo（ダミー化）.txt")
    assert out["results"][1]["output"] is None and out["results"][1]["error"] is None
    assert "見つかりませんでした" in dc.describe_result(out["results"][1])


def test_unsupported_and_missing_files_are_reported_and_others_continue(tmp_path):
    png = tmp_path / "pic.png"
    from PIL import Image

    Image.new("RGB", (8, 8), "white").save(png)
    out = _run([tmp_path / "無い.txt", png, _txt(tmp_path)])
    assert "ファイルが見つかりません" in out["results"][0]["error"]
    assert "ダミー化に対応していません" in out["results"][1]["error"]
    assert out["results"][2]["output"]


def test_map_needs_label_style(tmp_path):
    with pytest.raises(RemedyError, match="対応表"):
        _run([_txt(tmp_path)], mode="same", save_map=True)


def test_office_and_pdf_keep_format(tmp_path):
    import docx
    import openpyxl
    import pymupdf
    from pptx import Presentation

    wb = openpyxl.Workbook()
    ws = wb.active
    ws.append(["氏名", "電話番号", "メール", "計算"])
    ws.append(["山田太郎", "03-1234-5678", "taro.yamada@example.co.jp", "=1+1"])
    wb.save(tmp_path / "book.xlsx")
    d = docx.Document()
    for ln in LINES:
        d.add_paragraph(ln)
    d.save(tmp_path / "letter.docx")
    p = Presentation()
    s = p.slides.add_slide(p.slide_layouts[1])
    s.shapes.title.text = "連絡先"
    s.placeholders[1].text = "\n".join(LINES)
    p.save(tmp_path / "deck.pptx")
    doc = pymupdf.open()
    page = doc.new_page()
    for i, ln in enumerate(LINES):
        page.insert_text((50, 80 + 20 * i), ln, fontname="japan", fontsize=11)
    doc.save(tmp_path / "doc.pdf")
    doc.close()

    names = ["book.xlsx", "letter.docx", "deck.pptx", "doc.pdf"]
    out = _run([tmp_path / n for n in names])
    for r in out["results"]:
        assert r["error"] is None, r
        assert r["remaining"]["selected"] == 0
    got = {Path(r["path"]).name: Path(r["output"]) for r in out["results"]}
    assert got["book.xlsx"].suffix == ".xlsx"
    rows = [[c.value for c in row] for row in openpyxl.load_workbook(got["book.xlsx"]).active.iter_rows()]
    assert rows == [["氏名", "電話番号", "メール", "計算"], ["人名A", "電話番号A", "メールアドレスA", "=1+1"]]
    paras = [pp.text for pp in docx.Document(got["letter.docx"]).paragraphs]
    assert paras[0] == "担当者: 人名A 様" and paras[4] == "人名A 様への連絡は、電話 電話番号A まで。"
    deck = Presentation(got["deck.pptx"])
    body = [sh.text_frame.text for sh in deck.slides[0].shapes if sh.has_text_frame][1]
    assert "山田" not in body and "電話: 電話番号A" in body
    pdf_text = pymupdf.open(got["doc.pdf"])[0].get_text("text", sort=True)
    assert "山田" not in pdf_text and "03-1234-5678" not in pdf_text and "example.co.jp" not in pdf_text
    assert "人名A" in pdf_text and "電話番号A" in pdf_text and "住所A" in pdf_text


# ---------------------------------------------------------------- コマンド


def test_cli_dummy(tmp_path, capsys):
    from pii_checker.cli import main

    src = _txt(tmp_path)
    assert main(["dummy", str(src), "--types", "氏名,電話", "--save-map"]) == 0
    out = capsys.readouterr().out
    assert "memo（ダミー化）.txt" in out and "対応表" in out
    text = (tmp_path / "memo（ダミー化）.txt").read_text(encoding="utf-8")
    assert "人名A 様" in text and "taro.yamada@example.co.jp" in text


def test_cli_dummy_errors_and_list(tmp_path, capsys):
    from pii_checker.cli import main

    assert main(["dummy", "--list-types"]) == 0
    assert "電話番号" in capsys.readouterr().out
    assert main(["dummy", str(_txt(tmp_path)), "--types", "好きな色"]) == 2
    assert "知らない種類" in capsys.readouterr().err
    assert main(["dummy", str(tmp_path / "無い.txt")]) == 2
    assert main(["dummy"]) == 2


# ---------------------------------------------------------------- 画面の API


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture()
def server(tmp_path, monkeypatch):
    import uvicorn

    from pii_checker.web.server import create_app

    monkeypatch.setattr(dc, "run_in_process", dc.inline_runner)  # 別プロセスにせず速く回す
    app = create_app(db=str(tmp_path / "jobs.sqlite3"), token=TOKEN)
    port = _free_port()
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    th = threading.Thread(target=srv.run, daemon=True)
    th.start()
    for _ in range(100):
        if srv.started:
            break
        time.sleep(0.05)
    yield f"http://127.0.0.1:{port}"
    srv.should_exit = True
    th.join(timeout=10)


def _call(base, path, body=None):
    headers = {"X-Token": TOKEN}
    if body is not None:
        headers.update({"Content-Type": "application/json", "X-Requested-With": "pii-checker"})
    req = urllib.request.Request(
        base + path,
        data=json.dumps(body).encode() if body is not None else None,
        method="POST" if body is not None else "GET",
        headers=headers,
    )
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def test_web_dummy(server, tmp_path):
    status, opts = _call(server, "/api/dummy/options")
    assert status == 200 and ["name", "氏名"] in opts["types"] and opts["default_mode"] == "label"
    src = _csv(tmp_path)
    status, r = _call(server, "/api/dummy", {"files": [f'"{src}"'], "types": ["name"], "mode": "label"})
    assert status == 200, r
    res = r["results"][0]
    assert res["output"].endswith("list（ダミー化）.csv")
    assert res["replaced"] == [["氏名", 2]] and res["remaining"] == 0
    assert r["map_path"] is None
    assert "山田太郎" not in json.dumps(r, ensure_ascii=False)  # 応答に元の値を入れない
    text = Path(res["output"]).read_bytes().decode("cp932")
    assert "人名A,03-1234-5678" in text


def test_web_dummy_rejects_bad_input(server, tmp_path):
    assert _call(server, "/api/dummy", {"files": []})[0] == 400
    assert _call(server, "/api/dummy", {"files": [str(tmp_path)]})[0] == 400  # フォルダは指定できない
    src = _txt(tmp_path)
    status, r = _call(server, "/api/dummy", {"files": [str(src)], "types": []})
    assert status == 400 and "種類を1つ以上" in r["detail"]
    status, r = _call(server, "/api/dummy", {"files": [str(src)], "types": ["好きな色"]})
    assert status == 400 and "知らない種類" in r["detail"]


# ---------------------------------------------------------------- 評価で見つかった型


def test_sweep_does_not_drop_values_when_there_are_many(tmp_path):
    """置き換えた値が多くても（規則1つの上限を超えても）、ほかの出現を全部探す。"""
    p = tmp_path / "many.csv"
    rows = ["氏名,電話番号,備考"]
    for i in range(700):
        rows.append(f"山田{chr(0x4E00 + i)}郎,03-{1000 + i}-{2000 + i},山田{chr(0x4E00 + i)}郎の件")
    p.write_text("\r\n".join(rows) + "\r\n", encoding="utf-8")
    r = _run([p], types=["name", "phone"])["results"][0]
    assert r["error"] is None
    assert r["swept"] == 700
    text = Path(r["output"]).read_text(encoding="utf-8")
    assert "山田" not in text


def test_sweep_respects_digit_and_kanji_boundaries(tmp_path):
    """数字の値は数字の途中に、氏名は長い氏名の一部に当てない。"""
    p = tmp_path / "b.txt"
    p.write_text(
        "口座番号: 1234567\n金額 81234567 円・1234567 円\n田中一 様\n田中一郎の件と田中一の件\n", encoding="utf-8"
    )
    r = _run([p])["results"][0]
    text = Path(r["output"]).read_text(encoding="utf-8")
    assert "81234567" in text  # 数字の途中には当てない
    assert "銀行口座番号A 円" in text  # 数字だけで区切られた同じ値は置き換える
    assert "田中一郎の件" in text and "人名A の件" not in text and "と人名Aの件" in text


def test_sweep_email_matches_kuten_and_dot():
    """句点で打ったメールを先に覚えても、「.」で書いた同じアドレス（mailto など）を置き換える。逆も同じ。"""
    for first, other in (
        ("taro@example。co。jp", "taro@example.co.jp"),
        ("taro@example.co.jp", "taro@example。co。jp"),
    ):
        m = DummyMaker("label")
        m.make("email", first)
        out, n = dc.replace_known(f'<Relationship Target="mailto:{other}"/>', m)
        assert n == 1 and other not in out, (first, other)
    # 前後が英数字の所には今までどおり当てない
    m = DummyMaker("label")
    m.make("email", "taro@example。co。jp")
    assert dc.replace_known("xtaro@example.co.jpx", m)[1] == 0


def test_sweep_kana_name_respects_kana_boundaries(tmp_path):
    """かなだけの氏名は、前後が同じ種類のかなの所（普通の語の中）に当てない。後ろの敬称の語には当てる。"""
    p = tmp_path / "k.txt"
    p.write_text(
        "宛先 さとう 様\nおさとうとしおを入れる。さとうきびの畑。さとうさんへ。「さとう」\n"
        "さとうの件。さとうは欠席。さとうさまへ。さとうせんせい。\n"
        "サトウ 様\nサトウキビ。サトウさん。サトウの件。\n",
        encoding="utf-8",
    )
    r = _run([p], types=["name"])["results"][0]
    text = Path(r["output"]).read_text(encoding="utf-8")
    assert "おさとうとしお" in text and "さとうきび" in text and "サトウキビ" in text
    assert "さとう" not in text.replace("おさとうとしお", "").replace("さとうきび", "")
    assert "サトウ" not in text.replace("サトウキビ", "")


def test_parent_removes_temporary_files_when_the_task_is_stopped(tmp_path):
    """子のプロセスが途中で止められても（時間切れ）、親が一時のファイルを消す。"""
    src = _txt(tmp_path)

    def stopped(args, timeout):
        Path(args["tmps"][0]).write_text("途中の写し 山田太郎", encoding="utf-8")
        raise RemedyError("時間制限（5 秒）を超えたため打ち切りました（写しは作っていません）")

    out = dc.make_dummy_copies([str(src)], runner=stopped)
    assert "5 秒" in out["results"][0]["error"]
    assert sorted(x.name for x in tmp_path.iterdir()) == ["memo.txt"]


def test_xlsx_formula_cache_is_cleared_and_recalculated(tmp_path):
    """数式の計算結果に元の値が入った xlsx も写しを作れ、計算結果は消えて開いたときに計算し直される。"""
    import zipfile

    import openpyxl

    wb = openpyxl.Workbook()
    ws = wb.active
    ws.append(["氏名", "電話番号", "担当"])
    ws.append(["山田太郎", "03-1234-5678", '="担当:"&A2'])
    wb.save(tmp_path / "f.xlsx")
    # Excel が保存したときのように、数式のセルに計算結果を入れる
    with zipfile.ZipFile(tmp_path / "f.xlsx") as z:
        parts = {n: z.read(n) for n in z.namelist()}
    sheet = parts["xl/worksheets/sheet1.xml"].decode()
    sheet = sheet.replace("</f></c>", "</f><v>担当:山田太郎</v></c>").replace('<c r="C2"', '<c r="C2" t="str"')
    parts["xl/worksheets/sheet1.xml"] = sheet.encode()
    with zipfile.ZipFile(tmp_path / "f.xlsx", "w") as z:
        for n, d in parts.items():
            z.writestr(n, d)
    r = _run([tmp_path / "f.xlsx"])["results"][0]
    assert r["error"] is None, r
    with zipfile.ZipFile(r["output"]) as z:
        sheet2 = z.read("xl/worksheets/sheet1.xml").decode()
        book = z.read("xl/workbook.xml").decode()
    assert "山田太郎" not in sheet2 and "<f>" in sheet2
    assert 'fullCalcOnLoad="1"' in book


def test_properties_are_cleared(tmp_path):
    import docx

    d = docx.Document()
    d.add_paragraph("担当者: 山田太郎 様")
    d.core_properties.author = "鈴木次郎"
    d.core_properties.last_modified_by = "鈴木次郎"
    d.save(tmp_path / "p.docx")
    r = _run([tmp_path / "p.docx"])["results"][0]
    props = docx.Document(r["output"]).core_properties
    assert props.author == "" and props.last_modified_by == ""


def test_map_path_is_checked_first_and_kept_out_of_the_output_folder(tmp_path):
    out_dir = tmp_path / "渡す"
    out_dir.mkdir()
    src = _txt(tmp_path)
    out = _run([src], out_dir=str(out_dir), save_map=True)
    assert Path(out["map_path"]).parent == tmp_path  # 写しを置くフォルダ（AI へ渡すフォルダ）には置かない
    assert not any(x.suffix == ".csv" for x in out_dir.iterdir())
    there = tmp_path / "既にある.csv"
    there.write_text("前の表", encoding="utf-8")
    with pytest.raises(RemedyError, match="上書きはしません"):
        _run([src], save_map=True, map_path=str(there))
    assert not (tmp_path / "memo（ダミー化 2）.txt").exists()  # 写しを作る前に断る
    folder = tmp_path / "表"
    folder.mkdir()
    out = _run([src], save_map=True, map_path=str(folder))
    assert Path(out["map_path"]).parent == folder


def test_same_span_is_counted_once(tmp_path):
    import docx

    d = docx.Document()
    d.add_paragraph("メール: taro.yamada@example.co.jp")
    d.save(tmp_path / "m.docx")
    r = _run([tmp_path / "m.docx"])["results"][0]
    assert r["replaced"].get("email") == 1


def test_cli_password_file_missing(tmp_path, capsys):
    from pii_checker.cli import main

    assert main(["dummy", str(_txt(tmp_path)), "--password-file", str(tmp_path / "無い.txt")]) == 2
    assert "読めませんでした" in capsys.readouterr().err


def test_sweep_hits_names_followed_by_titles_and_preceded_by_words(tmp_path):
    p = tmp_path / "t.txt"
    p.write_text(
        "氏名: 山田太郎\n先日、山田太郎氏に確認した。\n担当山田太郎が対応。\n山田太郎部長へ回覧。\n山田太郎宛に送付。\n",
        encoding="utf-8",
    )
    r = _run([p])["results"][0]
    text = Path(r["output"]).read_text(encoding="utf-8")
    assert "山田" not in text, text
    assert "人名A氏" in text and "担当人名A" in text and "人名A部長" in text and "人名A宛" in text


def test_xlsx_parts_outside_cells_are_cleaned(tmp_path):
    """題・コメントの本文と作成者・mailto のリンク先に残った値も置き換える。"""
    import zipfile

    import openpyxl
    from openpyxl.comments import Comment

    wb = openpyxl.Workbook()
    ws = wb.active
    ws.append(["氏名", "メール"])
    ws.append(["山田太郎", "taro.yamada@example.co.jp"])
    ws["B2"].hyperlink = "mailto:taro.yamada@example.co.jp"
    ws["A2"].comment = Comment("山田太郎の後任を探す", "鈴木次郎")
    wb.properties.title = "山田太郎 面談記録"
    wb.properties.creator = "鈴木次郎"
    wb.save(tmp_path / "山田太郎_記録.xlsx")
    r = _run([tmp_path / "山田太郎_記録.xlsx"])["results"][0]
    assert r["error"] is None, r
    assert Path(r["output"]).name == "人名A_記録（ダミー化）.xlsx"  # ファイル名の中の値も置き換える
    with zipfile.ZipFile(r["output"]) as z:
        blob = "".join(z.read(n).decode("utf-8", "replace") for n in z.namelist() if n.endswith((".xml", ".rels")))
    assert "山田太郎" not in blob and "taro.yamada" not in blob and "鈴木次郎" not in blob
    assert "人名A 面談記録" in blob


def test_pdf_xmp_and_author_are_removed(tmp_path):
    import pymupdf

    doc = pymupdf.open()
    page = doc.new_page()
    page.insert_text((50, 80), "担当者: 山田太郎 様", fontname="japan", fontsize=11)
    doc.set_metadata({"author": "鈴木次郎", "title": "山田太郎 面談記録"})
    doc.set_xml_metadata('<x:xmpmeta xmlns:x="adobe:ns:meta/"><dc>鈴木次郎</dc></x:xmpmeta>')
    doc.save(tmp_path / "x.pdf")
    doc.close()
    r = _run([tmp_path / "x.pdf"])["results"][0]
    out = pymupdf.open(r["output"])
    assert out.metadata["author"] == "" and out.metadata["title"] == "人名A 面談記録"
    assert not out.get_xml_metadata()


def test_full_calc_on_load_goes_after_sheets():
    from pii_checker.remedy_write import full_calc_on_load

    xml = (
        '<workbook><bookViews><workbookView><extLst/></workbookView></bookViews><sheets><sheet name="a"/></sheets>'
        "<extLst/></workbook>"
    )
    out = full_calc_on_load(xml)
    assert "<workbookView><extLst/></workbookView>" in out
    assert '</sheets><calcPr fullCalcOnLoad="1"/><extLst/>' in out
    assert 'fullCalcOnLoad="1"' in full_calc_on_load('<workbook><calcPr calcId="1"/></workbook>')


def test_openpyxl_formulas_sheet_names_and_defined_names_stay_consistent(tmp_path):
    """openpyxl は数式の日本語を文字参照で書く。シート名・定義名・数式の参照をそろえて置き換える。"""
    import zipfile

    import openpyxl
    from openpyxl.workbook.defined_name import DefinedName

    wb = openpyxl.Workbook()
    ws = wb.active
    ws.append(["氏名", "電話番号"])
    ws.append(["山田太郎", "03-1234-5678"])
    other = wb.create_sheet("山田太郎")
    other["A1"] = 5
    wb.defined_names["山田太郎"] = DefinedName("山田太郎", attr_text="'山田太郎'!$A$1")
    ws["C2"] = "='山田太郎'!A1"
    ws["D2"] = "=山田太郎"
    wb.save(tmp_path / "f.xlsx")
    r = _run([tmp_path / "f.xlsx"])["results"][0]
    assert r["error"] is None, r
    with zipfile.ZipFile(r["output"]) as z:
        blob = "".join(z.read(n).decode("utf-8") for n in z.namelist() if n.endswith(".xml"))
    assert "山田太郎" not in blob and "&#23665;" not in blob
    wb2 = openpyxl.load_workbook(r["output"])
    assert "人名A" in wb2.sheetnames
    assert wb2.active["C2"].value == "='人名A'!A1" and wb2.active["D2"].value == "=人名A"


def test_chart_data_embedded_in_pptx_is_cleaned(tmp_path):
    import io
    import zipfile

    import openpyxl
    from pptx import Presentation
    from pptx.chart.data import CategoryChartData
    from pptx.enum.chart import XL_CHART_TYPE
    from pptx.util import Inches

    prs = Presentation()
    slide = prs.slides.add_slide(prs.slide_layouts[5])
    slide.shapes.title.text = "担当: 山田太郎 様・佐藤花子 様"
    data = CategoryChartData()
    data.categories = ["山田太郎", "佐藤花子"]
    data.add_series("件数", (10, 20))
    slide.shapes.add_chart(XL_CHART_TYPE.COLUMN_CLUSTERED, Inches(1), Inches(2), Inches(6), Inches(4), data)
    prs.save(tmp_path / "c.pptx")
    r = _run([tmp_path / "c.pptx"])["results"][0]
    assert r["error"] is None, r
    with zipfile.ZipFile(r["output"]) as z:
        blob = "".join(z.read(n).decode("utf-8") for n in z.namelist() if n.endswith(".xml"))
        emb = [n for n in z.namelist() if n.endswith(".xlsx")]
        inner = openpyxl.load_workbook(io.BytesIO(z.read(emb[0])))
    assert "山田太郎" not in blob and "佐藤花子" not in blob
    values = [c.value for row in inner.active.iter_rows() for c in row]
    assert "山田太郎" not in values and "人名A" in values
    Presentation(r["output"])  # 開ける


def test_names_followed_by_more_titles(tmp_path):
    p = tmp_path / "t.txt"
    words = (
        "作成 著 記 主催 事務所 商店 代理 副部長 副社長 係 議長 委員 委員長 顧問 相談役 監査役 執行役員 先輩 嬢".split()
    )
    p.write_text("氏名: 山田太郎\n" + "\n".join(f"山田太郎{w}の件" for w in words) + "\n高橋誠方式\n", encoding="utf-8")
    r = _run([p])["results"][0]
    text = Path(r["output"]).read_text(encoding="utf-8")
    assert "山田" not in text, text
    assert "高橋誠方式" in text


def test_digit_values_are_not_replaced_inside_xml_attributes(tmp_path):
    import docx
    from docx.shared import Emu
    from PIL import Image

    img = tmp_path / "i.png"
    Image.new("RGB", (4, 4), "white").save(img)
    d = docx.Document()
    d.add_paragraph("口座番号: 1234567")
    d.add_picture(str(img), width=Emu(1234567), height=Emu(1234567))
    d.save(tmp_path / "a.docx")
    r = _run([tmp_path / "a.docx"])["results"][0]
    assert r["error"] is None, r
    out = docx.Document(r["output"])  # 寸法の属性を壊さずに開ける
    assert "1234567" not in out.paragraphs[0].text


def test_name_with_trailing_header_word_is_remembered_without_it():
    from pii_checker.remedy_write import DummyMaker

    m = DummyMaker("label")
    m.make("name", "佐藤花子 電話")
    assert ("name", "佐藤花子") in m.known.values()
