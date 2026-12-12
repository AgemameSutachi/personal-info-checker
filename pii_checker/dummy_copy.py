"""ダミー化した写しを作る（AI などへ渡す前に、ファイルの中の個人情報だけを置き換えた別のファイルを出す）。

決まり:
- 元のファイルには書かない。写しは元と同じ形式（xlsx なら xlsx、PDF なら PDF）で、別の名前
  「元の名前（ダミー化）.拡張子」にする。同じ名前のファイルがあれば「（ダミー化 2）」のように番号を足し、上書きしない。
- 置き換えは検査と同じ検出を使い、対処（remediate）の書き換えの部品で、検出した値の部分だけを置き換える
  （書式・表の形・ほかの文字は元のまま）。既定の作り方は「人名A」「電話番号B」の形で、同じ値は同じ記号にそろえる。
  一度に渡した複数のファイルのあいだでも、同じ値は同じ記号にそろえる。
- 元の値と記号の対応表は、既定では保存しない（メモリにだけ持ち、終われば捨てる）。利用者が選んだときだけ、
  手元の CSV に書く。対応表はどこへも送らない。
- 写しは書いたあとに検査し直し、開けること・選んだ種類の検出が残っていないかを確かめる（残っていれば結果に出す）。
- 元のファイルの付随情報（代替データストリームなど）は写しへ引き継がない（個人情報が入っていることがあるため）。
"""

from __future__ import annotations

import csv
import multiprocessing
import os
import re
import time
from concurrent.futures import TimeoutError as FutureTimeout
from dataclasses import replace

from . import detectors
from .models import PasswordBook, ScanOptions, Status
from .remediate import (
    _discard_new,
    _long,
    _verify_new_file,
    collect_task,
    fsync_path,
    new_tmp_path,
    rewrite_file,
    select_from_args,
    sha256_file,
    unsupported_reason,
)
from .remedy_write import DUMMY_MODES, DummyMaker, RemedyError, select_positions
from .userrules import CUSTOM_TYPE

OUT_TAG = "ダミー化"
SWEEP_RULE = "ダミー化で置き換えた値"  # 2回目の読みで使う規則の名前（利用者の規則の仕組みを借りる。保存しない）
MIN_SWEEP_LEN = 3  # これより短い値は、ほかの出現を探さない（偶然の一致が多い）
SWEEP_CHUNK = 300  # 1つの規則にまとめる値の数（値が多いときは規則を分ける。切り捨てない）
TMP_NAMES = 4  # 1つのファイルで使う一時の名前の数（1回目・2回目・プロパティを消した版・予備）
DEFAULT_MODE = "label"
DEFAULT_TIMEOUT = 1800
MAP_PREFIX = "ダミー化の対応表"
NOTHING_FOUND = (
    "選んだ種類・確度の個人情報は見つかりませんでした（写しは作っていません。拾えない書き方もあるので、"
    "渡す前に元のファイルを開いて確かめてください）"
)
SUPPORTED_TEXT = "csv・tsv・txt・xlsx・xlsm・docx・pptx・PDF・SQLite・SQL のダンプ・Access・Oracle のダンプ"
# 種類の指定で受ける、よく使う呼び方（表示名とキーのほかに）
TYPE_ALIASES = {
    "名前": "name",
    "人名": "name",
    "電話": "phone",
    "メール": "email",
    "メアド": "email",
    "郵便": "postal_code",
    "口座": "bank_account",
    "口座番号": "bank_account",
    "カード番号": "credit_card",
    "誕生日": "birthdate",
}
# 確度の名前（画面・コマンドの指定）→ 順位
RANK_NAMES = {"高": 3, "中": 2, "低": 1, "high": 3, "medium": 2, "low": 1}


def type_choices() -> dict[str, str]:
    """選べる種類（キー → 表示名）。利用者の規則（custom）は、規則を足して検査したときだけ出るので含めない。"""
    return {k: v for k, v in detectors.PII_TYPES.items() if k != "custom"}


def parse_types(text_or_list) -> list[str] | None:
    """種類の指定（「氏名,電話番号」や ["name","phone"]）をキーの並びにする。空・「全部」は None（全部の種類）。

    表示名（氏名）とキー（name）のどちらでも受ける。知らない名前は RemedyError（選べる名前を添える）。
    """
    if text_or_list is None:
        return None
    items = text_or_list if isinstance(text_or_list, (list, tuple)) else str(text_or_list).replace("、", ",").split(",")
    items = [str(s).strip() for s in items if str(s).strip()]
    if not items or items == ["全部"] or items == ["all"]:
        return None
    choices = type_choices()
    by_label = {**TYPE_ALIASES, **{v: k for k, v in choices.items()}}
    out: list[str] = []
    bad: list[str] = []
    for s in items:
        key = s if s in choices else by_label.get(s)
        if key is None:
            bad.append(s)
        elif key not in out:
            out.append(key)
    if bad:
        raise RemedyError(
            f"知らない種類です: {'、'.join(bad)}。選べるのは「全部」か次の名前です: {'、'.join(choices.values())}"
        )
    return out


def parse_ranks(text_or_list) -> list[int] | None:
    """確度の指定（「高,中」や [3, 2]）を順位の並びにする。空は None（全部の確度）。"""
    if text_or_list is None:
        return None
    items = text_or_list if isinstance(text_or_list, (list, tuple)) else str(text_or_list).replace("、", ",").split(",")
    out: list[int] = []
    for s in items:
        s = str(s).strip()
        if not s:
            continue
        rank = RANK_NAMES.get(s) or (int(s) if s in ("1", "2", "3") else None)
        if rank is None:
            raise RemedyError(f"知らない確度です: {s}（高・中・低 から選んでください）")
        if rank not in out:
            out.append(rank)
    return out or None


def output_name(path: str, out_dir: str | None = None, n: int = 1, stem: str | None = None) -> str:
    """写しの名前（「元の名前（ダミー化）.拡張子」。n が 2 以上なら「（ダミー化 2）」）。stem で名前の本体を差し替える。"""
    folder = out_dir or os.path.dirname(os.path.abspath(path))
    base, ext = os.path.splitext(os.path.basename(path))
    tag = OUT_TAG if n <= 1 else f"{OUT_TAG} {n}"
    return os.path.join(folder, f"{stem if stem is not None else base}（{tag}）{ext}")


def _place(tmp: str, path: str, out_dir: str | None, stem: str | None = None) -> str:
    """一時の名前で書いた写しを、空いている写しの名前へ移す（既にあるファイルは上書きしない）。移した先を返す。"""
    for n in range(1, 1000):
        dest = output_name(path, out_dir, n, stem)
        if os.path.exists(_long(dest)):
            continue
        try:
            os.rename(_long(tmp), _long(dest))  # Windows の rename は、行き先があると失敗する（上書きしない）
            return dest
        except FileExistsError:
            continue
    raise RemedyError("写しの名前が空いていません（同じ名前の写しが多すぎます）。古い写しを片付けてください")


def dummy_copy_task(args: dict) -> dict:
    """1つのファイルのダミー化した写しを作る（別プロセスで動く）。

    args: path・out_dir・options（ScanOptions）・book・types・ranks・mode・key・labels（前のファイルまでの記号の対応）・
    known（前のファイルまでに置き換えた値）・tmps（一時の名前の並び。親が決め、打ち切られたときは親が消す）
    戻り値: output（写しのパス。置き換える検出が無ければ None）・replaced（種類 → 件数）・swept（2回目の読みの件数）・
    remaining（検査し直しの要約）・notes・labels・known（次のファイルへ渡す）・mapping（[記号, 種類, 元の値]。want_map のときだけ）
    """
    path = args["path"]
    out_dir = args.get("out_dir") or None
    options: ScanOptions = args.get("options") or ScanOptions()
    book = args.get("book") or PasswordBook()
    mode = args.get("mode") or DEFAULT_MODE
    if mode not in DUMMY_MODES:
        raise RemedyError("ダミーの作り方が正しくありません")
    if not os.path.isfile(_long(path)):
        raise RemedyError("ファイルが見つかりません（フォルダではなくファイルを指定してください）")
    if out_dir and not os.path.isdir(_long(out_dir)):
        raise RemedyError(f"出力先のフォルダ（{out_dir}）が見つかりません")
    got = collect_task({"path": path, "options": options, "book": book})
    problem = unsupported_reason("dummy", path, got)
    if problem:
        if problem == "この形式では選べない方法です" or problem.startswith("この形式の中身の書き換えには"):
            problem = f"この形式はダミー化に対応していません（対応: {SUPPORTED_TEXT}）"
        raise RemedyError(problem)
    sel = select_from_args(got["positions"], args)
    maker = DummyMaker(mode, key=args.get("key"), labels=args.get("labels"))
    maker.known.update(args.get("known") or {})
    maker.clear_formula_cache = True
    orig_sha = got["source"].get("sha256")
    if not orig_sha or sha256_file(path) != orig_sha:
        raise RemedyError("読んでいる間に元のファイルが変わりました。もう一度お試しください")
    if not sel.detections and not sweep_patterns(maker.known):
        return _result(None, {}, None, [], 0, maker, args, mode)
    tmps = list(args.get("tmps") or [])

    def next_tmp() -> str:
        return tmps.pop(0) if tmps else new_tmp_path(output_name(path, out_dir))

    made: list[str] = []  # この中で作った一時のファイル（失敗したら全部消す。成功したら最後の1つだけが写しになる）
    try:
        notes: list[str] = []
        source = path  # 検出が無くても、前のファイルで置き換えた値が出てくるかもしれない
        if sel.detections:
            made.append(next_tmp())
            stats = rewrite_file(
                path, made[-1], got["layout"], "dummy", sel, maker, path, passwords=book.candidates_for(path)
            )
            notes = stats.pop("notes", None) or []
            fsync_path(made[-1])
            source = made[-1]
        # 2回目の読み: 置き換えた値（前のファイルの分も）が、検出の規則に当たらない形でほかの所にも出ていれば置き換える
        # （例: 氏名の列の「山田太郎」を置き換えたあとに、備考の「山田太郎の後任」に残る分）
        swept = 0
        patterns = sweep_patterns(maker.known)
        if patterns:
            rules = [{"name": SWEEP_RULE, "pattern": p, "confidence": "high"} for p in patterns]
            got2 = collect_task({"path": source, "options": replace(options, custom_rules=rules), "book": book})
            sel2 = select_positions(got2["positions"], types={CUSTOM_TYPE})
            if got2["status"] != Status.SCANNED.value:
                notes.append("見つけた値のほかの出現を探し直せませんでした（書き換えたファイルを読み直せなかったため）")
            elif sel2.detections:
                made.append(next_tmp())
                rewrite_file(
                    source, made[-1], got2["layout"], "dummy", sel2, maker, path, passwords=book.candidates_for(path)
                )
                fsync_path(made[-1])
                swept = count_spans(sel2)[CUSTOM_TYPE]
                source = made[-1]
        if source == path:
            return _result(None, {}, None, notes, 0, maker, args, mode)
        cleaned = scrub_parts(source, got["layout"], next_tmp, maker)
        if cleaned:
            made.append(cleaned)
            source = cleaned
        remaining = _verify_new_file(source, options, args, sorted(maker.produced), book)
        stem, renamed = replace_known(os.path.splitext(os.path.basename(path))[0], maker)
        dest = _place(source, path, out_dir, stem if renamed else None)
        if renamed:
            notes.append("ファイル名に入っていた値も、写しの名前ではダミーに置き換えました")
    except BaseException:
        for t in made:
            _discard_new(t)
        raise
    for t in made:
        if t != source:
            _discard_new(t)
    return _result(dest, count_spans(sel), remaining, notes, swept, maker, args, mode)


def count_spans(sel) -> dict[str, int]:
    """種類ごとの置き換えた値の数（同じ場所を2つの規則・確度で拾ったものは1つに数える）。"""
    seen: dict[str, set] = {}
    for (sheet, pii_type, _rank), arr in sel.groups.items():
        s = seen.setdefault(pii_type, set())
        s.update((sheet, arr[i], arr[i + 1], arr[i + 2], arr[i + 3]) for i in range(0, len(arr), 4))
    return {t: len(s) for t, s in seen.items()}


# 写しで空にする欄（人の名前が入っていることが多い）。core.xml の作成者・最終更新者、app.xml の会社・管理者
_CORE_PROPS = ("creator", "lastModifiedBy")
_APP_PROPS = ("Company", "Manager")
OOXML_LAYOUTS = ("xlsx", "docx", "pptx")
# 部品の中の、人の名前が入る属性・要素（コメント・変更履歴の作成者、コメントを書いた人の一覧）
_RE_AUTHOR_ATTR = re.compile(r'\b((?:w|w15):(?:author|initials)|displayName|userId)="[^"]*"')
_RE_AUTHOR_ELEM = re.compile(r"(<((?:\w+:)?)author\b[^>]*>).*?(</\2author>)", re.S)
_RE_PPT_AUTHOR = re.compile(r'\b(name|initials)="[^"]*"')
PDF_TEXT_KEYS = ("title", "subject", "keywords")
PDF_META_KEYS = ("title", "subject", "keywords", "creator", "producer", "creationDate", "modDate", "trapped")


def replace_known(text: str, maker: DummyMaker, skip_digits: bool = False) -> tuple[str, int]:
    """文字列の中の、置き換えた値（maker.known）の出現をダミーに置き換える。（新しい文字列, 置き換えた数）を返す。

    skip_digits なら数字だけの値（口座番号など）は当てない（XML の部品では、画像の寸法などの数の属性に当たって
    ファイルを壊すことがあるため）。
    """
    count = 0

    def sub(m: re.Match) -> str:
        nonlocal count
        count += 1
        return maker.make(CUSTOM_TYPE, m.group(0))

    for pattern in sweep_patterns(maker.known, skip_digits=skip_digits):
        text = re.sub(pattern, sub, text, flags=re.IGNORECASE)
    return text, count


# XML の数字の文字参照（openpyxl などは数式・属性の日本語を「&#23665;」の形で書く）。当てる前に字へ戻す
_RE_CHAR_REF = re.compile(r"&#(x[0-9A-Fa-f]+|[0-9]+);")
_XML_SPECIAL = set("<>&\"'")
EMBED_EXTS = (".xlsx", ".xlsm", ".docx", ".docm", ".pptx", ".pptm")
MAX_EMBED_DEPTH = 3


def _unescape_char_refs(xml: str) -> str:
    def back(m: re.Match) -> str:
        ref = m.group(1)
        try:
            ch = chr(int(ref[1:], 16) if ref[0] in "xX" else int(ref))
        except (ValueError, OverflowError):
            return m.group(0)
        return m.group(0) if ch in _XML_SPECIAL or ord(ch) < 0x20 else ch

    return _RE_CHAR_REF.sub(back, xml)


def scrub_ooxml_bytes(data: bytes, maker: DummyMaker, depth: int = 0) -> bytes | None:
    """OOXML（zip）の中身を片付けた新しいバイト列。変えるものが無ければ None。

    すべての XML の部品の、置き換えた値をダミーに置き換え、作成者の欄を空にする。グラフの元データなどの
    埋め込みの xlsx・docx・pptx は、中まで入って同じことをする。
    """
    import io
    import zipfile

    try:
        zin = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        return None
    with zin:
        changed: dict[str, bytes] = {}
        for info in zin.infolist():
            name = info.filename
            if name.lower().endswith(EMBED_EXTS) and depth < MAX_EMBED_DEPTH:
                inner = scrub_ooxml_bytes(zin.read(info), maker, depth + 1)
                if inner is not None:
                    changed[name] = inner
                continue
            if not name.endswith((".xml", ".rels")):
                continue
            base = _unescape_char_refs(zin.read(info).decode("utf-8", errors="surrogateescape"))
            new = base
            keys = _CORE_PROPS if name == "docProps/core.xml" else _APP_PROPS if name == "docProps/app.xml" else ()
            for k in keys:
                new = re.sub(rf"(<((?:\w+:)?){k}\b[^>]*>).*?(</\2{k}>)", r"\1\3", new, flags=re.S)
            if name.startswith("word/"):
                new = _RE_AUTHOR_ATTR.sub(r'\1=""', new)
            elif name.startswith("xl/comments") or name.startswith("xl/persons/"):
                new = _RE_AUTHOR_ELEM.sub(r"\1\3", _RE_AUTHOR_ATTR.sub(r'\1=""', new))
            elif name == "ppt/commentAuthors.xml":
                new = _RE_PPT_AUTHOR.sub(r'\1=""', new)
            new, _n = replace_known(new, maker, skip_digits=True)
            # 文字参照を戻しただけで中身が変わらない部品は、元のバイト列のまま残す
            if new != base:
                changed[name] = new.encode("utf-8", errors="surrogateescape")
        if not changed:
            return None
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w") as zout:
            for info in zin.infolist():
                body = changed.get(info.filename)
                zi = zipfile.ZipInfo(info.filename, info.date_time)
                zi.compress_type = info.compress_type
                zi.external_attr = info.external_attr
                zout.writestr(zi, body if body is not None else zin.read(info))
        return out.getvalue()


def scrub_parts(src: str, layout: str, next_tmp, maker: DummyMaker) -> str | None:
    """検出の読み方では届かない部品に残った値と、人の名前が入る欄を片付けた新しいファイルを作る。

    - xlsx・docx・pptx: 作成者・最終更新者・会社・管理者、コメントや変更履歴の作成者を空にする。すべての XML の部品
      （文書のプロパティの題・コメントの本文・リンク先の mailto・数式・シート名など）と、埋め込みの xlsx・docx・pptx
      （グラフの元データなど）の中の、置き換えた値をダミーに置き換える
    - PDF: 文書情報の作成者を空にし、題・件名・キーワードの中の置き換えた値を置き換え、XMP を取り除く
      （暗号化した PDF は保存し直さない）
    変えるものが無ければ None（src をそのまま使う）。新しいファイルは next_tmp() の名前で作る。
    """
    if layout in OOXML_LAYOUTS:
        with open(_long(src), "rb") as f:
            new = scrub_ooxml_bytes(f.read(), maker)
        if new is None:
            return None
        dst = next_tmp()
        with open(_long(dst), "wb") as f:
            f.write(new)
        fsync_path(dst)
        return dst
    if layout == "pdf":
        import pymupdf as fitz

        doc = fitz.open(_long(src))
        try:
            meta = doc.metadata or {}
            if doc.needs_pass or meta.get("encryption"):
                return None
            new_meta = {k: v for k, v in meta.items() if k in PDF_META_KEYS}
            new_meta["author"] = ""
            for k in PDF_TEXT_KEYS:
                if new_meta.get(k):
                    new_meta[k] = replace_known(new_meta[k], maker)[0]
            has_xmp = bool(doc.get_xml_metadata())
            if not has_xmp and not meta.get("author") and all(new_meta.get(k) == meta.get(k) for k in PDF_TEXT_KEYS):
                return None
            doc.set_metadata(new_meta)
            if has_xmp:
                doc.del_xml_metadata()  # XMP の作成者・題などに元の値が残らないように丸ごと外す
            dst = next_tmp()
            doc.save(_long(dst), garbage=4, deflate=True)
        finally:
            doc.close()
        fsync_path(dst)
        return dst
    return None


def _result(dest, replaced, remaining, notes, swept, maker: DummyMaker, args: dict, mode: str) -> dict:
    mapping = []
    if args.get("want_map") and mode == "label":
        mapping = [[lab, detectors.PII_TYPES.get(t, t), v] for lab, (t, v) in maker.originals.items()]
    return {
        "output": dest,
        "replaced": replaced,
        "swept": swept,
        "remaining": remaining,
        "notes": notes,
        "labels": maker.labels,
        "known": maker.known,
        "mapping": mapping,
    }


# 漢字の範囲（chr で組む。互換漢字を字のまま書くと、道具によっては別の字に置き換わって範囲が化けるため）
_KANJI = "".join(f"{chr(a)}-{chr(b)}" for a, b in ((0x3400, 0x4DBF), (0x4E00, 0x9FFF), (0xF900, 0xFAFF))) + "々〆ヶ"
# 氏名の直後に漢字が続いても当ててよい語（敬称・肩書き・役・宛て先・書き手の印）。頭の「副」も許す（「副部長」）
_NAME_FOLLOWERS = (
    "様|殿|氏|君|宛|さん|ちゃん|くん|先生|先輩|後輩|嬢|夫人|女史|夫妻|一家|"
    "部長|課長|係長|社長|会長|次長|室長|店長|所長|支店長|工場長|局長|本部長|事業部長|議長|委員長|委員|"
    "主任|主査|主幹|係|専務|常務|取締役|執行役員|監査役|相談役|顧問|代表|理事|"
    "教授|准教授|講師|教諭|医師|看護師|議員|弁護士|税理士|司法書士|行政書士|監督|選手|担当|"
    "作成|著|記|編|訳|主催|事務所|商店|代理|"
    # 「方」「家」は「高橋誠方式」「山田太郎家具」のように語の頭にもなるので、後ろが漢字でないときだけ
    f"方(?![{_KANJI}])|家(?![{_KANJI}])"
)
# ひらがなだけの氏名の直後にひらがなが続いても当ててよい語（助詞・ひらがなで書いた敬称）
_HIRA_NAME_FOLLOWERS = "さま|せんせい|から|より|まで|の|は|が|を|に|へ|と|も|や|で"


def sweep_pattern_of(pii_type: str, value: str) -> str | None:
    """置き換えた値1つのほかの出現を探す正規表現（短すぎる値は偶然の一致が多いので None）。

    - 氏名は字のあいだの空白の有無を問わない（「山田太郎」と「山田 太郎」）。直後が漢字のときは、敬称・肩書きの語
      （「氏」「部長」「宛」など）だけ当て、それ以外は当てない（「田中一」が「田中一郎」の頭に当たらないように）。
      直前は問わない（「担当山田太郎」も当てる。漏らすより置き換えすぎのほうが安全）
    - 頭・末尾が英数字の値は、前後が英数字なら当てない（口座番号「1234567」が金額「81234567」の中に当たらないように）。
      メールアドレスは前の「.」「+」「_」「-」も続きとみなし、ドメインの「.」と「。」を同じに当てる
    """
    norm = detectors.normalize(value).strip()
    compact = re.sub(r"\s+", "", norm)
    if len(compact) < MIN_SWEEP_LEN:
        return None
    if pii_type == "name":
        body = r"\s?".join(re.escape(c) for c in compact)
        # ひらがな・カタカナだけの名前は、前後が同じ種類のかなの所に当てない（「さとう」を「おさとう」「さとうきび」に、
        # 「サトウ」を「サトウキビ」に当てない）。後ろの敬称の語（「さとうさん」）と、ひらがなの名前の後ろの助詞・ひらがなの
        # 敬称（「さとうの件」「さとうさまへ」）は当てる（漏らすより置き換えすぎのほうが安全。「さとうを入れる」も当たる）
        for kana, more in (("ぁ-ゖー", f"|{_HIRA_NAME_FOLLOWERS}"), ("ァ-ヺー", "")):
            if re.fullmatch(rf"[{kana}・]+", compact):
                return rf"(?<![{kana}]){body}(?:(?=\s?(?:{_NAME_FOLLOWERS}{more}))|(?![{kana}{_KANJI}]))"
        return rf"{body}(?:(?=\s?副?(?:{_NAME_FOLLOWERS}))|(?![{_KANJI}]))"
    body = re.escape(norm)
    if "@" in norm:
        # メールのドメインの「.」と句点「。」は同じに当てる（「taro@example。co。jp」を先に覚えても、mailto などの
        # 「taro@example.co.jp」を置き換える。許可リスト・異なる値の数えでも同じ値に寄せている）
        local, _, domain = norm.rpartition("@")
        body = re.escape(local) + "@" + "[.。]".join(re.escape(p) for p in re.split("[.。]", domain))
    if norm[0].isascii() and norm[0].isalnum():
        body = (r"(?<![0-9A-Za-z._+\-])" if "@" in norm else r"(?<![0-9A-Za-z])") + body
    if norm[-1].isascii() and norm[-1].isalnum():
        body += r"(?![0-9A-Za-z])"
    return body


def sweep_patterns(known: dict, skip_digits: bool = False) -> list[str]:
    """置き換えた値のほかの出現を探す正規表現の並び（SWEEP_CHUNK 個ずつの選択肢にまとめる。値を切り捨てない）。

    skip_digits なら、数字だけの値（区切りの記号を除いて数字だけのもの）を含めない。
    """
    pats = sorted(
        {
            p
            for t, v in known.values()
            if not (skip_digits and re.fullmatch(r"[\d\s\-]+", detectors.normalize(v)))
            and (p := sweep_pattern_of(t, v))
        },
        key=len,
        reverse=True,
    )
    return ["|".join(pats[i : i + SWEEP_CHUNK]) for i in range(0, len(pats), SWEEP_CHUNK)]


def run_in_process(args: dict, timeout: int) -> dict:
    """dummy_copy_task を別プロセス（検査と同じ pebble・メモリ上限）で走らせる。"""
    from pebble import ProcessPool
    from pebble.common import ProcessExpired

    from .procguard import plan_workers, worker_init

    _, memory_limit = plan_workers(1)
    ctx = multiprocessing.get_context("spawn")
    try:
        with ProcessPool(
            max_workers=1, max_tasks=1, context=ctx, initializer=worker_init, initargs=(memory_limit,)
        ) as pool:
            return pool.schedule(dummy_copy_task, args=(args,), timeout=timeout).result()
    except (FutureTimeout, TimeoutError):
        limit = f"{timeout // 60} 分" if timeout >= 60 and timeout % 60 == 0 else f"{timeout} 秒"
        raise RemedyError(f"時間制限（{limit}）を超えたため打ち切りました（写しは作っていません）") from None
    except ProcessExpired:
        raise RemedyError("途中でプロセスが終了しました（メモリ不足・壊れたファイルの可能性）") from None


def inline_runner(args: dict, timeout: int) -> dict:
    """別プロセスにせず、このプロセスの中で走らせる（試験用）。"""
    return dummy_copy_task(args)


def make_dummy_copies(
    paths: list[str],
    *,
    types=None,
    ranks=None,
    mode: str = DEFAULT_MODE,
    out_dir: str | None = None,
    save_map: bool = False,
    map_path: str | None = None,
    options: ScanOptions | None = None,
    book: PasswordBook | None = None,
    timeout: int = DEFAULT_TIMEOUT,
    runner=None,
    progress=None,
) -> dict:
    """ファイルを1つずつダミー化した写しにする。1つが失敗しても残りは続ける。

    戻り値: {"results": [{path, output, replaced, remaining, notes, error}], "map_path": 対応表のパスか None}
    progress は (何番目, 全部の数, パス) を受ける関数（コマンドの経過の表示に使う）。
    """
    if mode not in DUMMY_MODES:
        raise RemedyError("ダミーの作り方が正しくありません")
    if save_map and mode != "label":
        raise RemedyError("対応表を残せるのは、作り方が「人名A」の形（記号）のときだけです")
    if timeout <= 0:
        raise RemedyError("時間制限は 1 秒以上にしてください")
    # 対応表の置き場は、走らせる前に決めて確かめる（写しを作り終えてから断らない）
    map_target = resolve_map_path(map_path, paths) if save_map else None
    runner = runner or run_in_process
    key = os.urandom(32)  # 「同じ値は同じダミー」の鍵（このまとまりの中だけで使い、保存しない）
    labels: dict = {}
    known: dict = {}  # 置き換えた値（後のファイルでも、同じ値のほかの出現を置き換えるため）
    mapping: list[list[str]] = []
    results = []
    for i, path in enumerate(paths, 1):
        if progress:
            progress(i, len(paths), path)
        abs_path = os.path.abspath(path)
        # 一時の名前は親が決める（時間切れで子のプロセスを止めたときも、親が確実に消せるように）
        tmps = [new_tmp_path(output_name(abs_path, out_dir)) for _ in range(TMP_NAMES)]
        args = {
            "path": abs_path,
            "out_dir": out_dir,
            "options": options or ScanOptions(),
            "book": book,
            "types": types,
            "ranks": ranks,
            "mode": mode,
            "key": key,
            "labels": labels,
            "known": known,
            "want_map": save_map,
            "tmps": tmps,
        }
        try:
            got = runner(args, timeout)
        except RemedyError as e:
            results.append({"path": path, "output": None, "error": str(e)})
            continue
        except Exception as e:  # noqa: BLE001  1つの失敗で、ほかのファイルを止めない
            results.append({"path": path, "output": None, "error": f"写しを作れませんでした（{type(e).__name__}）"})
            continue
        finally:
            for t in tmps:
                _discard_new(t)  # 写しになったものは改名済みで残っていない。残っているのは途中の一時のファイルだけ
        labels = got.pop("labels", labels)
        known = got.pop("known", known)
        mapping = _merge_mapping(mapping, got.pop("mapping", None) or [])
        results.append({"path": path, "error": None, **got})
    written = None
    map_error = None
    if map_target and mapping:
        try:
            written = write_mapping(mapping, map_target)
        except RemedyError as e:
            map_error = str(e)  # 写しはできているので、結果は返す
    return {"results": results, "map_path": written, "map_error": map_error}


def _merge_mapping(old: list[list[str]], new: list[list[str]]) -> list[list[str]]:
    seen = {row[0] for row in old}
    return old + [row for row in new if row[0] not in seen]


def resolve_map_path(map_path: str | None, paths: list[str]) -> str:
    """対応表の置き場を決める。省けば最初の元のファイルと同じフォルダ（写しを置くフォルダ＝AI へ渡すフォルダには置かない）。
    フォルダを渡されたらその中に既定の名前で置く。既にあるファイルは断る（上書きしない）。"""
    name = f"{MAP_PREFIX}_{time.strftime('%Y%m%d-%H%M%S')}.csv"
    if not map_path:
        target = os.path.join(os.path.dirname(os.path.abspath(paths[0])), name) if paths else name
    elif os.path.isdir(map_path):
        target = os.path.join(map_path, name)
    else:
        target = map_path
    if os.path.exists(_long(target)):
        raise RemedyError(f"対応表の置き場に同じ名前のファイルがあります（{target}）。上書きはしません")
    folder = os.path.dirname(os.path.abspath(target))
    if not os.path.isdir(folder):
        raise RemedyError(f"対応表を置くフォルダ（{folder}）が見つかりません")
    return target


def write_mapping(rows: list[list[str]], path: str) -> str:
    """対応表を CSV（Excel で開ける UTF-8 の BOM つき）に書く。既にあるファイルは上書きしない。"""
    try:
        with open(_long(path), "x", encoding="utf-8-sig", newline="") as f:
            w = csv.writer(f)
            w.writerow(["ダミー", "種類", "元の値"])
            w.writerows(rows)
    except FileExistsError:
        raise RemedyError(f"対応表の置き場に同じ名前のファイルがあります（{path}）。上書きはしません") from None
    except OSError as e:
        raise RemedyError(f"対応表を書けませんでした（{type(e).__name__}）") from None
    return path


def describe_result(r: dict) -> str:
    """結果1件を、人が読む1行にする（コマンドの表示に使う。値は含めない）。"""
    name = os.path.basename(r["path"])
    if r.get("error"):
        return f"× {name}: {r['error']}"
    if not r.get("output"):
        return f"－ {name}: {NOTHING_FOUND}"
    parts = [f"{detectors.PII_TYPES.get(t, t)} {n:,} 件" for t, n in sorted(r["replaced"].items(), key=lambda x: -x[1])]
    if r.get("swept"):
        parts.append(f"見つけた値のほかの出現 {r['swept']:,} 件")
    line = f"○ {name} → {os.path.basename(r['output'])}（置き換え: {'・'.join(parts)}）"
    left = (r.get("remaining") or {}).get("selected", 0)
    if left:
        line += f"\n   ！ 選んだ種類の検出が写しに {left:,} 件残っています。渡す前に開いて確かめてください"
    return line
