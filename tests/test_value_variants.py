"""値の書き方の揺れの試験（括弧で区切る携帯・語で書く郵便番号・1字の元号・年が後ろの日付・郡部の番地・
「（普）」の口座・ゆうちょの記号と番号・人を指す語＋名前）。

2026-11-16 に、書き方を変えた 113 通りを検出器に通して取りこぼした形を直した。直さなかった形（フリーダイヤル・
年の無い誕生日・英字だけの名前・敬称の前の空白）は、末尾の試験で拾わないことを押さえる。「[at]」で書くアドレスは
2026-12-09 に拾うようにした（tests/test_detectors.py の test_email_at_word_*）。住所の値が「一丁目2」で切れて
「番3号」が外に残るのも同じ日に直した（test_address_*）。
値はすべて架空（住所は実在しない番地）。Rust 拡張があれば Rust の経路、無ければ Python の経路を試す
（両者の一致は tests/test_rust_equivalence.py の SEEDS が確かめる）。
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from pii_checker import detectors, remedy_write  # noqa: E402
from pii_checker.detectors import Confidence, detect, normalize  # noqa: E402
from pii_checker.remedy_write import DummyMaker  # noqa: E402


def found(text: str, header: str | None = None) -> dict[str, tuple[str, str]]:
    """種類 → (確度, 値)。"""
    return {h.pii_type: (h.confidence.value, h.value) for h in detect(normalize(text), header)}


@pytest.mark.parametrize(
    "text, value",
    [
        ("090(1234)5678", "090(1234)5678"),
        ("０９０（１２３４）５６７８", "090(1234)5678"),
        ("(090)1234-5678", "(090)1234-5678"),
        ("携帯 (080) 1234 5678", "(080) 1234 5678"),
    ],
)
def test_mobile_with_parentheses(text, value):
    assert found(text)["phone"] == ("medium", value)


@pytest.mark.parametrize("text", ["郵便番号 100-0005", "郵便番号：1000005", "郵便番号:１００－０００５"])
def test_postal_code_after_label(text):
    conf, value = found(text)["postal_code"]
    assert conf == "medium"
    assert value.replace("-", "") == "1000005"


def test_postal_label_needs_seven_digits():
    assert "postal_code" not in found("郵便番号 1234-5678")
    assert "postal_code" not in found("郵便番号 100-00056")


@pytest.mark.parametrize("text", ["生年月日 昭60.4.1", "生年月日：平2年12月24日", "生年月日 令3.5.6"])
def test_one_letter_era_with_birth_word(text):
    assert found(text)["birthdate"][0] == "high"


def test_one_letter_era_without_birth_word_is_not_birthdate():
    # 語の無い和暦の日付を 低 で拾うのは「昭和」「平成」「大正」と S・T・H だけ
    assert "birthdate" not in found("最大1.2.3 の版")
    assert "birthdate" not in found("昭60.4.1")
    assert found("昭和60年4月1日")["birthdate"][0] == "low"


@pytest.mark.parametrize("text", ["Date of Birth: 01/04/1985", "DOB 4/1/1985", "生年月日 01.04.1985"])
def test_year_last_date_with_birth_word(text):
    assert found(text)["birthdate"][0] == "high"


def test_year_last_date_in_birth_column():
    assert found("01/04/1985", "生年月日")["birthdate"][0] == "high"


def test_year_last_date_without_birth_word_is_not_birthdate():
    assert "birthdate" not in found("更新日 01/04/1985")


@pytest.mark.parametrize(
    "text, value",
    [
        ("長野県北佐久郡軽井沢町大字軽井沢9999", "長野県北佐久郡軽井沢町大字軽井沢9999"),
        ("沖縄県島尻郡与那原町字与那原999", "沖縄県島尻郡与那原町字与那原999"),
        ("長野県北佐久郡軽井沢町大字軽井沢9999-9", "長野県北佐久郡軽井沢町大字軽井沢9999-9"),
        # 大字の後に小字が続くもの（最後の「字」でなく大字の側を見る）
        ("神奈川県足柄下郡箱根町大字湯本字上原123", "神奈川県足柄下郡箱根町大字湯本字上原123"),
    ],
)
def test_rural_address_with_aza(text, value):
    assert found(text)["address"][1] == value


def test_aza_in_prose_is_not_address():
    # 字の名にひらがなを許すと「小字の1件」を番地と読んでいた
    assert "address" not in found("「湯前」は福島県石川町の小字の1件だけ")
    # 字の直前が市区町村郡でないもの（「文字」「最大字数」）は番地の字ではない
    assert "address" not in found("東京都千代田区の文字コード1")
    assert "address" not in found("東京都千代田区で使う最大字数100")
    assert found("沖縄県那覇市字安里999")["address"][1] == "沖縄県那覇市字安里999"


@pytest.mark.parametrize(
    "text, value",
    [
        # 住所の式は最初の丁目で止まり「一丁目2」で切れていた（「番3号」が値の外に残り、伏せても番地が読めた）
        ("住所: 東京都千代田区丸の内一丁目2番3号", "東京都千代田区丸の内一丁目2番3号"),
        ("東京都千代田区丸の内一丁目2番3号の山田様", "東京都千代田区丸の内一丁目2番3号"),
        ("東京都千代田区丸の内1丁目2番地3", "東京都千代田区丸の内1丁目2番地3"),
        ("東京都千代田区丸の内一丁目二番三号", "東京都千代田区丸の内一丁目二番三号"),
        ("東京都千代田区丸の内六丁目10番1号", "東京都千代田区丸の内六丁目10番1号"),
        ("東京都千代田区丸の内2丁目7番2号 ビル3F", "東京都千代田区丸の内2丁目7番2号"),
        ("東京都千代田区丸の内1丁目2番3号室", "東京都千代田区丸の内1丁目2番3号"),
        ("東京都千代田区丸の内一丁目2番3号-401", "東京都千代田区丸の内一丁目2番3号-401"),
        ("東京都千代田区丸の内１丁目２番３号", "東京都千代田区丸の内1丁目2番3号"),
        ("千代田区丸の内一丁目2番3号", "千代田区丸の内一丁目2番3号"),
        # 見えない字の区切りの後ろに電話が続くもの（元の本文を探す窓の経路）
        ("東京都千代田区丸の内一丁目2番3号​電話03-1234-5678", "東京都千代田区丸の内一丁目2番3号"),
    ],
)
def test_address_value_reaches_ban_and_go(text, value):
    assert found(text)["address"][1] == value


@pytest.mark.parametrize(
    "text, value",
    [
        # 漢数字は単位つきのときだけ伸ばす。単位の無い数は「番」「番地」の直後だけ
        ("東京都千代田区丸の内一丁目の三人", "東京都千代田区丸の内一丁目"),
        ("東京都千代田区丸の内一丁目2番3号2024年入居", "東京都千代田区丸の内一丁目2番3号"),
        ("東京都千代田区丸の内1丁目2番 電話03-1234-5678", "東京都千代田区丸の内1丁目2番"),
        ("東京都千代田区丸の内一丁目2番2024年4月入居", "東京都千代田区丸の内一丁目2番"),
        ("東京都千代田区丸の内1丁目2番地03-1234-5678", "東京都千代田区丸の内1丁目2番地"),
        ("東京都千代田区丸の内1丁目2番地09012345678", "東京都千代田区丸の内1丁目2番地"),
        ("東京都千代田区丸の内一丁目2番目の家", "東京都千代田区丸の内一丁目2"),
        ("東京都千代田区丸の内1丁目2番線", "東京都千代田区丸の内1丁目2"),
        ("東京都千代田区丸の内一丁目2番2024-04-01入居", "東京都千代田区丸の内一丁目2番"),
        ("東京都千代田区丸の内一丁目2番2024/04/01入居", "東京都千代田区丸の内一丁目2番"),
        ("東京都千代田区丸の内1丁目2番地1980-01-02", "東京都千代田区丸の内1丁目2番地"),
        ("東京都千代田区丸の内一丁目2番12:00集合", "東京都千代田区丸の内一丁目2番"),
        ("東京都千代田区丸の内一丁目2番3人", "東京都千代田区丸の内一丁目2番"),
    ],
)
def test_address_tail_stops_at_non_address(text, value):
    assert found(text)["address"][1] == value


@pytest.mark.parametrize(
    "text", ["東京都千代田区の文字コード1番目を見る", "東京都千代田区の文字コード1号", "大阪府大阪市の文字列3番地"]
)
def test_aza_shape_is_not_extended_into_address(text):
    # 「字＋数」の誤った形は伸ばす前の値で落とす（伸ばした「1番」で番地ありと読まない）
    assert "address" not in found(text)


@pytest.mark.parametrize(
    "text, value",
    [
        # 「四番町」「一番町」は町名。住所の式の「番」で止まり「…四番」で切れて、番地がまるごと値の外だった
        ("住所: 東京都千代田区四番町5番地9", "東京都千代田区四番町5番地9"),
        ("住所: 東京都千代田区六番町1-2 山田様", "東京都千代田区六番町1-2"),
        ("宮城県仙台市青葉区一番町1丁目2番3号", "宮城県仙台市青葉区一番町1丁目2番3号"),
        ("宮城県仙台市青葉区一番町一丁目2番3号", "宮城県仙台市青葉区一番町一丁目2番3号"),
        ("愛媛県松山市二番町3丁目4番5号", "愛媛県松山市二番町3丁目4番5号"),
        ("東京都港区麻布十番1-2-3", "東京都港区麻布十番1-2-3"),
        ("宮城県仙台市青葉区北二番丁1-2-3", "宮城県仙台市青葉区北二番丁1-2-3"),
        # 番町のすぐ後ろが番地でなければ前と同じ（町名と番地のあいだの本文や、後ろの別の住所を呑まない）
        ("東京都千代田区四番町の会議室", "東京都千代田区四番"),
        ("東京都千代田区四番町の会議室で2番目に発表", "東京都千代田区四番"),
        ("東京都千代田区四番町5年前の3番", "東京都千代田区四番"),
        ("東京都千代田区一番町内会の3丁目支部", "東京都千代田区一番"),
        # 番町のすぐ後ろの電話は別の1件（値は町名まで）
        ("東京都千代田区四番町03-1234-5678", "東京都千代田区四番町"),
        # 「番地の3」「番地ノ3」の枝番
        ("東京都千代田区九段南1丁目2番地の3", "東京都千代田区九段南1丁目2番地の3"),
        ("東京都千代田区九段南1丁目2番地ノ3 山田様", "東京都千代田区九段南1丁目2番地ノ3"),
        ("東京都千代田区九段南1丁目2番地の3人", "東京都千代田区九段南1丁目2番地"),
        ("東京都千代田区九段南1丁目2番地の2024年", "東京都千代田区九段南1丁目2番地"),
    ],
)
def test_address_value_past_bancho_town(text, value):
    assert found(text)["address"][1] == value


def test_bancho_does_not_swallow_next_address():
    """番町の後ろに続く別の住所をまたいで伸ばさない（2件は入れ子にならず別々）。"""
    text = "東京都千代田区四番町の東京都港区三田1番"
    values = sorted(h.value for h in detect(normalize(text)) if h.pii_type == "address")
    assert values == ["東京都千代田区四番", "東京都港区三田1番"]


def test_many_bancho_addresses_stay_fast():
    """番町の住所が何千行も並ぶ本文で、件数の二乗で遅くならない。"""
    text = "\n".join(["東京都千代田区四番町5番地9"] * 8000)
    t0 = time.perf_counter()
    values = [h.value for h in detect(normalize(text)) if h.pii_type == "address"]
    assert time.perf_counter() - t0 < 2.0
    assert len(values) == 8000 and set(values) == {"東京都千代田区四番町5番地9"}


def test_address_dummy_covers_ban_and_go():
    """伏せる対処は伸ばした値の全体を置き換え、「番3号」を残さない。"""
    text = "送り先：東京都千代田区丸の内一丁目２番３号の山田様"
    spans = [(h.start, h.end, h.pii_type) for h in detect(normalize(text)) if h.pii_type == "address"]
    assert spans
    out = remedy_write.replace_spans(text, spans, DummyMaker("fixed"))
    assert out == "送り先：＊＊＊の山田様"


@pytest.mark.parametrize(
    "text, value",
    [
        # 町名と番地のあいだに空白を置く書き方は、住所の式が空白を越えず0件だった
        ("住所: 東京都千代田区丸の内 1-2-3", "東京都千代田区丸の内 1-2-3"),
        ("東京都千代田区丸の内 1-2-3 丸の内ビル5F", "東京都千代田区丸の内 1-2-3"),
        ("東京都千代田区丸の内　１－２－３", "東京都千代田区丸の内 1-2-3"),
        ("東京都千代田区 丸の内 1-2-3", "東京都千代田区 丸の内 1-2-3"),
        ("神奈川県横浜市西区みなとみらい 2-3-1", "神奈川県横浜市西区みなとみらい 2-3-1"),
        ("埼玉県さいたま市浦和区高砂 3-15-1", "埼玉県さいたま市浦和区高砂 3-15-1"),
        ("北海道札幌市中央区北一条西 2-1", "北海道札幌市中央区北一条西 2-1"),
        ("東京都千代田区丸の内  1-2-3", "東京都千代田区丸の内  1-2-3"),  # 空白2つ
        ("東京都八王子市 みなみ野 1-2-3", "東京都八王子市 みなみ野 1-2-3"),
        ("東京都練馬区ひばりが丘 1-2-3", "東京都練馬区ひばりが丘 1-2-3"),
        ("長野県北佐久郡軽井沢町大字軽井沢 1323", "長野県北佐久郡軽井沢町大字軽井沢 1323"),
        # 見出し語の後ろでも住所は残る（見出し語が住所の頭まで取った氏名は外れる）
        ("宛先: 東京都千代田区丸の内 1-2-3 山田太郎", "東京都千代田区丸の内 1-2-3"),
        ("氏名: 山田太郎 東京都千代田区丸の内 1-2-3", "東京都千代田区丸の内 1-2-3"),
        ("東京都港区 山田太郎様方 1-2-3", "東京都港区 山田太郎様方 1-2-3"),
        # 「十番」を番地と読んで町名の途中で止まった住所は、空白の後ろの番地まで取った値に置き換える
        ("東京都港区麻布十番 1-2-3", "東京都港区麻布十番 1-2-3"),
        ("東京都千代田区丸の内 1-2-3号室", "東京都千代田区丸の内 1-2-3号"),
        # 丁目・番の後ろは前の直しと同じく伸ばす
        ("東京都千代田区丸の内 一丁目2番3号", "東京都千代田区丸の内 一丁目2番3号"),
        ("東京都新宿区西新宿 2丁目8-1", "東京都新宿区西新宿 2丁目8-1"),
        ("東京都千代田区丸の内 5番地", "東京都千代田区丸の内 5番地"),
        # 後ろの電話は別の1件
        ("東京都千代田区丸の内 1-2-3 03-1234-5678", "東京都千代田区丸の内 1-2-3"),
        # 空白の無い形は前と同じ式で拾う
        ("東京都千代田区丸の内1-2-3", "東京都千代田区丸の内1-2-3"),
    ],
)
def test_address_with_space_before_banchi(text, value):
    assert found(text)["address"][1] == value


@pytest.mark.parametrize(
    "text",
    [
        "東京都千代田区丸の内 03-1234-5678",  # 電話
        "東京都千代田区丸の内 2024-12-01 開催",  # 日付
        "東京都千代田区丸の内 2番目",
        "東京都港区の会議室 3-1",
        "東京都港区で 10-15名",
        "東京都港区まででした 1-2",
        "東京都港区の町内会 3-1",
        "大阪府の市場調査 2-3",
        "東京都内の市区町村 1-2",
        "京都府京都市 平成 3-4",
        "東京都港区 第3会議室 1-2",
        "東京都港区役所 1-2",
        "東京都港区 資料 2-3",
        "東京都港区 期間 2023-2024",
        "東京都港区 背番号 10番",
        "東京都港区 年齢 20-30",
        "東京都港区 芝公園 105-0011",  # 郵便番号の形
        "東京都港区 ありがとう 1-2",
        "東京都港区 山田太郎様 1-2-3",  # 氏名は別の1件
        # 数の後ろに単位が続くのは範囲・量
        "東京都港区 男性 20-29歳",
        "東京都港区 参加者 10-20名",
        "東京都港区 売上 100-200万円",
        "東京都港区 会場 10-12時",
        "長野県北佐久郡軽井沢町大字軽井沢 2024年",
        "長野県北佐久郡軽井沢町大字軽井沢 100人",
        # 町名の末尾が番号・年代の語
        "東京都港区 電話番号 1-234",
        "東京都港区 整理番号 12-345",
        "東京都港区 年代 20-30",
        # 3つ組でも単位が続けば範囲・時刻（式が「10-20」まで戻って単位の歯止めを抜けない）
        "東京都港区 調査 10-20-30代",
        "東京都港区赤坂 1-2-3:00",
        "長野県北佐久郡軽井沢町大字軽井沢 1323-1年",
        "東京都港区 版 1-2",
        "東京都港区ご担当 12-34",
    ],
)
def test_space_before_number_is_not_address(text):
    assert "address" not in found(text)


@pytest.mark.parametrize(
    "text, conf, needs_person",
    [
        # 空白の無い住所と同じく、施設の語の後ろは所在地（低）・手がかりが無ければ人の手がかり待ち
        ("ABC病院 東京都千代田区丸の内 1-2-3", Confidence.LOW, False),
        ("本社 東京都港区麻布十番 1-2-3", Confidence.LOW, False),
        ("東京都千代田区丸の内 1-2-3", Confidence.MEDIUM, True),
        ("自宅 東京都千代田区丸の内 1-2-3", Confidence.MEDIUM, False),
    ],
)
def test_spaced_address_is_classified_like_others(text, conf, needs_person):
    (h,) = [h for h in detect(normalize(text)) if h.pii_type == "address"]
    assert (h.confidence, h.needs_person) == (conf, needs_person)


def test_spaced_address_keeps_header_value():
    """「住所」の列の値は、列見出しで拾った検出（人の手がかり待ち）のまま残す。"""
    hits = [h for h in detect(normalize("東京都千代田区丸の内 1-2-3"), header="住所") if h.pii_type == "address"]
    assert len(hits) == 1 and hits[0].rule.startswith("列見出し")


def test_many_spaced_addresses_stay_fast():
    """空白で区切った住所と空白の無い住所が何千行も混じる本文で、件数の二乗で遅くならない。"""
    text = "\n".join(["東京都千代田区丸の内 1-2-3", "東京都港区三田1-2-3"] * 4000)
    t0 = time.perf_counter()
    values = [h.value for h in detect(normalize(text)) if h.pii_type == "address"]
    assert time.perf_counter() - t0 < 2.0
    assert len(values) == 8000


@pytest.mark.parametrize(
    "text, value",
    [
        # 番地を「の」や漢数字＋ダッシュでつなぐ書き方は、住所の式が丁目・番・号か「数-数」しか読まず0件だった
        ("送付先: 東京都千代田区丸の内1の2の3 まで", "東京都千代田区丸の内1の2の3"),
        ("送付先: 東京都千代田区丸の内一の二の三 まで", "東京都千代田区丸の内一の二の三"),
        ("送付先: 東京都千代田区丸の内一ー二ー三 まで", "東京都千代田区丸の内一ー二ー三"),
        ("送付先: 東京都千代田区丸の内一－二－三 まで", "東京都千代田区丸の内一-二-三"),
        ("送付先: 東京都千代田区丸の内一‐二‐三 まで", "東京都千代田区丸の内一‐二‐三"),
        ("住所 大阪府大阪市北区梅田３の１の１", "大阪府大阪市北区梅田3の1の1"),
        ("東京都港区六本木六ノ十ノ一", "東京都港区六本木六ノ十ノ一"),
        ("東京都三鷹市下連雀三の一の一", "東京都三鷹市下連雀三の一の一"),
        ("神奈川県横浜市西区みなとみらい2の3の1", "神奈川県横浜市西区みなとみらい2の3の1"),
        ("北海道札幌市中央区北一条西二の一の一", "北海道札幌市中央区北一条西二の一の一"),
        # 後ろの部屋番号は前の直しと同じく伸ばす・後ろの電話は別の1件
        ("東京都千代田区丸の内1の2の3-401", "東京都千代田区丸の内1の2の3-401"),
        ("東京都千代田区丸の内1の2の3 03-1234-5678", "東京都千代田区丸の内1の2の3"),
        # ハイフンの仲間はどれでもつなぐ（数学のマイナス・en ダッシュ・em ダッシュ）
        ("東京都千代田区丸の内一−二−三", "東京都千代田区丸の内一−二−三"),
        ("東京都千代田区丸の内一–二–三", "東京都千代田区丸の内一–二–三"),
        ("東京都千代田区丸の内一—二—三", "東京都千代田区丸の内一—二—三"),
        # 4つ目（部屋番号）まで値に含める
        ("東京都千代田区丸の内一ー二ー三ー四〇一", "東京都千代田区丸の内一ー二ー三ー四〇一"),
        ("東京都千代田区丸の内一の二の三の四", "東京都千代田区丸の内一の二の三の四"),
        # 丁目・ハイフンの後ろの「の数」も値に含める（RE_ADDRESS の値を伸ばす）
        ("東京都千代田区丸の内1丁目2の3", "東京都千代田区丸の内1丁目2の3"),
        ("東京都千代田区丸の内一丁目二の三", "東京都千代田区丸の内一丁目二の三"),
        ("東京都千代田区丸の内1-2の3", "東京都千代田区丸の内1-2の3"),
        ("東京都千代田区丸の内1丁目2の3人", "東京都千代田区丸の内1丁目2"),
        ("東京都千代田区丸の内1-2の会議室", "東京都千代田区丸の内1-2"),
        # 「の」の後ろが数・量・金額の続きなら伸ばさない
        ("東京都港区芝1-2の1か月", "東京都港区芝1-2"),
        ("東京都港区芝5-1-2の1つ目の建物", "東京都港区芝5-1-2"),
        ("東京都港区芝1-2の3,000円", "東京都港区芝1-2"),
        ("東京都港区芝三丁目一の二百", "東京都港区芝三丁目"),
        # 「から」は伸ばす・建物の中の位置（階・棟・出口の番号）は伸ばさない
        ("東京都港区芝1-2の3から徒歩5分", "東京都港区芝1-2の3"),
        ("東京都港区芝一丁目二の三から徒歩", "東京都港区芝一丁目二の三"),
        ("東京都港区芝1-2-3の2階", "東京都港区芝1-2-3"),
        ("大阪府大阪市北区梅田1-2-3の5番出口", "大阪府大阪市北区梅田1-2-3"),
    ],
)
def test_address_with_linked_banchi(text, value):
    assert found(text)["address"][1] == value


@pytest.mark.parametrize(
    "text",
    [
        "東京都の1の2の話",
        "東京都千代田区丸の内の一の話",
        "東京都港区の1の2の3",  # 町名が無い
        "東京都港区で一の二の三人",
        "東京都千代田区丸の内1の2の3歳",
        "東京都千代田区丸の内1の2",  # 2つだけは番地と決めない
        "東京都千代田区丸の内1の2の3の4の5",  # 5つは番地でない数の並び
        "大阪府大阪市の第一の二の三会議室",
        "東京都港区1の2の3",
        "東京都港区第一の二の三",
        # 条文・図表の番号
        "東京都港区条例第1の2の3条",
        "東京都千代田区規則第一の二の三",
        "東京都港区様式第1の2の3",
        "東京都港区別表1の2の3",
        "東京都港区図1の2の3参照",
        "東京都港区資料1の2の3",
        "東京都港区で会議1の2の3",
        "東京都港区内の店舗1の2の3",
        "東京都千代田区丸の内1の2の3条",
        # 町名の末尾が文書・設問・部屋の字・片仮名の語
        "東京都港区報告書1の2の3",
        "東京都港区要綱1の2の3",
        "東京都港区附則1の2の3",
        "東京都港区設問1の2の3",
        "東京都港区会議室1の2の3",
        "東京都中央区ガイドライン2の3の1",
        "東京都港区マニュアル1の2の3",
        "東京都港区要領1の2の3",
        "東京都港区通知1の2の3",
        "東京都港区目次1の2の3",
        "東京都港区回答一の二の三",
        # 長音でつないだ5つ以上の数（頭の数・長音を町名に吸い込まない）
        "東京都港区三田一ー二ー三ー四ー五ー六",
        "東京都港区三田ー一ー二ー三",
    ],
)
def test_linked_number_is_not_address(text):
    assert "address" not in found(text)


@pytest.mark.parametrize(
    "text, conf, needs_person",
    [
        ("ABC病院 東京都千代田区丸の内1の2の3", Confidence.LOW, False),
        ("東京都千代田区丸の内1の2の3", Confidence.MEDIUM, True),
        ("自宅 東京都千代田区丸の内一ー二ー三", Confidence.MEDIUM, False),
    ],
)
def test_linked_address_is_classified_like_others(text, conf, needs_person):
    (h,) = [h for h in detect(normalize(text)) if h.pii_type == "address"]
    assert (h.confidence, h.needs_person) == (conf, needs_person)


@pytest.mark.parametrize(
    "text, expected",
    [
        ("送り先：東京都千代田区丸の内1の2の3の山田様", "送り先：＊＊＊の山田様"),
        ("送り先：東京都千代田区丸の内一ー二ー三 山田様", "送り先：＊＊＊ 山田様"),
    ],
)
def test_linked_address_dummy_covers_whole_banchi(text, expected):
    spans = [(h.start, h.end, h.pii_type) for h in detect(normalize(text)) if h.pii_type == "address"]
    assert spans
    assert remedy_write.replace_spans(text, spans, DummyMaker("fixed")) == expected


def test_many_linked_addresses_stay_fast():
    """「の」でつないだ住所と空白で区切った住所が何千行も混じる本文で、件数の二乗で遅くならない。"""
    text = "\n".join(["東京都千代田区丸の内 1-2-3", "東京都港区三田1の2の3"] * 4000)
    t0 = time.perf_counter()
    values = [h.value for h in detect(normalize(text)) if h.pii_type == "address"]
    assert time.perf_counter() - t0 < 2.0
    assert len(values) == 8000


@pytest.mark.parametrize(
    "text",
    [
        "東京都千代田区丸の内1の2の3",
        "東京都千代田区丸の内一ー二ー三",
    ],
)
def test_linked_address_found_without_rust(text, monkeypatch):
    """Rust 版の式には無いので、Python の経路でも同じに拾う（両方の経路の後で足す）。"""
    monkeypatch.setattr(detectors, "_RUST", None)
    assert detectors._detect_plain(normalize(text), None)[0].value == text


@pytest.mark.parametrize(
    "text",
    [
        "生年月日の欄は最大1.2.3まで入力可",  # 「最大」の「大」を元号と読まない
        "誕生日会 公平5.10.20",
        "birthday 192.168.1.2000",  # IP アドレスの途中
        "生年月日 39.39.2000",  # 月日がありえない
        "生年月日 13.13.1985",
    ],
)
def test_birth_word_date_inside_other_words(text):
    assert "birthdate" not in found(text)


@pytest.mark.parametrize(
    "text", ["生年月日平2.12.24", "生年月日は昭60.4.1です", "誕生日は平2.12.24", "生年月日が昭60.4.1"]
)
def test_one_letter_era_right_after_birth_word(text):
    assert found(text)["birthdate"][0] == "high"


@pytest.mark.parametrize(
    "text",
    [
        "契約者 佐藤工業",
        "申請者 山口県",
        "契約者 中村病院",
        "申込者 松本市役所",
        "保護者 小林学園",
        "契約者 鈴木 名義",
        "申込者 佐藤 欄",
        "被保険者 山田 本人",
    ],
)
def test_person_word_before_organization_or_form_word(text):
    assert "name" not in found(text)


def test_person_word_before_weak_place_tail_is_low():
    # 「市」「町」は名の末尾（「浩市」）にも来るので落とさず 低
    assert found("申請者 松本市")["name"][0] == "low"


def test_bank_abbreviation_with_other_word_between():
    # 「(当)」は「当社」「当日」の略記にもなる。略記と7桁の間に語を挟むものは口座にしない
    assert "bank_account" not in found("(当)注文番号 1234567")
    assert found("口座 (普) 1234567")["bank_account"][0] == "high"


@pytest.mark.parametrize(
    "text",
    ["サンプル銀行 丸の内支店（普）1234567", "サンプル銀行 丸の内支店(当)1234567", "振込先 (普) 0009-123-1234567"],
)
def test_bank_account_abbreviated_type(text):
    assert found(text)["bank_account"][0] == "high"


def test_bank_abbreviation_amount_is_not_account():
    assert "bank_account" not in found("(普)残高 1234567円")


@pytest.mark.parametrize(
    "text",
    ["ゆうちょ 記号10120 番号12345671", "記号：10120 番号：1234561", "記号 19990、番号 12345671"],
)
def test_yucho_symbol_and_number(text):
    conf, value = found(text)["bank_account"]
    assert conf == "high"
    assert value.isdigit() and len(value) >= 6


def test_yucho_needs_its_symbol_shape():
    # 保険証の「記号 12 番号 345」や、1で始まり0で終わる5桁でない記号はゆうちょにしない
    assert "bank_account" not in found("保険証 記号 12 番号 345")
    assert "bank_account" not in found("記号 20120 番号 12345671")
    assert "bank_account" not in found("記号 10121 番号 12345671")


@pytest.mark.parametrize(
    "text, value",
    [
        ("申込者 山田太郎", "山田太郎"),
        ("契約者：佐藤花子", "佐藤花子"),
        ("保護者 鈴木 一郎", "鈴木 一郎"),
        ("被保険者 田中次郎", "田中次郎"),
        ("加入者　高橋三郎", "高橋三郎"),
        ("申請者:伊藤四郎", "伊藤四郎"),
    ],
)
def test_person_word_and_common_surname(text, value):
    assert found(text)["name"] == ("medium", value)


def test_person_word_needs_common_surname():
    # よくある姓で始まらない語（「申込者 変更手続き」）は名前にしない
    assert "name" not in found("申込者 変更手続き")
    assert "name" not in found("契約者 本人確認書類")


@pytest.mark.parametrize(
    "text",
    [
        "0120-123-456",  # フリーダイヤル（会社の番号）
        "誕生日 4月1日",  # 年の無い日付
    ],
)
def test_forms_left_out_on_purpose(text):
    assert not found(text)
