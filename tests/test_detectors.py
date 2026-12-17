"""検出規則の単体試験（見逃しと誤検出の両方）。"""

# 試験の住所は施設の公開所在地（例 東京都千代田区丸の内1-1-1）で、個人の住所ではない。人名・電話・メールはすべて架空

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from pii_checker.detectors import (  # noqa: E402
    EMAIL_KUTEN_RULE,
    detect,
    header_category,
    luhn_is_valid,
    mask_value,
    my_number_is_valid,
    normalize,
)


def types_of(text: str, header: str | None = None) -> dict[str, str]:
    return {h.pii_type: h.confidence.value for h in detect(normalize(text), header)}


def test_my_number_check_digit():
    assert my_number_is_valid("123456789018")
    assert not my_number_is_valid("123456789012")
    assert not my_number_is_valid("111111111111")


def test_luhn():
    assert luhn_is_valid("4111111111111111")
    assert not luhn_is_valid("4111111111111112")


@pytest.mark.parametrize(
    "text, expected",
    [
        ("携帯 090-1234-5678", "phone"),
        ("ＴＥＬ：０３－１２３４－５６７８", "phone"),
        ("(03)1234-5678", "phone"),
        ("+81 90-1234-5678", "phone"),
        ("taro.yamada@example.jp", "email"),
        ("〒100-0005", "postal_code"),
        ("東京都千代田区丸の内1-2-3", "address"),
        ("生年月日 1985年4月1日", "birthdate"),
        ("生年月日：昭和60年4月1日", "birthdate"),
        ("個人番号 1234 5678 9018", "my_number"),
        ("カード番号 4111-1111-1111-1111", "credit_card"),
        ("口座番号 普通 1234567", "bank_account"),
        ("免許証番号 123456789012", "drivers_license"),
        ("旅券番号 TK1234567", "passport"),
        ("基礎年金番号 1234-567890", "pension"),
        ("氏名：山田 太郎", "name"),
        ("氏名山田太郎", "name"),
        ("佐藤様", "name"),
        ("病名：糖尿病", "sensitive"),
        ("氏名 山田太郎", "name"),
        ("担当：佐藤花子", "name"),
        ("TEL 03.1234.5678", "phone"),
        ("TEL 03 1234 5678", "phone"),
        ("東京都港区六本木六丁目十番一号", "address"),
        ("千代田区丸の内一丁目1番1号", "address"),
        # 「運転免許」だけ（証・番号なし）の書き方。以前は免許の語でマイナンバーから外したうえ、免許証としても拾わなかった
        ("運転免許 123456789012", "drivers_license"),
        ("運転免許 123456789018", "drivers_license"),
        ("運転免許証 123456789012", "drivers_license"),
        # 都道府県・市区町村の後に空白を挟んだ住所（以前は拾わなかった・不具合の修正）
        ("東京都千代田区 丸の内1-1-1", "address"),
        ("東京都 千代田区 丸の内1-1-1", "address"),
        ("東京都港区 六本木1-2-3", "address"),
        ("東京都港区 三田1-2-3", "address"),
        ("東京都千代田区 九段北1-2-3", "address"),
        ("東京都港区 六本木六丁目10番1号", "address"),
    ],
)
def test_detects(text, expected):
    assert expected in types_of(text)


@pytest.mark.parametrize(
    "text",
    [
        # git の pack・オブジェクトの名前（SHA-1）。12桁の数字の並びが偶然マイナンバーの検査数字に合う
        "pack-a123456789018bc0d1e2f3a4b5c6d7e8f9a0b1.pack",
        "a123456789018bc0d1e2f3a4b5c6d7e8f9a0b1",
        # SHA-256・MD5・UUID の中のカード番号・電話番号の形
        "sha256: 4111111111111111abcdef0123456789abcdef0123456789abcdef01234567",
        "md5 090123456780abcdef0123456789abcd",
        "id=0a1b2c3d-4e5f-4a6b-8c7d-123456789018",
        "0x4111111111111111abcdef0123456789abcdef01",
        # Python の repr の番地・頭に 0x の付いた16進の数（32文字に満たない）
        "<__main__.Foo object at 0x000001958895D6D0>",
        "0x123456789018",
        "mask=0X4111111111111111",
    ],
)
def test_nothing_inside_hash(text):
    """ハッシュ・UUID の16進の並びの中の数字は、確度を問わず何も拾わない（git の中のファイル名からの誤検出の修正）。"""
    assert types_of(text) == {}


def test_hash_in_long_text_next_to_japanese():
    """並びは検出を含む語の中だけで探す。日本語が隣り合う並び・長い本文の離れた所の並びも捨て、ほかの検出は残す。"""
    noise = "処理を確認しました。size=123 elapsed=0.5\n" * 2000
    text = (
        "電話 090-1234-5678\n"
        + noise
        + "メモ：0a1b2c3d-4e5f-4a6b-8c7d-123456789018です\n"
        + noise
        + "sha 4111111111111111abcdef0123456789abcdef0123456789abcdef01234567"
    )
    assert set(types_of(text)) == {"phone"}


@pytest.mark.parametrize(
    "text, expected",
    [
        # 16進の並びが短い・英字を含まない・前後に英数字が続くものは今までどおり拾う
        ("個人番号 123456789018 abcdef", "my_number"),
        ("a123456789018bc", "my_number"),
        # 0x の付かない16進・0x の前に英数字が続くもの・0x の後ろが12文字に満たないもの
        ("番地 000001958895D6D0", "my_number"),
        ("10x123456789018", "my_number"),
        ("0x1F 123456789018", "my_number"),
        ("カード 4111111111111111 sha 0123456789abcdef0123456789abcdef", "credit_card"),
    ],
)
def test_near_hash_still_found(text, expected):
    assert expected in types_of(text)


@pytest.mark.parametrize(
    "text, pii_type",
    [
        # 16進のダンプ（2桁ずつ）・区切りの位置がカードとして不自然な並び
        ("41 11 11 11 11 11 11 11", "credit_card"),
        ("411111111111-1111", "credit_card"),
        # SVG の座標・小数の並びの続き
        ('<path d="M0.07612 -0.4056,0.1 0.2"/>', "phone"),
        ("1.03-1234-5678", "phone"),
        ("03-1234-5678.25", "phone"),
        # 「様」「殿」で終わる普通の語・後ろへ続く語
        ("この画面の表示仕様", "name"),
        ("前回報告同様", "name"),
        ("京都の平安宮殿", "name"),
        ("帳票出力様式", "name"),
        ("生物の遺伝子多様性", "name"),
        ("野球名誉殿堂", "name"),
        # 「様」を含む慣用の語（四字熟語・様々・多様化・御馳走さま）
        ("多種多様な人材", "name"),
        ("種々多様な意見", "name"),
        ("三者三様の答え", "name"),
        ("百人百様の考え", "name"),
        ("各種業界様々な事例", "name"),
        ("組織の人材多様化", "name"),
        ("御馳走さまでした", "name"),
        ("昨日は御馳走様", "name"),
        # 組織・役の語＋敬称（名前の終わりにならない字・「所」「室」「会」「部」は語で）
        ("取締役会 殿", "name"),
        ("理事会様", "name"),
        ("組合員様", "name"),
        ("従業員さま", "name"),
        ("総務課様", "name"),
        ("事務局様", "name"),
        ("税務署様", "name"),
        ("小学校様", "name"),
        ("取締役殿", "name"),
        ("市役所様", "name"),
        ("事務所殿", "name"),
        ("会議室  様", "name"),
        ("研究室さま", "name"),
        ("日立製作所様", "name"),
        ("事業所様", "name"),
        ("総務部様", "name"),
        ("委員会殿", "name"),
    ],
)
def test_shape_only_false_positive(text, pii_type):
    """実物の検査（ドライブ全体）で多かった、形だけ当たる誤検出を拾わない。"""
    assert pii_type not in types_of(text), types_of(text)


@pytest.mark.parametrize(
    "text, expected",
    [
        ("4111 1111 1111 1111", "credit_card"),
        ("4111-1111-1111-1111", "credit_card"),
        ("3782 822463 10005", "credit_card"),  # Amex の 4-6-5
        ("4111111111111111", "credit_card"),
        ("カード 41 11 11 11 11 11 11 11", "credit_card"),  # カードの語があれば区切りが変でも拾う
        ("カード番号 4111-1111-1111-1112", "credit_card"),  # 語つきの打ち間違い（低）は残す
        ("TEL.03-1234-5678", "phone"),
        ("+81.090-123-5678", "phone"),  # 国番号の後ろの「.」は小数ではない
        ("項目1.090-1234-5678", "phone"),  # 区切りのある携帯（確度 中）は、箇条書きの番号の後ろでも拾う
        ("3560 1234 5678 9012 347", "credit_card"),  # 19桁の 4-4-4-4-3
        ("大和田様相談の件", "name"),  # 「様相」は人の名前の後ろにも来る
        ("連絡先 03-1234-5678。", "phone"),
        ("山田健一様", "name"),
        ("佐藤和正様", "name"),
        ("鈴木一郎殿", "name"),
        # 慣用の「様」の除外と同じ並びで終わる名前・後ろが「化」で始まる語
        ("宇喜多様", "name"),
        ("東海林健三様", "name"),
        ("2限 西園寺先生化学", "name"),
        ("東海林様化粧品サンプル送付", "name"),
        ("2限 宇喜多先生化学", "name"),
        ("宇喜多さま化粧品", "name"),
        # 「所」「室」「会」「部」で終わる姓・名（組織の語の除外は語で見るので落とさない）
        ("営業部小室様", "name"),
        ("経理課別所様", "name"),
        ("総務氷室殿", "name"),
        ("担当田所様", "name"),
        ("宇喜多千会様", "name"),
        ("東海林理会さま", "name"),
        ("宇喜多阿部様", "name"),
        # よくある姓＋役職
        ("鈴木会長様", "name"),
    ],
)
def test_shape_filter_keeps_real_ones(text, expected):
    assert expected in types_of(text)


@pytest.mark.parametrize(
    "text, pii_type",
    [
        # 固定長のレコード（競馬のデータ）の数字ばかりの並びの中の番号の形
        ("3132512031318081         123456789018   1770  2001-18.3 -4.2", "my_number"),
        ("13440610132708091336073  4111111111111111   2902  4501-19.4", "credit_card"),
        ("3132512031318081  09012345678   1770  2001-18.3", "phone"),
        # 小数の並びの途中の「4桁.4桁.4桁」
        ("88.9346.1563.4 104.1234.5678.9018.6295.1", "my_number"),
        # 年月日で始まる12桁（レースの ID・時刻つきのファイル名）
        ("csvs/race/202205020600.csv", "my_number"),
        # 英字の頭のついたコード（大量保有報告の保有者名の口座のコード）
        ("SCB HK PROP-JP123456789018（常任代理人）", "my_number"),
        ("JP123456789018", "my_number"),
        ("ID123456789018", "my_number"),  # 「NO」「ID」の直後に直接つなげたものも落ちる（文書に書いた見落とし）
        # 和暦の形: 英数字の直後の1文字の元号・小数へ続く・月日がありえない
        ("532637H 10.3-13.0 14.0", "birthdate"),
        ("H 10.3-13.0", "birthdate"),
        ("備考 H 15.3-99", "birthdate"),
        # 馬の歩き方の寸評
        ("両前バンテージ、交差歩様。右前蹄欠け。", "name"),
        # 1行に数が1つずつ並ぶ一覧（Perl の unicore の表・Excel のシートの XML を文にしたもの）で、
        # 4桁の行が3つ続いて改行をはさんだ12桁の形（2026-11-07 の見直し）
        # （手前の行が4桁だと先にそちらと組まれるので、手前は4桁でない数にする）
        ("V1678\n112\n1234\n5678\n9018\n1135\n", "my_number"),
        ("5926\n608\n1234\n5678\n9018\n", "my_number"),
        ("1234\n5678\n9018\n45379\n609\n", "my_number"),
        ("610\n090\n1234\n5678\n0\n", "phone"),
        # 16進のダンプの行の右の文字の欄（od・hexdump・xxd の出力をログに貼ったもの）
        ("0000030  36 32 34 4B 30 30 30 31 33 35 30 30 34 31 32 30  624K123456789018\n", "my_number"),
        ("0000020  2e 7c 31 30 33 32 32 30 32 36 38 30 30      .|123456789018\n", "my_number"),
        ("00000030: 3632 344b 3030 3031 3335 3030 3431 3230  624K123456789018\n", "my_number"),
        # od -Ax -tx1z（番地6桁）・xxd -g1（2桁の組）
        ("000030 36 32 34 4b 31 32 33 34 35 36 37 38 39 30 31 38  >624K123456789018<\n", "my_number"),
        ("00000030: 36 32 34 4b 31 32 33 34 35 36 37 38 39 30 31 38  624K123456789018\n", "my_number"),
        # 途中の番地から出したダンプ（hexdump -s 5・xxd -s 7・od の8進の番地）。前か後ろの行の番地が1行分ずれている
        (
            "0000005  61 62 3a 20 31 32 33 34 35 36 37 38 39 30 31 38  |ab: 123456789018|\n"
            "0000015  61 62 3a 20 31 32 33 34 35 36 37 38 39 30 31 38  |ab: 123456789018|\n",
            "my_number",
        ),
        (
            "0000025  34 31 31 31 31 31 31 31 31 31 31 31 31 31 31 31  |4111111111111111|\n"
            "0000035  78 78 78 78 78 78 78 78 78 78 78 78 78 78 78 78  |xxxxxxxxxxxxxxxx|\n",
            "credit_card",
        ),
        (
            "00000007: 6162 3a20 3132 3334 3536 3738 3930 3138  ab: 123456789018\n"
            "00000017: 6162 3a20 3132 3334 3536 3738 3930 3138  ab: 123456789018\n",
            "my_number",
        ),
        (
            "0000005  61 62 3a 20 31 32 33 34 35 36 37 38 39 30 31 38  >ab: 123456789018<\n"
            "0000025  61 62 3a 20 31 32 33 34 35 36 37 38 39 30 31 38  >ab: 123456789018<\n",
            "my_number",
        ),  # od の8進の番地（005 → 025 は 020 ずれ）
        # Wavefront OBJ の面・頂点の行で4桁の数が3つ空白で並ぶもの
        ("f 1074 1076 1075\nf 1234 5678 9018\n", "my_number"),
        # 固定長のレコードの0詰めの欄がつながった20桁以上の連続の隣（JRA-VAN のレース情報）
        (
            "新春0000E 120202000999000000999" + " " * 30 + "123456789018    00120000000480000003000000018000",
            "my_number",
        ),
        ("00120000000480000003000000018000   123456789018", "my_number"),
        ("ヒヤシ0000E 12A002000999000000999" + " " * 30 + "123456789018A1  0012000000048000000300000001", "my_number"),
        ("123456789018" + " " * 20 + "0" * 20, "my_number"),  # 20桁が窓（40字）にちょうど入る
        ("123456789018　　" + "0" * 20, "my_number"),  # 全角空白
        # URL のパスの中の語の無い12桁（配信の URL の「/public/<12桁>_<16進>」）
        ("https://cdn.example.com/public/123456789018_3fa9c2.jpg", "my_number"),
        ('src="http://192.0.2.10/a/b/123456789018"', "my_number"),
        ("見本 ftp://u:p@192.0.2.10:21/a-b_c~d/%E3%81%82/123456789018", "my_number"),
        # AWS の ARN のアカウント番号の欄（IAM のポリシー・CloudFormation・ログの JSON・URL のパスの中）
        ("arn:aws:iam::123456789018:role/admin", "my_number"),
        ('"RoleArn": "arn:aws:iam::123456789018:role/x"', "my_number"),
        ("arn:aws:lambda:ap-northeast-1:123456789018:function:hello", "my_number"),
        ("arn:aws-us-gov:sns:us-gov-west-1:123456789018:topic", "my_number"),
        ("https://console.aws.amazon.com/x/arn:aws:iam::123456789018:role/x", "my_number"),
        # Google Cloud のプロジェクト番号（資源の名前・Firebase のアプリ ID・OAuth のクライアント ID・
        # サービスアカウント・設定のキー）
        ("projects/123456789018/locations/global", "my_number"),
        ('"name": "projects/123456789018"', "my_number"),
        ("1:123456789018:android:abc123def456", "my_number"),
        ('"mobilesdk_app_id": "1:123456789018:ios:0a1b2c3d"', "my_number"),
        ("1:123456789018:web:0a1b2c3d4e5f", "my_number"),
        ("123456789018-abcdefg.apps.googleusercontent.com", "my_number"),
        ("service-123456789018@gcp-sa-pubsub.iam.gserviceaccount.com", "my_number"),
        ("123456789018-compute@developer.gserviceaccount.com", "my_number"),
        ("123456789018@cloudservices.gserviceaccount.com", "my_number"),
        ('"project_number": "123456789018"', "my_number"),
        ("projectNumber: 123456789018", "my_number"),
        ('"messagingSenderId": "123456789018"', "my_number"),
        ('<string name="gcm_defaultSenderId">123456789018</string>', "my_number"),
        ('<string name="gcm_defaultSenderId" translatable="false">123456789018</string>', "my_number"),
        ('{\\"project_number\\": \\"123456789018\\"}', "my_number"),
        ("1:123456789018:web:ABCDEF012345", "my_number"),
    ],
)
def test_numeric_data_false_positive(text, pii_type):
    """実物の検査（2026-11-02 見直し）で多かった、数値のデータの中の番号・日付の形を拾わない。"""
    assert pii_type not in types_of(text), types_of(text)


@pytest.mark.parametrize(
    "text, expected",
    [
        ("123456789018", "my_number"),  # 番号だけの行・表のセル（前後が空）は今までどおり
        # 隣の数字の連続が19桁まで・20桁以上の連続との間に文字がある・連続が窓（40字）より遠い
        ("123456789018    1234567890123456789", "my_number"),
        ("123456789018 様 00120000000480000003000000018000", "my_number"),
        ("123456789018" + " " * 30 + "00120000000480000003000000018000", "my_number"),
        ("123456789018" + " " * 21 + "0" * 20, "my_number"),  # 1文字はみ出す
        ("123456789018 A12 " + "0" * 22, "my_number"),  # 英字の欄は数字1つまで
        ("番号JP 123456789018", "my_number"),  # 英字との間に空白があれば今までどおり
        ("あ123456789018い", "my_number"),  # 英字でない文字に挟まれたもの
        ("XJP123456789018", "my_number"),  # 大文字3字以上の続きは国の頭とみなさない
        ("Jp123456789018", "my_number"),  # 小文字の混ざる2字
        ("123456789018 order number " + "0" * 22, "my_number"),  # 語をはさむ
        ("123456789018\n" + "0" * 22, "my_number"),  # 行をまたがない
        # URL のクエリ・断片の値・URL の後ろの空白の先・「://」の手前が英字でないものは残す
        ("https://example.com/form?id=123456789018", "my_number"),
        ("https://example.com/p#123456789018", "my_number"),
        ("https://example.com/p 123456789018", "my_number"),
        ('"https://example.com/p" 123456789018', "my_number"),
        ("://example.com/123456789018", "my_number"),
        # URL の後ろに空白なしで続く文・CSV の欄・パスの引数・日本語を含むパス・URL でないパス
        ("https://example.com/、123456789018", "my_number"),
        ("詳細はhttps://example.com/です。123456789018", "my_number"),
        ("https://a.jp/x,山田太郎,123456789018", "my_number"),
        ("id,url,num\n1,https://a.jp/x,123456789018", "my_number"),
        ("https://a.jp/a;jsessionid=123456789018", "my_number"),
        ("https://a.jp/a&amp;x=123456789018", "my_number"),
        ("https://example.jp/日本語/123456789018/x", "my_number"),
        # URL のすぐ後ろに「:」「=」だけをはさんで書いた値（パスの一部でなく項目の値）
        ("https://a.jp/x:123456789018", "my_number"),
        ("https://a.jp/x=123456789018", "my_number"),
        ("https://a.jp/form/id=123456789018/next", "my_number"),
        ("mailto:a@b.jp 123456789018", "my_number"),
        ("C:\\Users\\123456789018\\a.txt", "my_number"),
        ("個人番号 https://a.jp/123456789018", "my_number"),  # 語があれば（語の届く近さなら）確度 高 で残る
        # ARN でも、アカウントの欄でないもの（S3 の空の欄の後の資源の名前）・後ろが「:」でないもの・
        # 「arn」の前に英数字が続くもの・語があるものは残す
        ("arn:aws:s3:::123456789018", "my_number"),
        ("arn:aws:iam::123456789018 role", "my_number"),
        ("xarn:aws:iam::123456789018:role/x", "my_number"),
        ("arn:gcp:iam::123456789018:role/x", "my_number"),
        ("個人番号 arn:aws:iam::123456789018:role/x", "my_number"),
        # Google Cloud の形でないもの（「projects」の前に英数字が続く・「1:」だけで後ろが決まった語でない・
        # Google でないドメイン・よく似たドメインの続き・語があるもの）は残す
        ("myprojects/123456789018", "my_number"),
        ("1:123456789018:note", "my_number"),
        ("123456789018-abc@example.com", "my_number"),
        ("123456789018-a.apps.googleusercontent.com.evil.example", "my_number"),
        ("project 123456789018", "my_number"),
        ("my_sender_id: 123456789018", "my_number"),
        ('<string name="gcm_defaultSenderId" translatable="false"></string> 123456789018', "my_number"),
        ("PROJECT_ID  NAME  PROJECT_NUMBER\nmy-proj  My Project  123456789018", "my_number"),
        ("個人番号 projects/123456789018/x", "my_number"),
        # 電話・カードの形は、隣に長い連続があっても今までどおり（語があっても同じ規則名で出るため）
        ("TEL 09012345678 ID 1234567890123456789012", "phone"),
        ("090-1234-5678 1234567890123456789012", "phone"),
        ("2001 1770 3132512031 山田 123456789018 様 2001-18.3 1770", "my_number"),  # 数字が多くても文字が混じる
        ("130505020600", "my_number"),  # 年月日の形でない12桁
        ("個人番号 202205020600", "my_number"),  # 語があれば年月日で始まっても拾う
        ("4111111111111111", "credit_card"),
        ("ID 1234 090-1234-5678 2026", "phone"),
        ("平成10年3月13日", "birthdate"),
        ("H10.3.13 入社", "birthdate"),
        ("S60.4.1", "birthdate"),
        ("山田美歩様", "name"),
        # 番号だけの行が並ぶ一覧・番号が2つ並ぶだけの行（前後の行は見ない・塊が足りない）
        ("09012345678\n09087654321\n09011112222\n", "phone"),
        ("123456789018\n123456789018\n123456789018\n", "my_number"),
        ("4111111111111111\n4111111111111111\n5500000000000004\n", "credit_card"),
        ("09012345678 09087654321", "phone"),
        ("1234567890,090-1234-5678,1234567890", "phone"),
        # 1行に番号を4つ以上並べた一覧（塊がどれも10桁以上なら数値のデータとみなさない）
        ("09012345678 09087654321 08011112222 07033334444", "phone"),
        # 空白区切りで並べた12桁は元の正規表現が拾わない（後ろに「空白＋数字」が続く形）のでコンマ区切りで確かめる
        ("123456789018,123456789018,123456789018,123456789018", "my_number"),
        ("09012345678,09087654321,08011112222,07033334444,09055556666", "phone"),
        ("田中はS60.4.1", "birthdate"),  # 1文字の元号の前が日本語の文字
        # 改行をまたぐ番号でも、前後の行が数だけの行でなければ残す（枠ごとに1行になった書類の写し）
        ("氏名 山田太郎\n1234\n5678\n9018\n以上", "my_number"),
        ("1234\n5678\n9018", "my_number"),
        ("個人番号\n1234\n5678\n9018\n608\n", "my_number"),  # 語があれば確度 高 で残る
        # ダンプ・OBJ に似ているが当たらない行（16進の組が8つ未満・英字の語で始まる行）
        ("0001  12 34 56  山田 123456789018\n", "my_number"),
        ("2024 11 07 12 30 45 10 20 担当 123456789018", "my_number"),  # 年＋2桁の数の並び（番地の形でない）
        ("202410 11 07 12 30 45 10 20 担当 123456789018", "my_number"),  # 年月の6桁＋2桁の組8つ（od -Ax は12以上）
        ("00000030: 36 32 34  担当 123456789018\n", "my_number"),  # xxd -g1 の形でも組が8つ未満
        ("no 1234 5678 9018\n", "my_number"),
        ("for 1234 5678 9018\n", "my_number"),
        ("個人番号 0000030  36 32 34 4B 30 30 30 31 33 35 30 30  123456789018", "my_number"),  # 語があれば残す
        # ダンプ・OBJ の行の次の行にある番号（判定は検出の始まる行だけを見る）
        ("0000030  36 32 34 4B 30 30 30 31 33 35 30 30 34 31 32 30  624K\n山田 123456789018\n", "my_number"),
        ("f 1074 1076 1075\n山田 1234 5678 9018\n", "my_number"),
        ("v 1.0 2.0 3.0\n担当 1234 5678 9018 です\n", "my_number"),
        # ダンプの形で始まる行でも、検出が行頭から 200 文字より後ろなら行を見ない（長い本文で遅くならないため）
        ("0000030  36 32 34 4B 30 30 30 31 33 35 30 30 34 31 32 30  " + "備考" * 100 + " 123456789018\n", "my_number"),
        # 番地の末尾が0でない行は、前後の行の番地がちょうど1行分ずれていなければ今までどおり
        ("0000005  61 62 3a 20 31 32 33 34 35 36 37 38 39 30 31 38  |ab: 123456789018|\n", "my_number"),
        (
            "0000005  61 62 3a 20 31 32 33 34 35 36 37 38 39 30 31 38  |ab: 123456789018|\n"
            "0000035  61 62 3a 20 31 32 33 34 35 36 37 38 39 30 31 38  |ab: 123456789018|\n",
            "my_number",
        ),  # 0x30 ずれ（16進でも8進でも1行分でない）
        (
            "0000005  61 62 3a 20 31 32 33 34 35 36 37 38 39 30 31 38  |ab: 123456789018|\n"
            "00000015  61 62 3a 20 31 32 33 34 35 36 37 38 39 30 31 38  |ab: 123456789018|\n",
            "my_number",
        ),  # 番地の桁の数が違う
    ],
)
def test_numeric_data_filter_keeps_real_ones(text, expected):
    assert expected in types_of(text), types_of(text)


def test_age_column_rejects_impossible_numbers():
    """見出しが「age」の列でも、年齢にありえない数（競馬の表の 1879 など）は年齢として拾わない。"""
    assert "age" not in types_of("1879", "age")
    assert "age" in types_of("35", "age")
    assert "age" in types_of("35歳", "年齢")
    assert "age" in types_of("30代", "年齢")


def test_email_column_needs_at_mark():
    """見出しが「メールアドレス」の列でも、@ の無い値はメールとして拾わない。"""
    assert "email" not in types_of("'utf-8'", "メールアドレス")
    assert "email" not in types_of("(x)", "メールアドレス")
    assert "email" in types_of("taro@example.jp", "メールアドレス")
    for v in ("taro＠example.jp", "taro[at]example.jp", "taro(at)example.jp", "taro アットマーク example.jp"):
        assert "email" in types_of(v, "メールアドレス"), v


@pytest.mark.parametrize(
    "text, value",
    [
        ("連絡先: taro(at)example.co.jp", "taro(at)example.co.jp"),
        ("連絡先: taro[at]example.co.jp まで", "taro[at]example.co.jp"),
        ("連絡先: taro (at) example.co.jp", "taro (at) example.co.jp"),
        ("taro [at] example [dot] co [dot] jp", "taro [at] example [dot] co [dot] jp"),
        ("連絡先: taro（at）example.co.jp", "taro(at)example.co.jp"),  # 全角の括弧は NFKC で半角になる
        ("taro{AT}example.com", "taro{AT}example.com"),
        ("taro<at>example.com", "taro<at>example.com"),
        ("taro（アットマーク）example.co.jp", "taro(アットマーク)example.co.jp"),
        ("taro[あっと]example.co.jp", "taro[あっと]example.co.jp"),
        ("taro(@)example.co.jp", "taro(@)example.co.jp"),
        ("連絡先: taro【at】example.co.jp", "taro【at】example.co.jp"),  # 【】は NFKC でも半角の括弧にならない
        ("taro[atmark]example.co.jp", "taro[atmark]example.co.jp"),
        ("taro(at mark)example.co.jp", "taro(at mark)example.co.jp"),
        ("taro（あっとまーく）example.co.jp", "taro(あっとまーく)example.co.jp"),
        ("taro〔at〕example〔dot〕jp", "taro〔at〕example〔dot〕jp"),
        ("連絡先: taro  (at)  example.co.jp", "taro  (at)  example.co.jp"),  # 空白2つ
    ],
)
def test_email_at_word_found(text, value):
    """迷惑メール避けに @ を括弧つきの語に書き換えたアドレスを、書いたままの値で拾う。"""
    t = normalize(text)
    hits = [h for h in detect(t) if h.pii_type == "email"]
    assert [h.value for h in hits] == [value]
    assert t[hits[0].start : hits[0].end] == value
    assert hits[0].confidence.name == "MEDIUM"


def test_email_at_word_role_and_mask():
    """役割のアドレス（info など）は 低。レポートではドメインを残して伏せる。"""
    hits = [h for h in detect(normalize("info(at)example.co.jp")) if h.pii_type == "email"]
    assert [h.confidence.name for h in hits] == ["LOW"]
    assert mask_value("email", "taro(at)example.co.jp") == "t***(at)example.co.jp"
    assert mask_value("email", "taro [at] example [dot] jp") == "t*** [at] example [dot] jp"
    assert mask_value("email", "taro(@)example.co.jp") == "t***(@)example.co.jp"
    # 許可リストの照合・異なる値の数えでは「taro@example.co.jp」と同じ値
    from pii_checker.userrules import normalize_allow

    for v in (
        "taro(at)example.co.jp",
        "taro [at] example [dot] co [dot] jp",
        "TARO【atmark】EXAMPLE.CO.JP",
        "taro​(at)example.co.jp",  # 見えない字を含む値
    ):
        assert normalize_allow(v) == normalize_allow("taro@example.co.jp"), v
    # 列見出しが「メールアドレス」の列の値とは1件にまとめる
    hits = [h for h in detect(normalize("taro(at)example.co.jp"), "メールアドレス") if h.pii_type == "email"]
    assert len(hits) == 1


@pytest.mark.parametrize(
    "text",
    [
        "look at example.com",  # 括弧の無い at は文と見分けられない
        "foo(at)bar",  # TLD が無い
        "obj[at] = x.value",
        "data[at]=foo.bar.baz",  # .baz は実在しない TLD
        "x(at)FlaxRoberta.setup",
        "price (at) 100.5yen",
        "taro (at)\nexample.co.jp",  # 行をまたがない
    ],
)
def test_email_at_word_not_found(text):
    assert "email" not in types_of(text)


@pytest.mark.parametrize(
    "text, value",
    [
        ("連絡先: taro@example。co。jp", "taro@example。co。jp"),
        ("taro@example.co。jp", "taro@example.co。jp"),  # RE_EMAIL の「taro@example.co」で切らない
        ("taro@example。co.jp", "taro@example。co.jp"),
        ("taro@example｡co｡jp", "taro@example。co。jp"),  # 半角の「｡」は NFKC で「。」
        ("ｔａｒｏ＠ｅｘａｍｐｌｅ。ｃｏ。ｊｐ", "taro@example。co。jp"),
        ("メール：taro.yamada@mail。example。co。jp までお願いします。", "taro.yamada@mail。example。co。jp"),
        ("taro@example。co。jp。", "taro@example。co。jp"),  # 文の終わりの句点は値に入れない
        ("TARO@EXAMPLE。CO。JP", "TARO@EXAMPLE。CO。JP"),
        # 後ろの文の頭の語は外し、手前で切り直す
        ("taro@example。co。jp。Thanks", "taro@example。co。jp"),
        ("taro@example。co。jp。thanks", "taro@example。co。jp"),
        ("taro@example。co。jp。FAX:03-1234-5678", "taro@example。co。jp"),
        ("taro@example。co。jp。info", "taro@example。co。jp"),
        ("taro@example。com。OK", "taro@example。com"),
        # 2段目が com・org などで後ろが国の2文字なら続き
        ("宛先 me@example。com。au まで", "me@example。com。au"),
        ("me@example。org。uk", "me@example。org。uk"),
        # 途中のラベルが実在の最上位の語（softbank・google・osaka）でも、そこで切らない
        ("taro@i。softbank。jp", "taro@i。softbank。jp"),
        ("taro@mail。google。com", "taro@mail。google。com"),
        ("taro@pref。osaka。jp。よろしく", "taro@pref。osaka。jp"),
    ],
)
def test_email_kuten_found(text, value):
    """ドメインの「.」を句点で打ったアドレスを、書いたままの値で1件拾う。"""
    t = normalize(text)
    hits = [h for h in detect(t) if h.pii_type == "email"]
    assert [h.value for h in hits] == [value]
    assert t[hits[0].start : hits[0].end] == value
    assert hits[0].confidence.name == "MEDIUM"
    assert hits[0].rule == EMAIL_KUTEN_RULE


def test_email_kuten_role_and_values():
    """役割のアドレスは 低。伏せ字はドメインを残し、許可リスト・異なる値の数えでは「.」の形と同じ値。"""
    hits = [h for h in detect(normalize("info@example。co。jp")) if h.pii_type == "email"]
    assert [h.confidence.name for h in hits] == ["LOW"]
    assert mask_value("email", "taro@example。co。jp") == "t***@example。co。jp"
    from pii_checker.userrules import normalize_allow

    for v in ("taro@example。co。jp", "taro@example.co。jp", "TARO@EXAMPLE｡CO｡JP"):
        assert normalize_allow(v) == normalize_allow("taro@example.co.jp"), v
    # 句点の無い値・メールでない値は変えない
    assert normalize_allow("見出し。本文") == "見出し。本文"
    # 列見出しが「メールアドレス」の列の値とは1件にまとめる
    hits = [h for h in detect(normalize("taro@example。co。jp"), "メールアドレス") if h.pii_type == "email"]
    assert len(hits) == 1


@pytest.mark.parametrize(
    "text",
    [
        "me@home。Today we go",  # 句点の後ろは次の文の頭
        "連絡はtaro@exampleまで。jp",
        "follow @user。com",  # ローカル部が無い
        "a@b。c",  # TLD が1字
        "taro@example。baz",  # 実在しない TLD
        "taro@例え。jp",
    ],
)
def test_email_kuten_not_found(text):
    assert "email" not in types_of(text)


@pytest.mark.parametrize(
    "text",
    [
        "taro@example.co.jp。よろしく",
        "taro@example.co.jp。TEL:03-1234-5678",
        "taro@example.co.jp。info",
        "taro@example.co.jp。com",
        "taro@example.co.jp。INFO",
        "taro@example.co.jp。in the office",
    ],
)
def test_email_kuten_plain_email_before_sentence_end(text):
    """「.」で打ったアドレスの後ろの文の句点と語は、今までどおり値に入れない。"""
    hits = [h for h in detect(normalize(text)) if h.pii_type == "email"]
    assert [(h.value, h.rule) for h in hits] == [("taro@example.co.jp", "メールアドレスの形")]


@pytest.mark.parametrize(
    "text, values",
    [
        ("taro@gmail。com。hanako@gmail。com", ["taro@gmail。com", "hanako@gmail。com"]),
        ("宛先: taro@example。co。jp。hanako@example。co。jp", ["taro@example。co。jp", "hanako@example。co。jp"]),
        ("taro@gmail.com。hanako@gmail。com", ["taro@gmail.com", "hanako@gmail。com"]),
    ],
)
def test_email_kuten_next_address_right_after(text, values):
    """句点のすぐ後ろに続けて書いた次のアドレスも拾う。"""
    t = normalize(text)
    hits = sorted((h for h in detect(t) if h.pii_type == "email"), key=lambda h: h.start)
    assert [h.value for h in hits] == values
    assert all(t[h.start : h.end] == h.value for h in hits)


@pytest.mark.parametrize(
    "text, value",
    [
        ("taro@example。com。in the office", "taro@example。com"),
        ("taro@example。org。no reply", "taro@example。org"),
    ],
)
def test_email_kuten_english_word_after(text, value):
    """句点の後ろの英文の2字の語（in・no）は、国の2文字と同じ綴りでも値に入れない。"""
    hits = [h for h in detect(normalize(text)) if h.pii_type == "email"]
    assert [h.value for h in hits] == [value]


def test_email_kuten_many_labels_fast():
    """「a@bb。bb。…」のようにラベルの長い並びでも、切り詰めが2乗の時間にならない。"""
    import time

    t0 = time.perf_counter()
    detect(normalize("a@" + "bb。" * 10000 + "Zz"))
    assert time.perf_counter() - t0 < 2.0


@pytest.mark.parametrize(
    "text, values",
    [
        ("被保険者証 記号 12345 番号 678", ["12345", "678"]),
        ("保険証 記号：1234 番号：56", ["1234", "56"]),
        ("健康保険被保険者証　記号　ＡＢ１２　番号　３４", ["AB12", "34"]),  # 全角は NFKC で半角
        ("資格確認書 記号 1-23 番号 4", ["1-23", "4"]),
        ("保険証の記号 12 番号 345 を記入", ["12", "345"]),
        ("保険証 記号 12345、番号 678", ["12345", "678"]),
        ("被保険者証 記号 12345 番号 678 保険者番号 06123456", ["12345", "678", "06123456"]),
        ("保険証 記号・番号 12345・678", ["12345", "678"]),
        ("保険証 記号/番号 12345/678", ["12345", "678"]),
        ("被保険者記号 12345 被保険者番号 678", ["12345", "678"]),
        ("保険証 記号＝12345 番号＝678", ["12345", "678"]),
    ],
)
def test_insurance_split_symbol_and_number(text, values):
    """記号と番号を分けて書いた保険証は、記号と番号を別々の値で拾う（あいだの「番号」の語は値に入れない）。"""
    t = normalize(text)
    hits = [h for h in detect(t) if h.pii_type == "health_insurance"]
    assert [h.value for h in hits] == values
    assert all(t[h.start : h.end] == h.value and h.confidence.name == "MEDIUM" for h in hits)
    assert [h.rule for h in hits[:2]] == ["保険証の記号（番号と分けた形）", "保険証の番号（記号と分けた形）"]


def test_insurance_split_short_values_fully_masked():
    """英数字4字以下の短い記号・番号は、レポートで1字も残さず伏せる（末尾2字を残すと全部見える）。"""
    assert mask_value("health_insurance", "03") == "**"
    assert mask_value("health_insurance", "1-2") == "*-*"
    assert mask_value("health_insurance", "12345") == "***45"
    assert mask_value("health_insurance", "06123456") == "****3456"


def test_insurance_split_not_counted_twice_with_yucho():
    """ゆうちょの記号番号は口座として数え、保険証の値として二重に出さない。"""
    types = [h.pii_type for h in detect(normalize("保険証のコピーと、ゆうちょ 記号 10120 番号 12345671"))]
    assert "health_insurance" not in types


@pytest.mark.parametrize(
    "text",
    [
        "被保険者証 記号 なし 番号 12",  # 記号に数字が無い
        "保険証を持参。記号と番号は不要",
        "保険証\n記号 12 番号 3",  # 行をまたがない
        "保険証 記号 2024年 番号 1",  # 記号の後ろが番号の語でない
        "記号 12345 番号 678",  # 保険証の語が無い
        "保険証の記載方法の詳しい説明は別紙をご覧ください。図の記号 1 番号 2",  # 保険証の語から 20 字より先
        "保険証の使い方: 記号 1 番号 2 の図を参照",  # 合わせて英数字4字未満
        "保険証 記号 v 番号 2345",  # 記号に数字が無い
        "保険証の写しを添付、振込先 記号 12345 番号 678",  # 口座の語
        "保険証の写しを添付。記号 12345 番号 678",  # 文が切れる
        "保険証．記号 12345 番号 678",  # 全角の句点も NFKC で「.」になって文が切れる
        "保険証と通帳 記号 12345 番号 678",
        "保険証 記号 11110 番号 1234567",  # ゆうちょの記号番号の形
    ],
)
def test_insurance_split_not_found(text):
    assert "health_insurance" not in types_of(text)


@pytest.mark.parametrize(
    "text, value, conf",
    [
        ("ヤマダ タロウ様", "ヤマダ タロウ様", "MEDIUM"),
        ("ヤマダ　タロウ様", "ヤマダ タロウ様", "MEDIUM"),  # 全角の空白は normalize で半角になる
        ("ｻﾄｳ ｼﾞﾛｳ様", "サトウ ジロウ様", "MEDIUM"),  # 半角カナも normalize で寄せて拾う
        ("請求先: オオタニ ショウヘイ殿 御中", "オオタニ ショウヘイ殿", "MEDIUM"),  # 長い読みを先に試す
        ("スズキ ハナコ 様", "スズキ ハナコ 様", "MEDIUM"),
        ("ヤマダタロウ様", "ヤマダタロウ様", "LOW"),  # 姓と名の切れ目が分からない
        ("タナカ様へ", "タナカ様", "LOW"),
        ("サトウ・タロウ様", "サトウ・タロウ様", "MEDIUM"),  # 中黒の区切り
        ("タナカ シュンイチロウ様", "タナカ シュンイチロウ様", "MEDIUM"),  # 8字の名
        ("サトー様", "サトー様", "LOW"),  # 長音で書いた姓
    ],
)
def test_kana_name_honorific(text, value, conf):
    """カタカナで書いた宛名（よくある姓の読み＋名＋様・殿）を氏名として拾う。"""
    t = normalize(text)
    hits = [h for h in detect(t) if h.pii_type == "name"]
    assert [(h.value, h.confidence.name) for h in hits] == [(value, conf)]
    assert t[hits[0].start : hits[0].end] == value


def test_kana_name_honorific_several_in_a_row():
    """続けて書いた宛名は1件ずつ拾い、漢字の宛名と並んでも両方残る。"""
    names = [h.value for h in detect(normalize("ヤマダ タロウ様、スズキ ハナコ様、山田様")) if h.pii_type == "name"]
    assert names == ["ヤマダ タロウ様", "スズキ ハナコ様", "山田様"]


@pytest.mark.parametrize(
    "text",
    [
        "ユーザー様",
        "カスタマー様・オーナー様・メンバー様",
        "セキュリティ様",  # 前がカタカナ（「セキ」は姓の読みだが語の途中）
        "コバヤシ ユーザー様",  # 長音を含む語は名と読まない
        "サポート センター様",
        "ヤマダ様方",  # 様方は宛名を住所に入れた書き方（住所の検出に任せる）
        "モリ殿堂入り",
        "オノ ッタ様",  # 小さい字で始まる語は名でない
        "タナカさん",  # カタカナの宛名は様・殿だけ
    ],
)
def test_kana_name_honorific_not_found(text):
    assert "name" not in types_of(text)


@pytest.mark.parametrize(
    "text, value, conf",
    [
        ("やまだ たろう様", "やまだ たろう様", "MEDIUM"),
        ("やまだ　はなこ殿", "やまだ はなこ殿", "MEDIUM"),  # 全角の空白は normalize で半角になる
        ("さとう・じろう様", "さとう・じろう様", "MEDIUM"),  # 中黒の区切り
        ("おおたに しょうへい殿", "おおたに しょうへい殿", "MEDIUM"),  # 長い読みを先に試す
        ("たなか様へ", "たなか様", "LOW"),  # 姓だけ
        ("さとう 様", "さとう 様", "LOW"),
    ],
)
def test_hiragana_name_honorific(text, value, conf):
    """ひらがなで書いた宛名（よくある姓の読み＋名＋様・殿）を氏名として拾う。"""
    t = normalize(text)
    hits = [h for h in detect(t) if h.pii_type == "name"]
    assert [(h.value, h.confidence.name) for h in hits] == [(value, conf)]
    assert t[hits[0].start : hits[0].end] == value


@pytest.mark.parametrize("use_rust", [True, False])
@pytest.mark.parametrize(
    "text, value, conf",
    [
        ("担当のやまだ様", "やまだ様", "LOW"),  # 「の」の前が漢字なら「の」で語が切れている
        ("担当のやまだ たろう様", "やまだ たろう様", "MEDIUM"),
        ("営業部のさとう たろう殿", "さとう たろう殿", "MEDIUM"),
        ("ヤマダ商店のたなか さま", "たなか さま", "LOW"),
        ("サポートセンターのやまだ様", "やまだ様", "LOW"),  # 「の」の前がカタカナの長音
        ("NTTのやまだ たろう様", "やまだ たろう様", "MEDIUM"),  # 「の」の前が英字
        ("(営業部)のやまだ様", "やまだ様", "LOW"),  # 「の」の前が閉じかっこ
        ("【総務】のさとう様", "さとう様", "LOW"),
    ],
)
def test_hiragana_name_honorific_after_no(monkeypatch, text, value, conf, use_rust):
    """前が「の」でも、その前が漢字・カタカナ・英数字・閉じかっこならひらがなの宛名を拾う（規則名・確度は前が「の」でない形と同じ）。"""
    from pii_checker import detectors

    if not use_rust:
        monkeypatch.setattr(detectors, "_RUST", None)
    elif detectors._RUST is None:
        pytest.skip("Rust 拡張が無い")
    detectors._short_cache.clear()
    t = normalize(text)
    hits = [h for h in detect(t) if h.pii_type == "name"]
    assert [(h.value, h.confidence.name, h.rule) for h in hits] == [
        (value, conf, "ひらがなのよくある姓（＋名）＋様・殿")
    ]
    assert t[hits[0].start : hits[0].end] == value


def test_hiragana_name_honorific_mixed_with_others():
    """ひらがな・カタカナ・漢字の宛名が並んでも1件ずつ拾う。"""
    names = [h.value for h in detect(normalize("やまだ たろう様、ヤマダ タロウ様、山田様")) if h.pii_type == "name"]
    assert names == ["やまだ たろう様", "ヤマダ タロウ様", "山田様"]


@pytest.mark.parametrize(
    "text",
    [
        "こちらはやまだ様",  # 前がひらがな（文の途中の語の切れ端と見分けられない）
        "おとなりのやまだ様",  # 「の」の前もひらがな
        "すごーのもり様",  # 長音の前がひらがな
        "家のばば様",  # 前が「漢字＋の」でも、除外の語は拾わない
        "担当のやまだ様方",
        "おのおの様",  # 各々様
        "ばば様",  # 祖母
        "やまだたろう様",  # 区切りの無い名は、下の普通の語と見分けられないので採らない
        "かわいいおひめ様・もりのかみ様・こうのとり様・あらいぐま様",
        "おかげ様で・おつかれ様です・ごちそう様・あなた様・どちら様",
        "やまだ様方",
        "もり殿堂入り",
        "たなかさん",  # 宛名は様・殿だけ
    ],
)
def test_hiragana_name_honorific_not_found(text):
    assert "name" not in types_of(text)


@pytest.mark.parametrize(
    "text, value, conf, rule",
    [
        ("山田さま", "山田さま", "LOW", "よくある姓＋敬称"),
        ("山田太郎さまへ", "山田太郎さま", "MEDIUM", "よくある姓＋敬称"),
        ("山田 太郎 さま", "山田 太郎 さま", "MEDIUM", "よくある姓＋敬称"),
        ("山田太郎　さま", "山田太郎 さま", "MEDIUM", "よくある姓＋敬称"),  # 全角の空白は normalize で半角になる
        ("田中部長さま", "田中部長さま", "MEDIUM", "よくある姓＋敬称"),
        ("山田さまよりご連絡", "山田さま", "LOW", "よくある姓＋敬称"),  # 「さまよう」と違う
        ("田中さまじゃない？", "田中さま", "LOW", "よくある姓＋敬称"),  # 「すさまじい」と違う
        ("宮沢賢治さま", "宮沢賢治さま", "LOW", "漢字の名前＋様・殿"),  # 姓の一覧に無い姓
        ("ヤマダタロウさま", "ヤマダタロウさま", "LOW", "カタカナのよくある姓（＋名）＋様・殿"),
        ("ヤマダ タロウさま", "ヤマダ タロウさま", "MEDIUM", "カタカナのよくある姓（＋名）＋様・殿"),
        ("やまだ たろう さま", "やまだ たろう さま", "MEDIUM", "ひらがなのよくある姓（＋名）＋様・殿"),
        ("やまだ やすさま", "やまだ やすさま", "MEDIUM", "ひらがなのよくある姓（＋名）＋様・殿"),  # 「す」で終わる名
    ],
)
def test_name_hiragana_sama(text, value, conf, rule):
    """敬称をひらがなで「さま」と書いた宛名を、「様」と書いたときと同じ規則・確度で拾う。"""
    t = normalize(text)
    hits = [h for h in detect(t) if h.pii_type == "name"]
    assert [(h.value, h.confidence.name, h.rule) for h in hits] == [(value, conf, rule)]
    assert t[hits[0].start : hits[0].end] == value


def test_name_hiragana_sama_mixed_with_others():
    """「様」と「さま」の宛名が並んでも1件ずつ拾い、手前の「お客さま」は拾わない。"""
    names = [h.value for h in detect(normalize("お客さまの山田さま、田中様、鈴木花子さま")) if h.pii_type == "name"]
    assert names == ["山田さま", "田中様", "鈴木花子さま"]


@pytest.mark.parametrize(
    "text",
    [
        "皆さま・お客さま・神さま・王さま・お子さま・奥さま・旦那さま",
        "お疲れさまです・ご苦労さまでした・おかげさまで・お互いさま",
        "関係者さま・担当者さま・ご家族さま",  # 様の形と同じ除外の語
        "さまざまな人・いろいろさまざま・森をさまよう・すさまじい",
        "あからさま・ありさま",
        "用紙を上下逆さまにセットしない・画像が天地逆さまに出る・左右逆さま",
        "たなかさん",
        # 直前が店・者・社・先の立場・相手先の語（「様」の形でも拾わない）
        "個人事業主の加盟店さま・生産者さま・口座開設者さま・協力会社さま・お得意先さま",
        "個人事業主の加盟店様・生産者様・口座開設者様・協力会社様・お得意先様",
    ],
)
def test_name_hiragana_sama_not_found(text):
    assert "name" not in types_of(text)


def test_name_hiragana_sama_same_key_as_kanji():
    """異なる値の数えでは「さま」も敬称として外し、「様」の形と同じ値に扱う。"""
    from pii_checker.engine import distinct_key

    assert (
        distinct_key("name", "山田太郎さま") == distinct_key("name", "山田太郎様") == distinct_key("name", "山田太郎")
    )


@pytest.mark.parametrize(
    "text, value, conf, rule",
    [
        ("山田先生", "山田先生", "LOW", "よくある姓＋敬称"),
        ("山田太郎先生へ", "山田太郎先生", "MEDIUM", "よくある姓＋敬称"),
        ("山田太郎 先生", "山田太郎 先生", "MEDIUM", "よくある姓＋敬称"),
        ("山田太郎　先生", "山田太郎 先生", "MEDIUM", "よくある姓＋敬称"),  # 全角の空白は normalize で半角になる
        ("担任の山田先生より", "山田先生", "LOW", "よくある姓＋敬称"),
        ("宮沢賢治先生", "宮沢賢治先生", "LOW", "漢字の名前＋様・殿"),  # 姓の一覧に無い姓
        ("宮沢篤士先生", "宮沢篤士先生", "LOW", "漢字の名前＋様・殿"),  # 「士」「生」で終わる名
        ("宮沢弥生先生", "宮沢弥生先生", "LOW", "漢字の名前＋様・殿"),
        ("織田信長先生", "織田信長先生", "LOW", "漢字の名前＋様・殿"),  # 「長」で終わる名
        ("伊達政長先生へ", "伊達政長先生", "LOW", "漢字の名前＋様・殿"),
        ("山田先生方へ", "山田先生", "LOW", "よくある姓＋敬称"),  # 様の形の「山田様方」と同じ
        ("ヤマダタロウ先生", "ヤマダタロウ先生", "LOW", "カタカナのよくある姓（＋名）＋様・殿"),
        ("やまだ たろう 先生", "やまだ たろう 先生", "MEDIUM", "ひらがなのよくある姓（＋名）＋様・殿"),
    ],
)
def test_name_sensei(text, value, conf, rule):
    """敬称を「先生」と書いた宛名を、「様」と書いたときと同じ規則・確度で拾う。"""
    t = normalize(text)
    hits = [h for h in detect(t) if h.pii_type == "name"]
    assert [(h.value, h.confidence.name, h.rule) for h in hits] == [(value, conf, rule)]
    assert t[hits[0].start : hits[0].end] == value


def test_name_sensei_mixed_with_others():
    """「先生」「様」「さま」の宛名が並んでも1件ずつ拾う。"""
    names = [h.value for h in detect(normalize("山田先生、田中様、鈴木花子さま")) if h.pii_type == "name"]
    assert names == ["山田先生", "田中様", "鈴木花子さま"]


@pytest.mark.parametrize(
    "text",
    [
        "高校の先生・担任の先生・恩師の先生・お医者さんの先生",
        "校長先生・教頭先生・副校長先生・理事長先生・顧問先生",
        "小学校先生・主治医先生・担当医先生・家庭教師先生・塾講師先生",
        "諸先生方・大先生・先生方へ",
        "保健室先生・保育園先生・大学病院先生・体育館先生・英会話先生・担任教諭先生",
        "本校非常勤先生・教育実習先生・生活指導先生・高校数学先生・中学英語先生",
        "代議士先生・司法書士先生・行政書士先生・保育士先生・公認会計士先生・社労士先生",
        "高校日本史先生・政治経済先生・野球部監督先生・総理大臣先生",
        # 職・場所の字＋「長」（「長」で終わる名は拾うので語で見る）
        "副院長先生・病院長先生・委員長先生・看護師長先生・編集長先生・工場長先生・教育長先生",
        "生徒会長先生・学部長先生・料理長先生・幹事長先生・学科長先生・研究科長先生・学年長先生",
        "看護長先生・部門長先生・所属長先生・組合長先生・裁判長先生・機関長先生・診療科長先生",
        "上等兵長先生・車掌長先生・警備長先生・神官長先生・司令長先生・税関長先生",
        # 「…先」＋「生…」の語（敬称の「先生」でない）
        "緊急連絡先生年月日・会社勤務先生年月日",
        "受注優先生産・家族優先生活・共通祖先生物・海外勤務先生活・新規取引先生産",
        "原価優先生産・原始祖先生物",  # 姓の一覧の「原」で始まる
    ],
)
def test_name_sensei_not_found(text):
    assert "name" not in types_of(text)


def test_name_sensei_same_key_as_kanji():
    """異なる値の数えでは「先生」も敬称として外し、「様」の形と同じ値に扱う。"""
    from pii_checker.engine import distinct_key

    assert (
        distinct_key("name", "山田太郎先生") == distinct_key("name", "山田太郎様") == distinct_key("name", "山田太郎")
    )


@pytest.mark.parametrize(
    "text, value, rule",
    [
        ("氏名（フリガナ）ヤマダ タロウ", "ヤマダ タロウ", "氏名の見出し語＋名前"),
        ("氏名(ふりがな) やまだ たろう", "やまだ たろう", "氏名の見出し語＋名前"),
        ("氏名（漢字）山田太郎", "山田太郎", "氏名の見出し語＋名前"),
        ("お名前（カナ）：ヤマダ タロウ", "ヤマダ タロウ", "氏名の見出し語＋名前"),
        ("氏名(必須): 宮沢賢治", "宮沢賢治", "氏名の見出し語＋名前"),  # 「:」の区切りなら姓の一覧に無い姓も
        ("氏名【フリガナ】ヤマダタロウ", "ヤマダタロウ", "氏名の見出し語＋名前"),
        ("保護者名（続柄）山田花子", "山田花子", "氏名の見出し語＋名前"),
        ("氏名（ローマ字）Taro Yamada", "Taro Yamada", "氏名の見出し語＋ローマ字の名前"),
        ("氏名（英字）: YAMADA Taro", "YAMADA Taro", "氏名の見出し語＋ローマ字の名前"),
        # 1行の帳票の後ろの欄は値に入れない
        ("氏名（フリガナ）ヤマダタロウ　電話 03-1234-5678", "ヤマダタロウ", "氏名の見出し語＋名前"),
        ("氏名（フリガナ）ヤマダ タロウ 年齢 40", "ヤマダ タロウ", "氏名の見出し語＋名前"),
        ("氏名（漢字）山田 太郎 年齢 40", "山田 太郎", "氏名の見出し語＋名前"),
        ("氏名（ふりがな） やまだ たろう 電話", "やまだ たろう", "氏名の見出し語＋名前"),
        # 見出し語と括弧のあいだの空白・〔〕の括弧
        ("氏名 （フリガナ） ヤマダ タロウ", "ヤマダ タロウ", "氏名の見出し語＋名前"),
        ("氏名〔フリガナ〕ヤマダ タロウ", "ヤマダ タロウ", "氏名の見出し語＋名前"),
    ],
)
def test_name_label_with_note(text, value, rule):
    """見出し語の後ろに括弧の注記が付いても、注記の無い見出し語の形と同じ規則・確度で拾う。"""
    t = normalize(text)
    hits = [h for h in detect(t) if h.pii_type == "name"]
    assert [(h.value, h.confidence.name, h.rule) for h in hits] == [(value, "MEDIUM", rule)]
    assert t[hits[0].start : hits[0].end] == value


@pytest.mark.parametrize(
    "text",
    [
        # 記入欄の説明の文（区切りなし・空白だけの区切りは、値の形を絞る）
        "氏名（必須）を入力してください",
        "氏名（フリガナ）は全角カタカナで入力",
        "氏名（フリガナ） は全角カタカナで入力",
        "氏名（漢字）欄・氏名（フリガナ）の欄に記入",
        "氏名(注) 下記参照・氏名（任意） 未入力・名前(name) 説明文",
        "受取人(本人以外) 確認書類が必要です",
        "氏名（カナ）　カタカナで",
        # 値が別の欄の見出し・会社・部署（注記の無い見出し語の形と同じ除外）
        "氏名（漢字）　フリガナ　生年月日",
        "宛名（会社名）株式会社山田商事",
        "担当（営業部）営業第一課・担当者（社内） 営業部",
        "お名前（カナ）：",
        # 区切りの無い形は改行をまたがない（注記の無い「氏名\nヤマダ」と同じ）
        "担当（主）\nサポート",
        "氏名（漢字）\n\n佐藤一郎",
        # 会社・法人の略号の注記の後ろは会社の名前
        "宛名（株）山田・宛先（有）佐藤商店・宛名（同）ヤマダ・宛先(株)タナカ",
        # ログの英数字の識別子の注記・長音を含むカタカナの語
        "最終宛先[JJSCJD00] パートナー[JJSCJD01]",
        "担当（主）パートナー・宛先（社内）ユーザー",
    ],
)
def test_name_label_with_note_not_found(text):
    assert "name" not in types_of(text)


@pytest.mark.parametrize(
    "text, values",
    [
        ("担当(主)タナカ 担当(副)スズキ", ["タナカ", "スズキ"]),
        # 姓と名を欄に分けた帳票（「名」の注記は合名会社の略と読まない・2語目の見出し語を値に入れない）
        # 区切りの無い漢字の名だけの値（「太郎」）は、説明の文と見分けられないので拾わない
        ("氏名（姓）山田　氏名（名）太郎", ["山田"]),
        ("お名前（姓）：山田　お名前（名）：太郎", ["山田", "太郎"]),
        ("フリガナ（姓）ヤマダ　フリガナ（名）タロウ", ["ヤマダ", "タロウ"]),
    ],
)
def test_name_label_with_note_two_fields_in_line(text, values):
    """1行に注記つきの見出し語が2つ並んでも、それぞれの値を拾う。"""
    names = [h.value for h in detect(normalize(text)) if h.pii_type == "name"]
    assert names == values


@pytest.mark.parametrize("text", ["ファイルの名前（英字）: 山田太郎", "ファイルの名前（英字）: Kokoro Monogatari"])
def test_name_label_with_note_thing_label_is_low(text):
    """物の名前の項目は、注記があっても注記の無い形と同じく 低。"""
    hits = [h for h in detect(normalize(text)) if h.pii_type == "name"]
    assert [h.confidence.name for h in hits] == ["LOW"]


@pytest.mark.parametrize(
    "text, value, conf",
    [
        ("氏名: Taro Yamada", "Taro Yamada", "MEDIUM"),
        ("氏名：YAMADA Taro", "YAMADA Taro", "MEDIUM"),  # 姓を全部大文字で先に書く形
        ("氏名 Kenji Miyazawa", "Kenji Miyazawa", "MEDIUM"),  # 日本語の見出し語なら姓の一覧に無い姓も拾う
        ("<氏名>Hanako Suzuki</氏名>", "Hanako Suzuki", "MEDIUM"),
        ("宛名 Taro Yamada 様", "Taro Yamada", "MEDIUM"),
        ("Name: Taro Yamada", "Taro Yamada", "MEDIUM"),
        ('"name": "Ichiro Satoh"', "Ichiro Satoh", "MEDIUM"),  # 長音を h で書いた姓
        ("Customer name = TANAKA Ichiro", "TANAKA Ichiro", "MEDIUM"),
        ("Name: Taro Ohta.", "Taro Ohta", "MEDIUM"),  # 文末の「.」
        ("氏名: Taro Yamada-san", "Taro Yamada", "MEDIUM"),  # 敬称の「-san」
        ('name = "Taro Yamada"', "Taro Yamada", "MEDIUM"),
        ("Name: YAMADA, Taro", "YAMADA, Taro", "MEDIUM"),  # 姓を先に書いて「,」で区切る形
        ("氏名: Yamada, Taro", "Yamada, Taro", "MEDIUM"),
        ("Name: Taro Yamada, Company: Acme", "Taro Yamada", "MEDIUM"),  # 次の項目の見出し語は会社の語と読まない
        ("Name: Taro Yamada, Co-founder", "Taro Yamada", "MEDIUM"),
        ("氏名: Shōhei Ōtani", "Shōhei Ōtani", "MEDIUM"),  # 長音記号の綴り
        ("Name: Taro Satō", "Taro Satō", "MEDIUM"),
        ("氏名: Shin'ichi Abe", "Shin'ichi Abe", "MEDIUM"),
        ("氏名: Jun'ichirō Tanizaki", "Jun'ichirō Tanizaki", "MEDIUM"),
        ("宛先: Taro Yamada", "Taro Yamada", "MEDIUM"),  # 「宛先」でも、よくある姓の綴りがあれば拾う
        ("宛先: Ishizuka Haruka 様", "Ishizuka Haruka", "MEDIUM"),  # 敬称が続けば姓の一覧に無くても拾う
        ("氏名: YAMADA Ken", "YAMADA Ken", "MEDIUM"),  # 1語目が姓なら2語目の「Ken」を地名の語尾と読まない
        ("氏名: Tanaka An", "Tanaka An", "MEDIUM"),
        ('User(name="Taro Yamada")', "Taro Yamada", "LOW"),  # 関数の引数（漢字の名前と同じ扱い）
        ("ファイルの名前: Kokoro Monogatari", "Kokoro Monogatari", "LOW"),  # 物の名前の項目
    ],
)
def test_romaji_name_after_label(text, value, conf):
    """見出し語の後のローマ字の氏名を拾う（Rust 版の式に無いので両方の経路の後で足す）。"""
    t = normalize(text)
    hits = [h for h in detect(t) if h.pii_type == "name"]
    assert [(h.value, h.confidence.name) for h in hits] == [(value, conf)]
    assert t[hits[0].start : hits[0].end] == value


@pytest.mark.parametrize(
    "text",
    [
        "name: Build Release",  # 子音で終わる語はローマ字の綴りでない
        "name: Run Tests",
        "Name: Make Sure",  # 英語の見出し語は、どちらかがよくある姓の綴りのものだけ
        "name: Honda Motor",
        "name: Honda Giken",  # 会社の語を含む
        "name: Kubota Motors",
        "氏名: Sato Shoji Co",  # 後ろに会社の語が続く
        "filename: Taro Yamada",  # 別の物の名前の見出し語
        "company name: Taro Yamada",
        "name: taro yamada",  # 小文字だけの語は設定の値に多い
        "氏名: Taro Yamada.txt",  # ファイル名の続き
        "氏名: John Smith",  # ヘボン式の綴りでない名前は拾わない（割り切り）
        "氏名 NAME IN FULL",  # 二か国語の様式の英語の見出し
        "氏名 NAME AGE",
        "担当 NO DATA",
        "名前: Base Image",
        "宛先: Tokyo Japan",  # 地名
        "宛先: Chiyoda, Chiba",  # 「宛先」は場所にも使うので、よくある姓の綴りが無ければ拾わない
        "宛先: Kumamoto, Kyushu",
        "担当: Kita Ku",  # 2語目が地名の語尾
        "宛先 Narita Kuko",
        "名前 Machine Region",
        "Name: Tanaka Kensetsu",  # 会社・学校の語
        "Name: Sato Gakuen",
    ],
)
def test_romaji_name_after_label_not_found(text):
    assert "name" not in types_of(text)


@pytest.mark.parametrize(
    "text, value, conf",
    [
        ("山田太郎 様", "山田太郎 様", "MEDIUM"),
        ("山田太郎　殿", "山田太郎 殿", "MEDIUM"),  # 全角の空白は normalize で半角になる
        ("山田 太郎 様", "山田 太郎 様", "MEDIUM"),  # 姓と名の間の空白と敬称の前の空白の両方
        ("田中部長 殿", "田中部長 殿", "MEDIUM"),
        ("鈴木一郎 様へ", "鈴木一郎 様", "MEDIUM"),
        ("東海林健一 様", "東海林健一 様", "LOW"),  # よくある姓で始まらない漢字5字
        ("山田太郎 様方", "山田太郎 様", "MEDIUM"),  # 空白の無い「山田太郎様方」と同じく世帯主の名前を拾う
    ],
)
def test_name_honorific_after_space(text, value, conf):
    """敬称の前に空白がある宛名を、空白の無い形と同じ確度で拾う（値は空白と敬称を含む）。"""
    t = normalize(text)
    hits = [h for h in detect(t) if h.pii_type == "name"]
    assert [(h.value, h.confidence.name) for h in hits] == [(value, conf)]
    assert t[hits[0].start : hits[0].end] == value


@pytest.mark.parametrize(
    "text",
    [
        "お客 様",
        "関係者 様",
        "ご担当者 様",
        "システムの仕 様",
        "表示 様式",
        "以下の 様子",
        "天皇陛下 殿下",
        "記念 殿堂",
        "各位 様",
        "東海林健一 様方",  # 漢字3〜5字の経路は空白の無い形と同じく様方を拾わない
        "各種業界 様々な",
    ],
)
def test_name_honorific_after_space_not_found(text):
    assert "name" not in types_of(text)


@pytest.mark.parametrize("use_rust", [True, False])
@pytest.mark.parametrize(
    "text, value, conf, rule",
    [
        ("山田太郎  様", "山田太郎  様", "MEDIUM", "よくある姓＋敬称"),
        ("山田太郎　　様", "山田太郎  様", "MEDIUM", "よくある姓＋敬称"),  # 全角の空白は normalize で半角になる
        ("山田太郎\t様", "山田太郎\t様", "MEDIUM", "よくある姓＋敬称"),
        ("山田太郎 　殿", "山田太郎  殿", "MEDIUM", "よくある姓＋敬称"),
        ("山田  様", "山田  様", "MEDIUM", "よくある姓＋敬称"),  # 空白1つの「山田 様」と同じ 中
        ("宛名は山田太郎          様です", "山田太郎          様", "MEDIUM", "よくある姓＋敬称"),  # 空白10個まで
        ("山田太郎  様方", "山田太郎  様", "MEDIUM", "よくある姓＋敬称"),
        ("東海林健一  様", "東海林健一  様", "LOW", "漢字の名前＋様・殿"),
        ("ヤマダ タロウ  様", "ヤマダ タロウ  様", "MEDIUM", "カタカナのよくある姓（＋名）＋様・殿"),
        ("やまだ たろう\t殿", "やまだ たろう\t殿", "MEDIUM", "ひらがなのよくある姓（＋名）＋様・殿"),
        ("山田太郎  さま", "山田太郎  さま", "MEDIUM", "よくある姓＋敬称"),
        ("ヤマダタロウ\tさま", "ヤマダタロウ\tさま", "LOW", "カタカナのよくある姓（＋名）＋様・殿"),
        ("山田太郎  先生", "山田太郎  先生", "MEDIUM", "よくある姓＋敬称"),
    ],
)
def test_name_honorific_after_multi_space(monkeypatch, text, value, conf, rule, use_rust):
    """敬称の前の空白が重なる・タブの宛名を、空白1つの形と同じ規則名・確度で拾う（値は空白の並びと敬称を含む）。"""
    from pii_checker import detectors

    if not use_rust:
        monkeypatch.setattr(detectors, "_RUST", None)
    elif detectors._RUST is None:
        pytest.skip("Rust 拡張が無い")
    detectors._short_cache.clear()
    t = normalize(text)
    hits = [h for h in detect(t) if h.pii_type == "name"]
    assert [(h.value, h.confidence.name, h.rule) for h in hits] == [(value, conf, rule)]
    assert t[hits[0].start : hits[0].end] == value
    detectors._short_cache.clear()


@pytest.mark.parametrize(
    "text",
    [
        "お客  様",
        "皆\t様",
        "システムの仕  様",
        "山田太郎  様式第1号",
        "記念  殿堂",
        "各位　　様",
        "東海林健一  様方",
        "山田太郎           様",  # 空白11個は表を空白でそろえた別の欄とみなす
        "担任の  先生",
        "優先  生産",
        "山田太郎  さまざまな",
        "山田太郎  先生年月日",
        # 敬称の前のタブは、除外の語と比べる前に空白と同じく詰める
        "関係者\t様",
        "関係者\t殿",
        "連絡先\t様",
        "申込者\t様",
        "緊急連絡先\tさま",
    ],
)
def test_name_honorific_after_multi_space_not_found(text):
    assert "name" not in types_of(text)


@pytest.mark.parametrize("use_rust", [True, False])
@pytest.mark.parametrize(
    "text, value, rule",
    [
        ("氏名: 金子みすゞ", "金子みすゞ", "氏名の見出し語＋名前"),  # 以前は「金子みす」で切れた
        ("宛先: 金子みすゞ", "金子みすゞ", "氏名の見出し語＋名前"),
        ("氏名: 佐藤こゝろ\n", "佐藤こゝろ", "氏名の見出し語＋名前"),
        ("名前: いすゞ", "いすゞ", "氏名の見出し語＋名前"),
        ("氏名: サトウ ミスヾ", "サトウ ミスヾ", "氏名の見出し語＋名前"),
        ("さとう みすゞ様", "さとう みすゞ様", "ひらがなのよくある姓（＋名）＋様・殿"),  # 以前は0件
        ("さとう こゝろ殿", "さとう こゝろ殿", "ひらがなのよくある姓（＋名）＋様・殿"),
    ],
)
def test_name_with_kana_iteration_mark(monkeypatch, text, value, rule, use_rust):
    """仮名の踊り字（ゝ・ゞ・ヽ・ヾ）を含む名を、踊り字の無い名と同じ規則で拾う（値は元の踊り字のまま）。"""
    from pii_checker import detectors

    if not use_rust:
        monkeypatch.setattr(detectors, "_RUST", None)
    elif detectors._RUST is None:
        pytest.skip("Rust 拡張が無い")
    detectors._short_cache.clear()
    t = normalize(text)
    hits = [h for h in detect(t) if h.pii_type == "name"]
    assert [(h.value, h.confidence.name, h.rule) for h in hits] == [(value, "MEDIUM", rule)]
    assert t[hits[0].start : hits[0].end] == value
    detectors._short_cache.clear()


@pytest.mark.parametrize("text", ["ゞ様", "氏名: 々ゝ", "こゝろ", "みすゞ様", "心のこゝろ様"])
def test_name_with_kana_iteration_mark_not_found(text):
    assert "name" not in types_of(text)


@pytest.mark.parametrize(
    "text, folded",
    [
        ("みすゞ", "みすず"),
        ("こゝろ", "こころ"),
        ("ずゝ", "ずす"),  # ゝは前の字の清音
        ("あゞ", "ああ"),  # 濁らない字はその字のまま
        ("ミスヾ", "ミスズ"),
        ("ゝ山", "ゝ山"),  # 文の頭
        ("山ゝ", "山ゝ"),  # 漢字の後
        ("カゝ", "カゝ"),  # ひらがなの踊り字がカタカナの後
        ("こゝゝ", "こここ"),  # 続く踊り字は寄せた字を繰り返す
    ],
)
def test_fold_kana_iteration(text, folded):
    from pii_checker.detectors import fold_variants

    out = fold_variants(text)
    assert out == folded
    assert len(out) == len(text)


@pytest.mark.parametrize(
    "text",
    [
        "z@FlaxRobertaPreLayerNormLayerCollection.setup.",  # 実在しない TLD（Python の識別子）
        "x-0@TestDataFramePlots.test_plot",  # 予約語の .test
        "6x@W.lC",  # 大文字小文字の混ざり（.lc は実在する）
        "2x@A13.BCA+",  # 実在しない TLD
        "@Inject x@org.example.annotation.Data",  # Java の注釈（.data は実在する）
        "\x00x@r.JO\x01",  # バイナリの断片（1文字のラベル＋大文字の TLD）
        "\x00x@builtins.BaseExceptionl\x01",  # 末尾の1文字を外しても TLD にならない
        "icon@2x.png",  # 画像の名前（.pn は国の TLD だが、拡張子の .png から1文字を外したもの）
        "logo@3x.zip",  # 倍率つきの名前（.zip は実在の TLD）
        # mypy のキャッシュ（.mypy_cache の *.db）の型・モジュールの名前の並び
        "click.utils(click.core@click.shell_completion(__future",  # 識別子の途中で .shell が切れる
        "\x04j_pytest.debugging.PytestPdbWrapper@151.do_continue\x03",  # 同じく .do
        "pandas._libs.missing:pandas._libs.tslibs@pandas.tseries.offsets2collections.abc,",  # ローカル部に「._」
        "tarfile.FilterError4tarfile.TarError8builtins.Exception@builtins.Ba\x01",  # 頭文字の大文字の TLD＋CamelCase
    ],
)
def test_email_needs_real_tld(text):
    """メールアドレスの形でも、TLD が実在しない・識別子の形のものは拾わない（実物の検査の生データ走査から）。"""
    assert "email" not in types_of(text)


@pytest.mark.parametrize(
    "text",
    [
        "taro.yamada@example.jp",
        "TARO@EXAMPLE.CO.JP",
        "taro@gmail.Com",  # 2つのラベルの頭文字の大文字は人の書き方もある
        "hanako@example.tokyo",
        "admin@corp.local",  # 社内の .local
        "Taro@Example.Org",
        "見積_taro@example.com_memo.txt",  # アドレス入りのファイル名（よく使う TLD は「_」が続いても残す）
        "taro@example.co.jp_2024.pdf",
        "hanako@example.shop_2024.pdf",  # 「_」の後が数字なら識別子の続きとみなさない
        "taro@example.de_memo.txt",  # 国の2文字の TLD は「_＋小文字」が続いても残す
        "hanako@mail.example.co.uk_a.txt",
        "taro@example.tokyo_memo.pdf",  # よく使う汎用の TLD も残す
        "taro@example.biz_list.csv",
        "user@example.org_Memo",  # 「_」の後が大文字なら識別子の続きとみなさない
        "taro_yamada@example.shop",  # ローカル部の「_」だけなら残す
        "john._smith@example.com",  # 「._」でもドメインが2段なら残す
        "Taro.Yamada@gmail.Com",  # 頭文字の大文字の並びは CamelCase ではない
    ],
)
def test_email_with_real_tld_kept(text):
    assert "email" in types_of(text)


@pytest.mark.parametrize(
    "text, value",
    [
        ("\x00taro@gmail.comz\x05", "taro@gmail.com"),
        ("(x@cpan.orgE\x01", "x@cpan.org"),
        ("<x@cam.ac.ukE\x01", "x@cam.ac.uk"),  # 国の TLD は、後ろが大文字で始まるときだけ
        ("メール taro@example.comTEL 03-1234-5678", "taro@example.com"),  # 改行の消えた本文
        ("info2@example.co.jpTel", "info2@example.co.jp"),
    ],
)
def test_email_trailing_type_byte_trimmed(text, value):
    """.pyc の中のアドレスの直後に次の文字列の型の1バイト（z・E など）が続いたものは、その1文字を外して拾う。"""
    hits = [h for h in detect(normalize(text)) if h.pii_type == "email"]
    assert [h.value for h in hits] == [value]
    assert text[hits[0].start : hits[0].end] == value


@pytest.mark.parametrize(
    "text",
    [
        "JANコード 4901234567894",
        "注文番号 202410170001",
        "金額 1,234,567円",
        "日付 2024-10-17 会議",
        "フリーダイヤル 0120-123-456",
        "検査数字が合わない 123456789012",
        "Luhn が通らない 4111 1111 1111 1112",
        "商品コード ABC-1234-5678",
        "バージョン 10.0.19045.1234",
        "株式会社サンプル 本社 TEL 03-1234-5678 FAX 03-1234-5679",
        "口座残高：1234567円",
        "口座振替額 2500000",
        "注文番号 4111111111111111",
        "品番 123-4567 東京都向け",
        "SN 08012345678",
        # フリーダイヤル等はどの書き方でも外す（空白区切り・区切りなしで 0800・0990 が残っていた）
        "TEL 0800 123 4567",
        "TEL 0990123456",
        "TEL 0570-123-456",
    ],
)
def test_no_false_positive(text):
    found = types_of(text)
    assert not {k for k, v in found.items() if v in ("high", "medium")}, found


@pytest.mark.parametrize(
    "text",
    [
        "運転免許：有 個人番号：123456789018",
        "運転免許 有、マイナンバー 123456789018",
        "免許証：有 個人番号：123456789018",
    ],
)
def test_my_number_after_license_field_is_not_taken_as_license(text):
    """申込書の「運転免許：有」の欄の後ろの個人番号を、免許証番号と取り違えない（2026-10-18 不具合の修正）。"""
    found = types_of(text)
    assert found.get("my_number") == "high" and "drivers_license" not in found, found


@pytest.mark.parametrize(
    "text",
    [
        "所在地 東京都港区 03-1234-5678",
        "東京都港区 2024-10-18 開催",
        "神奈川県横浜市 10-15名",
        "東京都港区 3番会議室",
    ],
)
def test_space_after_city_needs_town_name(text):
    """市区町村の後の空白は、町名が続くときだけ住所の続きとみなす（日付・電話・人数を番地と取り違えない）。"""
    assert "address" not in types_of(text), types_of(text)


def test_card_number_is_not_also_my_number():
    assert "my_number" not in types_of("4111 1111 1111 1111")


def test_header_categories():
    assert header_category("氏名") == "name"
    assert header_category("顧客名") == "name"
    assert header_category("会社名") is None
    assert header_category("商品名") is None
    assert header_category("電話番号") == "phone"
    assert header_category("生年月日") == "birthdate"
    assert header_category("E-mail") == "email"
    assert header_category("マイナンバー") == "my_number"
    assert header_category("MAC Address") is None
    assert header_category("本社所在地") is None
    assert header_category("メールアドレス") == "email"
    assert header_category("担当者") == "name"


@pytest.mark.parametrize(
    "header, category",
    [
        ("Surname", "name"),
        ("Given Name", "name"),
        ("Family Name", "name"),
        ("FAMILY_NAME", "name"),
        ("Furigana", "name"),
        ("ADDR", "address"),
        ("Credit Card", "credit_card"),
        ("CC Number", "credit_card"),
        ("Individual Number", "my_number"),
        ("Driver's License", "drivers_license"),
        ("Drivers License No", "drivers_license"),
        ("Driver License", "drivers_license"),
    ],
)
def test_english_header_categories(header, category):
    """英語の見出しも、日本語の同じ意味の見出し（姓・名・フリガナ・住所・カード番号・個人番号・免許証）と同じ種類に読む。"""
    assert header_category(header) == category


@pytest.mark.parametrize("header", ["Kana", "Kana Input", "File Name", "Cell", "City", "Account No", "Acc Number"])
def test_english_headers_that_are_not_pii_columns(header):
    """足した語の近くの見出しで、個人情報の列としないもの（「Kana」はローマ字の名前（佳奈）にもあるので見出しにしない）。"""
    assert header_category(header) is None, header


def test_context_has_no_raw_values():
    from pii_checker.detectors import masked_context

    text = normalize("氏名:東海林一郎 電話:090-1234-5678 住所:東京都港区六本木6-10-1")
    hit = [h for h in detect(text) if h.pii_type == "phone"][0]
    ctx = masked_context(text, hit.start, hit.end, mask_value("phone", hit.value))
    assert "東海林一郎" not in ctx and "6-10-1" not in ctx and "六本木" not in ctx, ctx


def test_header_value_hits_unknown_name():
    # 辞書に無い名前でも、列見出しが氏名なら拾う
    assert "name" in types_of("鬼瓦 権左衛門", header="氏名")
    assert types_of("株式会社サンプル", header="会社名") == {}


@pytest.mark.parametrize(
    "pii_type, value, must_not_contain",
    [
        ("phone", "090-1234-5678", "1234"),
        ("my_number", "123456789018", "12345678"),
        ("email", "taro.yamada@example.jp", "taro"),
        ("credit_card", "4111 1111 1111 1111", "4111 1111 1111"),
        ("name", "山田太郎", "太郎"),
    ],
)
def test_mask_hides_value(pii_type, value, must_not_contain):
    assert must_not_contain not in mask_value(pii_type, value)


def _found(text, header=None):
    from pii_checker.detectors import normalize

    return [(h.pii_type, h.confidence.value) for h in detect(normalize(text), header)]


@pytest.mark.parametrize("text", ["東京都港区 第3会議室1番", "東京都港区 Room3-1"])
def test_room_name_after_space_is_not_address(text):
    """市区町村の空白の後が「第」・英字で始まるもの（部屋の名前）を番地にしない。"""
    assert not [t for t in _found(text) if t[0] == "address"], _found(text)


def test_space_before_town_name_still_found():
    """空白の後が町名の文字なら、今までどおり番地として拾う。"""
    assert ("address", "medium") in _found("東京都千代田区 丸の内1-1-1")


def test_license_with_negated_my_number_word():
    """「免許証番号（個人番号ではない）123…」は免許証番号として拾う（どれにも拾わず落ちていた）。"""
    assert ("drivers_license", "high") in _found("運転免許証番号（個人番号ではない）123456789012")


def test_free_dial_shaped_12_digits_is_low_with_reason():
    """語の無い「0800 1234 5678」（検査数字が偶然合う）は拾わないことはせず 低 にし、番号の形に見えると理由を添える。"""
    hits = [h for h in detect("フリーダイヤル 0800 1234 5678") if h.pii_type == "my_number"]
    assert len(hits) == 1 and hits[0].confidence.value == "low" and "フリーダイヤル" in hits[0].rule, hits


@pytest.mark.parametrize(
    "text",
    [
        "電話 +81-3-1234-5678",
        "Tel: +81 6 1234 5678",
        "+81-45-123-4567",
        "TEL:+81(0)3-1234-5678",
        "+81 (0)3 1234 5678",
        "+81-(0)45-123-4567",
    ],
)
def test_international_landline_is_found(text):
    """「+81-3-…」の固定電話も拾う（今までは携帯の +81 だけだった）。"""
    assert ("phone", "medium") in _found(text), _found(text)


def test_international_landline_of_company_is_low():
    assert ("phone", "low") in _found("株式会社サンプル 本社 +81-3-1234-5678")


def test_fax_next_to_name_is_not_company():
    """「山田太郎 TEL … FAX …」の電話を、FAX の語だけで会社の番号（低）にしない。"""
    found = _found("山田太郎 TEL 03-1234-5678 FAX 03-1234-5679")
    assert found.count(("phone", "medium")) == 2, found


def test_workplace_address_is_personal():
    """「勤務先 〇〇高校 東京都…」は施設の所在地でも、その人の勤め先として 中。"""
    hits = [h for h in detect("勤務先 港高校 東京都港区芝5-1-1") if h.pii_type == "address"]
    assert hits and hits[0].confidence.value == "medium" and not hits[0].needs_person


def test_facility_word_inside_address_column_value():
    """「住所」列の値の中の施設名（「港区役所 東京都…」）も施設の所在地として 低。"""
    hits = [h for h in detect("港区役所 東京都港区芝公園1-5-25", "住所") if h.pii_type == "address"]
    assert hits and all(h.confidence.value == "low" for h in hits), hits
    plain = [h for h in detect("東京都港区芝公園1-5-25", "住所") if h.pii_type == "address"]
    assert plain and plain[0].confidence.value == "medium" and plain[0].needs_person


def test_international_navi_dial_is_not_found():
    """+81 で書いたナビダイヤル（0570）も、国内の書き方と同じく個人の電話にしない。"""
    assert not [t for t in _found("+81-570-01-2345") if t[0] == "phone"]


def test_english_letterhead_is_low():
    assert ("phone", "low") in _found("ABC Co., Ltd. Head Office +81-3-1234-5678")


def test_facility_named_after_prefecture_in_address_column():
    """「大阪府立病院 大阪府…」のように都道府県で始まる施設名も、住所列の値の中で施設とみなす。"""
    hits = [h for h in detect("大阪府立病院 大阪府大阪市中央区1-1-1", "住所") if h.pii_type == "address"]
    assert hits and all(h.confidence.value == "low" for h in hits), hits


@pytest.mark.parametrize("text", ["TEL +81312345678", "+81-3-12345678", "+81312345678"])
def test_international_landline_without_separators(text):
    """区切りの無い +81 の固定電話（vCard の書き出しなど）も拾う。"""
    assert ("phone", "medium") in _found(text), _found(text)


@pytest.mark.parametrize("phone", ["+81-3-1234-5678", "03-1234-5678"])
def test_personal_word_beats_company_word_for_landline(phone):
    """会社の語の近くでも「自宅」などの語があれば、+81 の形も国内の形も 中 にし、当たった語を明細に出す。"""
    hits = [h for h in detect(f"株式会社サンプル 自宅 {phone}") if h.pii_type == "phone"]
    assert hits and hits[0].confidence.value == "medium" and "「自宅」" in hits[0].rule, hits


def test_company_note_names_the_word_found():
    hits = [h for h in detect("ABC Co., Ltd. Head Office +81-3-1234-5678") if h.pii_type == "phone"]
    # 書かれていない「株式会社」ではなく、実際に当たった語を出す
    assert hits and hits[0].confidence.value == "low" and "「Co., Ltd」" in hits[0].rule, hits
    assert "株式会社" not in hits[0].rule


@pytest.mark.parametrize("text", ["TEL +81 (3) 1234-5678", "TEL +81.3.1234.5678"])
def test_international_landline_other_separators(text):
    assert ("phone", "medium") in _found(text), _found(text)


@pytest.mark.parametrize("text", ["1e+81234567890", "1234+81312345678"])
def test_plus81_inside_numbers_is_not_phone(text):
    """数式・長い数字の中の「+81…」を電話番号にしない。"""
    assert not [t for t in _found(text) if t[0] == "phone"], _found(text)


def test_company_word_needs_word_start():
    """「zinc.」の中の「inc.」を会社の語にしない。"""
    hits = [h for h in detect("zinc. tel +81-3-1234-5678") if h.pii_type == "phone"]
    assert hits and hits[0].confidence.value == "medium" and "会社" not in hits[0].rule, hits


# ---------------------------------------------------------------- 番号の種類の追加（在留カード・住民票コード等）


def _conf_of(text: str, pii_type: str, header: str | None = None) -> list[str]:
    return [h.confidence.value for h in detect(normalize(text), header) if h.pii_type == pii_type]


@pytest.mark.parametrize(
    "text, pii_type, conf",
    [
        ("在留カード番号 AB12345678CD", "residence_card", "high"),
        ("在留カード：XY98765432ZW", "residence_card", "high"),
        ("在留カード番号　ＡＢ１２３４５６７８ＣＤ", "residence_card", "high"),
        ("住民票コード 12345678901", "resident_code", "high"),
        ("住民票コード：98765432109", "resident_code", "high"),
        ("雇用保険被保険者番号 1234-567890-1", "employment_insurance", "high"),
        ("雇用保険番号 12345678901", "employment_insurance", "high"),
        ("雇用保険 被保険者番号：1234-567890-1", "employment_insurance", "high"),
        ("社員番号：A12345", "member_id", "low"),
        ("職員番号 2024-0012", "member_id", "low"),
        ("従業員番号 E00123", "member_id", "low"),
        ("会員番号 M-000123", "member_id", "low"),
        ("顧客番号 C123456", "member_id", "low"),
        ("お客様番号 1234567890", "member_id", "low"),
        ("学籍番号 21X1234", "member_id", "low"),
        ("患者番号 000123", "member_id", "low"),
        ("診察券番号 00123456", "member_id", "low"),
        ("口座 0001-234-5678901", "bank_account", "high"),
        ("振込先 0005-123-1234567", "bank_account", "high"),
        ("振込口座 0005-123-1234567", "bank_account", "high"),
        ("引落口座：0009-876-7654321", "bank_account", "high"),
    ],
)
def test_new_number_types_found(text, pii_type, conf):
    assert _conf_of(text, pii_type) == [conf], types_of(text)


@pytest.mark.parametrize(
    "text, pii_type",
    [
        # 語の無いものは拾わない
        ("AB12345678CD", "residence_card"),
        ("型番 AB12345678CD", "residence_card"),
        ("在留カード番号 AB1234567CD", "residence_card"),  # 数字が7桁
        ("在留カードの申請は2024年4月1日から", "residence_card"),
        ("12345678901", "resident_code"),
        ("住民票コード 1234567890", "resident_code"),  # 10桁
        ("住民票コードの記入は不要です", "resident_code"),
        ("1234-567890-1", "employment_insurance"),
        ("雇用保険の加入日 2024年4月1日", "employment_insurance"),
        ("雇用保険料 12,345円", "employment_insurance"),
        ("A12345", "member_id"),
        ("社員番号の欄に記入してください", "member_id"),
        ("会員番号：未登録", "member_id"),
        ("会員番号 ABCDEF", "member_id"),  # 数字を含まない
        ("会員番号 2024年度から変更", "member_id"),
        ("会員番号 1200件", "member_id"),
        ("会員番号 123", "member_id"),  # 3文字
        ("0001-234-5678901", "bank_account"),  # 口座の語が無い
        ("口座残高 0001-234-5678901円", "bank_account"),
    ],
)
def test_new_number_types_need_keyword(text, pii_type):
    assert not _conf_of(text, pii_type), types_of(text)


def test_employment_insurance_is_not_health_insurance():
    """「雇用保険被保険者番号」の「被保険者番号」で、保険証の記号番号として出さない。"""
    for text in ("雇用保険被保険者番号 1234-567890-1", "雇用保険被保険者番号 123456789"):
        found = types_of(text)
        assert "health_insurance" not in found and "employment_insurance" in found, (text, found)
    # 雇用保険の語が無ければ、今までどおり保険証の記号番号
    assert types_of("被保険者番号 1234-567890-1") == {"health_insurance": "medium"}


def test_member_id_header_column_is_low():
    for header in ("社員番号", "職員番号", "会員番号", "顧客番号", "お客様番号", "学籍番号", "患者番号", "診察券番号"):
        assert header_category(header) == "member_id", header
    assert _conf_of("A0123", "member_id", header="社員番号") == ["low"]
    assert not _conf_of("未登録", "member_id", header="会員番号")
    # 「社員名」「患者名」は今までどおり氏名の列
    assert header_category("社員名") == "name" and header_category("患者名") == "name"


def test_new_types_header_columns():
    assert header_category("在留カード番号") == "residence_card"
    assert header_category("住民票コード") == "resident_code"
    assert header_category("雇用保険被保険者番号") == "employment_insurance"
    assert header_category("雇用保険番号") == "employment_insurance"
    assert header_category("雇用保険料") is None
    assert _conf_of("AB12345678CD", "residence_card", header="在留カード番号") == ["high"]
    assert _conf_of("12345678901", "resident_code", header="住民票コード") == ["high"]
    assert _conf_of("1234-567890-1", "employment_insurance", header="雇用保険被保険者番号") == ["high"]
    assert not _conf_of("1234", "resident_code", header="住民票コード")


# ---------------------------------------------------------------- 型番などの近くの電話


@pytest.mark.parametrize(
    "text",
    [
        "型番 090-1234-5678",
        "品番 080-2345-6789",
        "製品コード 070-1111-2222",
        "商品コード 050-1234-5678",
        "部品番号 03-1234-5678",
        "図面番号 06-1234-5678",
        "ISBN 090-1234-5678",
        "JAN 080-1234-5678",
    ],
)
def test_model_number_word_lowers_phone(text):
    hits = [h for h in detect(normalize(text)) if h.pii_type == "phone"]
    assert hits and all(h.confidence.value == "low" for h in hits) and "型番などの番号" in hits[0].rule, hits


@pytest.mark.parametrize(
    "text",
    [
        "型番 TEL 090-1234-5678",
        "型番 X-100 連絡先 090-1234-5678",
        "品番 A-1 携帯 080-2345-6789",
    ],
)
def test_phone_word_right_before_value_beats_model_word(text):
    """電話の語が値のすぐ左（型番の語より値に近い）にあれば、型番の語では下げない。"""
    assert _conf_of(text, "phone") == ["medium"], types_of(text)


@pytest.mark.parametrize(
    "text",
    [
        "整理番号1 山田太郎 090-1234-5678",
        "受付番号5 鈴木花子 090-1234-5678",
        "伝票番号 12 携帯 090-1234-5678",
        "お問い合わせ番号 090-1234-5678",
        "追跡番号 090-1234-5678",
    ],
)
def test_roster_number_words_do_not_lower_phone(text):
    """名簿・受付票にも出る番号の語（整理番号・受付番号など）では、右の携帯を下げない。"""
    assert _conf_of(text, "phone") == ["medium"], types_of(text)


def test_model_word_after_value_does_not_lower():
    assert _conf_of("090-1234-5678 型番", "phone") == ["medium"]


def test_model_word_does_not_lower_phone_column():
    assert _conf_of("型番 090-1234-5678", "phone", header="電話番号") == ["medium"]


def test_grouped_card_number_next_to_model_word_is_low():
    """4桁ずつ区切ったカード番号の形でも、前に品番などの語があり、カードの語が無ければ 低。"""
    assert _conf_of("品番 4111-1111-1111-1111", "credit_card") == ["low"]
    assert _conf_of("カード番号 4111-1111-1111-1111", "credit_card") == ["high"]
    assert _conf_of("4111-1111-1111-1111", "credit_card") == ["high"]


# ---------------------------------------------------------------- 語はあるのに検査数字が合わない番号


@pytest.mark.parametrize("text", ["個人番号 123456789012", "マイナンバー：1234 5678 9013", "123456789012（個人番号）"])
def test_my_number_with_keyword_but_bad_check_digit_is_low(text):
    hits = [h for h in detect(normalize(text)) if h.pii_type == "my_number"]
    assert len(hits) == 1 and hits[0].confidence.value == "low", hits
    assert "検査数字が合わない（打ち間違いの可能性）" in hits[0].rule


@pytest.mark.parametrize(
    "text",
    [
        "検査数字が合わない 123456789012",  # 語が無い
        "個人番号 111111111111",  # 全部同じ数字
        "注文番号 123456789012",
    ],
)
def test_my_number_bad_check_digit_without_keyword_is_not_found(text):
    assert "my_number" not in types_of(text), types_of(text)


@pytest.mark.parametrize(
    "text", ["カード番号 4111 1111 1111 1112", "クレジット 4111111111111112", "Card No. 3530111333300001"]
)
def test_card_with_keyword_but_bad_luhn_is_low(text):
    hits = [h for h in detect(normalize(text)) if h.pii_type == "credit_card"]
    assert len(hits) == 1 and hits[0].confidence.value == "low", hits
    assert "Luhn 検査が合わない（打ち間違いの可能性）" in hits[0].rule


@pytest.mark.parametrize(
    "text",
    [
        "4111 1111 1111 1112",
        "ポイントカード 4111111111111112",
        "カード番号 4444444444444444",
        "カード番号 123456789012",
    ],
)
def test_card_bad_luhn_without_card_number_word_is_not_found(text):
    assert "credit_card" not in types_of(text), types_of(text)


def test_license_number_with_negated_my_number_is_not_my_number():
    """免許証の語の後の12桁は、個人番号の語があっても検査数字が合わなければ免許証番号のまま（マイナンバーの 低 にしない）。"""
    found = types_of("運転免許証番号（個人番号ではない）123456789012")
    assert found == {"drivers_license": "high"}, found


# ---------------------------------------------------------------- 本人確認書類の写し（OCR の文字だけ）


@pytest.mark.parametrize(
    "text, doc",
    [
        ("運転免許証\n氏名 山田 太郎\n交付 令和5年4月1日\n東京都公安委員会", "運転免許証"),
        ("運 転 免 許 証  免許の条件等 眼鏡等", "運転免許証"),
        ("個人番号カード\n有効期限 2030年4月1日まで\n電子証明書の有効期限", "個人番号カード"),
        ("個人番号カード 裏面 個人番号 1234 5678 9018 生年月日 平成元年1月1日", "個人番号カード"),
        ("在留カード\n在留資格 留学\n在留期間 2年", "在留カード"),
        ("在留カード 就労制限の有無", "在留カード"),
        ("健康保険 被保険者証\n記号 12 番号 34\n保険者番号 01234567", "健康保険証"),
        ("被保険者証 記号 12 番号 34", "健康保険証"),
        ("資格確認書 保険者番号 06123456 資格取得年月日 令和5年4月1日", "健康保険証"),
        ("個人番号カード 氏名 山田太郎 生年月日 平成元年1月1日 有効期限 2030年", "個人番号カード"),
        ("日本国旅券 発行年月日 2020年1月1日", "旅券"),
        ("PASSPORT\nDate of issue 01 JAN 2020", "旅券"),
        ("旅券 有効期間満了日 2030年", "旅券"),
    ],
)
def test_id_document_from_ocr(text, doc):
    from pii_checker.detectors import detect_id_documents

    hits = detect_id_documents(normalize(text), from_ocr=True)
    assert [h.value for h in hits] == [doc], hits
    assert hits[0].pii_type == "id_document" and hits[0].confidence.value == "high"


@pytest.mark.parametrize(
    "text",
    [
        "運転免許証のコピーを添付してください",  # 書類の名前だけ
        "個人番号カードをお持ちの方",  # 「個人番号」は名前の語の中だけ
        "在留カードの提示",
        "被保険者証の写し",
        "資格確認書 保険者番号 06123456",  # 被保険者証は一緒に載る語が2つ要る
        "被保険者証の記号を記入してください",
        "個人番号カード 裏面 個人番号 1234 5678 9018",
        "個人番号カード 有効期限の確認",  # 個人番号カードも2つ要る
        "個人番号カードの電子証明書の更新",
        "旅券を持参",
        "PASSPORT photo",
        "公安委員会 交付 有効期限 在留資格 保険者番号 発行年月日",  # 書類の名前が無い
        "",
    ],
)
def test_id_document_needs_both_words(text):
    from pii_checker.detectors import detect_id_documents

    assert detect_id_documents(normalize(text), from_ocr=True) == []


def test_id_document_not_from_plain_text():
    """普通の文書（Word・Excel・テキスト）の文字では判別しない（申込書の見本・説明文で誤検出しないため）。"""
    from pii_checker.detectors import detect_id_documents

    text = normalize("運転免許証（公安委員会が交付したもの）の写しを添付してください")
    assert detect_id_documents(text, from_ocr=False) == []
    assert "id_document" not in types_of(text)


def test_collector_id_document_only_for_ocr_lines():
    from pii_checker.engine import Collector, risk_of
    from pii_checker.models import ItemResult, Status

    text = "運転免許証\n交付 令和5年4月1日\n東京都公安委員会"
    item = ItemResult(path="t", kind="", status=Status.PENDING)
    col = Collector(item, 20)
    col.add_lines(text, location_prefix="2ページ（OCR） ", method="OCR", ocr=True)
    col.finish()
    assert item.conf_counts.get("id_document:high") == 1, item.conf_counts
    f = [f for f in item.findings if f.pii_type == "id_document"]
    assert f and f[0].masked_value == "運転免許証" and f[0].location == "2ページ（OCR）", f
    assert risk_of([item]) == "高"

    plain = ItemResult(path="t", kind="", status=Status.PENDING)
    col = Collector(plain, 20)
    col.add_lines(text, location_prefix="本文 ", method="本文")
    col.finish()
    assert "id_document" not in plain.finding_counts, plain.finding_counts


# ---------------------------------------------------------------- 伏せ方・危険度


@pytest.mark.parametrize(
    "pii_type, value, shown, hidden",
    [
        ("residence_card", "AB12345678CD", "78CD", "AB123456"),
        ("resident_code", "12345678901", "8901", "1234567"),
        ("employment_insurance", "1234-567890-1", "890-1", "1234-567"),
        ("member_id", "M-000123", "0123", "M-00"),
        ("bank_account", "0001-234-5678901", "8901", "0001-234-567"),
    ],
)
def test_mask_new_types_keeps_last_four(pii_type, value, shown, hidden):
    masked = mask_value(pii_type, value)
    assert masked.endswith(shown) and hidden not in masked, masked


def test_mask_id_document_keeps_name():
    assert mask_value("id_document", "運転免許証") == "運転免許証"


def test_critical_types_include_new_number_types():
    from pii_checker.detectors import CRITICAL_TYPES, PII_TYPES

    for t in ("residence_card", "resident_code", "employment_insurance", "id_document"):
        assert t in CRITICAL_TYPES and t in PII_TYPES, t
    assert "member_id" in PII_TYPES and "member_id" not in CRITICAL_TYPES


def test_member_id_alone_is_low_risk():
    from pii_checker.engine import risk_of
    from pii_checker.models import ItemResult, Status

    item = ItemResult(path="t", kind="", status=Status.PENDING)
    item.conf_counts = {"member_id:low": 5}
    assert risk_of([item]) == "低"
    item.conf_counts = {"employment_insurance:medium": 1}
    assert risk_of([item]) == "高"


# ---------------------------------------------------------------- 紛らわしい否定例（番号の形が個人情報に似ているもの）


@pytest.mark.parametrize(
    "text",
    [
        "型番 090-1234-5678",
        "品番 080-2345-6789",
        "製品コード 070-1111-2222",
        "部品番号 03-1234-5678",
        "図面番号 DWG-2024-0012",
        "追跡番号 1234-5678-9018",
        "受付番号 0312345678",
        "整理番号 06-1234-5678",  # 固定電話は人の手がかりが無ければ 低
        "ISBN978-4-12-345678-0",
        "ISBN 4-12-345678-9",
        "ISBN 978-4-00-000000-0 定価1,980円",
        "JAN 4901234567894",
        "JANコード 4512345678901",
        "第3会議室",
        "会議室 A-1203",
        "部屋番号 1203",
        "民法第123条第2項",
        "労働基準法 第36条 第1項第2号",
        "議案第12号",
        "第2024-15号議案",
        "Version 1.2.3",
        "v2.10.4 リリース",
        "ビルド 10.0.19045.1234",
        "2024-10-17 13:45:20",
        "令和6年10月17日 午後3時",
        "会議 10:00-11:00",
        "第2四半期 2024/07/01-2024/09/30",
        "金額 ¥1,234,567",
        "請求額 12,345,678円",
        "合計 1234567890123円",
        "簡易書留 1234-5678-9012",
        "書留番号 1234-5678-9013",
        "注文番号 2024-1017-0001",
        "注文番号 20241017000123",
        "IPアドレス 192.0.2.12",
        "MACアドレス 00:1A:2B:3C:4D:5E",
        "座標 35.681236, 139.767125",
        "シリアル 4111111111111111",
        "品番 4111-1111-1111-1111",
        "ロット番号 0901234567",
        "口座振替日 27日",
        "口座 5000000円",
        "社員番号の欄に記入してください",
        "会員番号 2024年度から変更",
        "在留カードの申請は2024年4月1日から",
        "住民票コードの記入は不要です",
        "AB12345678CD",
        "12345678901",
    ],
)
def test_confusing_numbers_are_not_high_or_medium(text):
    found = types_of(text)
    assert not {k for k, v in found.items() if v in ("high", "medium")}, found


# ---------------------------------------------------------------- 網羅で通っていなかった分岐（T4・2026-11-07）


@pytest.mark.parametrize(
    "category, value, expected",
    [
        ("birthdate", "31138", "high"),  # Excel の日付シリアル値（1985/04/01）
        ("birthdate", "999", None),  # シリアル値の範囲の外
        ("birthdate", "60001", None),
        ("drivers_license", "A-1", None),  # 英数字が4つ未満
        ("drivers_license", "123456789012", "high"),
        ("passport", "TK1234567", "high"),
        ("health_insurance", "1-2", None),
        ("health_insurance", "12345678", "medium"),  # 保険証の番号は人を特定しにくいので 中
        ("residence_card", "AB12-34", None),  # 英数字が8つ未満
        ("residence_card", "ABCDEFGHIJ", None),  # 数字を含まない
        ("residence_card", "AB12345678CD", "high"),
        ("employment_insurance", "1234-567890-1", "high"),
        ("employment_insurance", "1234-567890", None),  # 11桁でない
        ("address", "---", None),  # 記号だけ
    ],
)
def test_header_value_hit_by_category(category, value, expected):
    from pii_checker.detectors import _header_value_hit

    hit = _header_value_hit(category, value)
    assert (hit.confidence.value if hit else None) == expected


def test_diners_card_prefix():
    from pii_checker.detectors import card_prefix_is_plausible

    assert card_prefix_is_plausible("30569309025904")  # 300〜305 で始まる14桁
    assert card_prefix_is_plausible("36227206271667")  # 36 で始まる14桁
    assert types_of("カード番号 30569309025904") == {"credit_card": "high"}


@pytest.mark.parametrize(
    "text",
    [
        "INFO job=1 id=36227206271667 size=5",
        '{"id": "4111111111111111"}',
        "user_id=4111111111111111",
        "request-id: 4111111111111111",
        "trace.ID=4111111111111111",
        "userId=4111111111111111",
        "sessionID:'4111111111111111'",
        "Id=4111111111111111",
        "ログ: id=4111111111111111",  # キーの前が空白で、その前の日本語との間に区切りがある
        "処理完了 id=4111111111111111",
        "【ログ】id=4111111111111111",
        "RequestId=4111111111111111",
        "UserID: 4111111111111111",
    ],
)
def test_card_shape_after_id_key_is_low(text):
    """値のすぐ前が ID の項目のキー（id=・"id":・user_id・userId）なら、識別番号とみなしてカード番号を 低 にする。"""
    assert _conf_of(text, "credit_card") == ["low"]
    assert any("ID の項目のキー" in h.rule for h in detect(normalize(text), None))


@pytest.mark.parametrize(
    "text, conf",
    [
        ("id 4111111111111111", "medium"),  # 区切りの「=」「:」が無い
        ("paid=4111111111111111", "medium"),  # 英単語の末尾の id
        ("valid: 4111111111111111", "medium"),
        ("ids=4111111111111111", "medium"),
        ("uuid=4111111111111111", "medium"),
        ("会員ID: 4111111111111111", "medium"),  # 日本語の項目名の ID はカード番号を書く欄でもある
        ("支払いID: 4111111111111111", "medium"),
        ("会員ＩＤ：4111111111111111", "medium"),  # 全角（normalize で半角になる）
        ("id=\n4111111111111111", "medium"),  # キーと値の間に改行
        ("id=x 4111111111111111", "medium"),  # キーの値はほかにあり、カードの形はその後ろ
        ("card_id=4111111111111111", "high"),  # カードの語が先
        ("id=4111 1111 1111 1111", "high"),  # 4桁ずつの区切りは識別番号の書き方でない
        ("4111111111111111", "medium"),  # 陽性対照
    ],
)
def test_card_shape_without_id_key_is_unchanged(text, conf):
    """ID のキーでないもの・カードの語や4桁の区切りがあるものは今までどおり。"""
    assert _conf_of(text, "credit_card") == [conf]


def test_mask_value_of_blank_is_blank():
    assert mask_value("phone", "   ") == ""


@pytest.mark.parametrize("text", ["関係者様", "ご関係者様各位", "関係者殿", "関係者さんへ", "関 係者様"])
def test_role_word_starting_with_surname_is_not_name(text):
    # 「関係者」は姓の「関」で始まるだけの語（以前は「よくある姓＋敬称」で氏名 中 になっていた）
    assert "name" not in types_of(text)


@pytest.mark.parametrize("text", ["関口様", "関様へ", "田中部長殿", "関 太郎様"])
def test_surname_with_honorific_still_found(text):
    assert "name" in types_of(text)


@pytest.mark.parametrize(
    "text",
    [
        "楽天 約3,600円・松井 約12,600円",  # 証券会社の名前の後の「約」（2026-11-07・株のデータの報告）
        "楽天 当選 33（14.2%）／松井 当選 50（21.5%）",
        "Russell/野村 総合バリュー（配当込み）",
        "[松井 手数料](https://example.com/)",
        "マネックス 通常 0.1%・松井 最低 0.2%",
    ],
)
def test_surname_then_common_word_is_not_name(text):
    assert "name" not in types_of(text)


@pytest.mark.parametrize(
    "text", ["渡辺　勉 9 / 山田　直樹 4", "担当: 松井 実", "佐藤 計子", "佐藤 計", "田中 全", "田中 等"]
)
def test_surname_then_given_name_still_found(text):
    # 1字の名（勉・実・計・全・等）と、一般の語で始まるだけの名（計子）は残す
    assert "name" in types_of(text)


@pytest.mark.parametrize("use_rust", [True, False])
@pytest.mark.parametrize(
    "text, pii_type, value",
    [
        # 「﨑」（U+FA11）・「𠮷」（拡張B）は NFKC でも標準の字にならず、以前は1件も拾えなかった
        ("山﨑 太郎様", "name", "山﨑 太郎様"),
        ("氏名: 𠮷田太郎", "name", "𠮷田太郎"),
        ("差出人 宮﨑 健太 電話", "name", "宮﨑 健太"),
        # 姓の一覧に無い旧字の姓（髙橋・齋藤・中嶋・小澤・渡邉・櫻井）
        ("髙橋 一郎様", "name", "髙橋 一郎様"),
        ("齋藤 花子さん", "name", "齋藤 花子さん"),
        ("担当: 中嶋 実", "name", "中嶋 実"),
        # 漢字の文字クラスの中の旧字の姓（增田・黑田・廣瀨・淺野・靑木・淸水・上埜）
        ("增田 太郎様", "name", "增田 太郎様"),
        ("黑田 花子様", "name", "黑田 花子様"),
        ("廣瀨 一郎さん", "name", "廣瀨 一郎さん"),
        ("淺野 次郎様", "name", "淺野 次郎様"),
        ("靑木 四郎様", "name", "靑木 四郎様"),
        ("淸水 五郎様", "name", "淸水 五郎様"),
        ("上埜 六郎様", "name", "上埜 六郎様"),
        ("名前: 山田 𠀋太", "name", "山田 𠀋太"),  # 名に拡張B の字
        ("住所: 宮﨑県宮﨑市橘通東1-2-3", "address", "宮﨑県宮﨑市橘通東1-2-3"),
    ],
)
def test_variant_kanji_found_with_original_value(monkeypatch, text, pii_type, value, use_rust):
    from pii_checker import detectors

    if not use_rust:
        monkeypatch.setattr(detectors, "_RUST", None)
    elif detectors._RUST is None:
        pytest.skip("Rust 拡張が無い")
    detectors._short_cache.clear()
    norm = normalize(text)
    hits = [h for h in detect(norm) if h.pii_type == pii_type]
    assert [h.value for h in hits] == [value]  # 値は寄せた字ではなく元の字
    assert norm[hits[0].start : hits[0].end] == value
    detectors._short_cache.clear()


@pytest.mark.parametrize(
    "cell, value", [(" 山﨑太郎", "山﨑太郎"), ("　髙橋一郎", "髙橋一郎"), ("  山﨑 太郎  ", "山﨑 太郎")]
)
def test_variant_kanji_header_value_keeps_original(cell, value):
    # 列見出しの値は空白を除いて位置 0 から返るので、位置ではなく値の場所で元の字に戻す
    hits = [h for h in detect(normalize(cell), "氏名") if h.pii_type == "name"]
    assert [h.value for h in hits] == [value]


IVS = chr(0xE0100)  # 異体字セレクタ（見えない字なので chr で書く）


@pytest.mark.parametrize("use_rust", [True, False])
@pytest.mark.parametrize(
    "text, pii_type, value",
    [
        # セレクタが姓と名の間に挟まり、以前は0件（「氏名:」の後ろは姓だけ）だった
        ("山崎" + IVS + " 太郎様", "name", "山崎" + IVS + " 太郎様"),
        ("氏名: 山崎" + IVS + "太郎", "name", "山崎" + IVS + "太郎"),
        ("辻" + chr(0xFE00) + " 太郎様", "name", "辻" + chr(0xFE00) + " 太郎様"),  # 標準の異体字セレクタ
        ("山﨑" + IVS + " 太郎様", "name", "山﨑" + IVS + " 太郎様"),  # 互換漢字の寄せと重なる
        ("住所: 葛" + IVS + "飾区立石1-2-3", "address", "葛" + IVS + "飾区立石1-2-3"),
    ],
)
def test_ivs_found_with_original_value(monkeypatch, text, pii_type, value, use_rust):
    from pii_checker import detectors

    if not use_rust:
        monkeypatch.setattr(detectors, "_RUST", None)
    elif detectors._RUST is None:
        pytest.skip("Rust 拡張が無い")
    detectors._short_cache.clear()
    norm = normalize(text)
    hits = [h for h in detect(norm) if h.pii_type == pii_type]
    assert [h.value for h in hits] == [value]  # 値はセレクタも含めた元の字
    assert norm[hits[0].start : hits[0].end] == value
    detectors._short_cache.clear()


def test_ivs_positions_after_selector():
    # セレクタの後ろの検出も、元の本文の位置で返る
    text = normalize("山崎" + IVS + "様 電話 03-1234-5678")
    hits = [h for h in detect(text) if h.pii_type == "phone"]
    assert [(h.value, text[h.start : h.end]) for h in hits] == [("03-1234-5678", "03-1234-5678")]


def test_ivs_header_value_and_mask():
    hits = [h for h in detect(normalize(" 葛" + IVS + "西花子"), "氏名") if h.pii_type == "name"]
    assert [h.value for h in hits] == ["葛" + IVS + "西花子"]
    # 伏せた値では見えないセレクタを伏せ字に数えない
    assert mask_value("name", "山崎" + IVS + " 太郎様") == mask_value("name", "山崎 太郎様")


def test_ivs_same_value_for_allow_list_and_distinct_count():
    from pii_checker.engine import distinct_key
    from pii_checker.userrules import normalize_allow

    # 許可リストの「山崎太郎」で外れ、異なる値の数えでも同じ人を2人と数えない（敬称の前に印があっても）
    assert normalize_allow("山崎" + IVS + "太郎") == normalize_allow("山崎太郎")
    assert distinct_key("name", "山崎" + IVS + " 太郎様") == distinct_key("name", "山崎 太郎様")
    assert distinct_key("name", "山崎 太郎" + IVS + "様") == distinct_key("name", "山崎太郎")


def test_ivs_many_selectors_positions():
    # 先頭・連続・末尾のセレクタと、複数の検出の位置が元の本文と合う
    text = normalize(IVS + "山崎" + IVS + IVS + " 太郎様 電話 03-1234-5678" + IVS + " 住所: 葛" + IVS + "飾区立石1-2-3")
    hits = detect(text)
    assert {h.pii_type for h in hits} >= {"name", "phone", "address"}
    for h in hits:
        assert text[h.start : h.end] == h.value


# 見えない書式の字（ゼロ幅の空白・つなぎ・語をつなぐ字・BOM・ソフトハイフン）。以前は挟まると氏名・電話・メールが0件
INVISIBLE = [chr(0x200B), chr(0x200C), chr(0x200D), chr(0x2060), chr(0xFEFF), chr(0x00AD)]


@pytest.mark.parametrize("use_rust", [True, False])
@pytest.mark.parametrize("z", INVISIBLE, ids=["ZWSP", "ZWNJ", "ZWJ", "WJ", "BOM", "SHY"])
@pytest.mark.parametrize(
    "text, pii_type, value",
    [
        ("山田{z} 太郎様", "name", "山田{z} 太郎様"),
        ("氏名: 山{z}田太郎", "name", "山{z}田太郎"),
        ("電話 03-1234{z}-5678", "phone", "03-1234{z}-5678"),
        ("taro{z}@example.co.jp", "email", "taro{z}@example.co.jp"),
    ],
)
def test_invisible_format_found_with_original_value(monkeypatch, text, pii_type, value, z, use_rust):
    from pii_checker import detectors

    if not use_rust:
        monkeypatch.setattr(detectors, "_RUST", None)
    elif detectors._RUST is None:
        pytest.skip("Rust 拡張が無い")
    detectors._short_cache.clear()
    norm = normalize(text.format(z=z))
    hits = [h for h in detect(norm) if h.pii_type == pii_type]
    assert [h.value for h in hits] == [value.format(z=z)]  # 値は見えない字も含めた元の並び
    assert norm[hits[0].start : hits[0].end] == hits[0].value
    detectors._short_cache.clear()


@pytest.mark.parametrize(
    "text, expected",
    [
        # 見えない字を区切りに使った本文は、落としてつながっても元の本文の検出を残す
        (
            "mail:taro@example.co.jp" + chr(0x200B) + "tel:03-1234-5678",
            {("email", "taro@example.co.jp"), ("phone", "03-1234-5678")},
        ),
        ("03-1234-5678" + chr(0x200B) + "090-1111-2222", {("phone", "03-1234-5678"), ("phone", "090-1111-2222")}),
        ("taro@example.co.jp" + chr(0x200B) + "foo bar", {("email", "taro@example.co.jp")}),
    ],
)
def test_invisible_format_as_separator_keeps_hits(text, expected):
    _assert_separated(text, expected)


@pytest.mark.parametrize(
    "text, expected",
    [
        # 落とすとつながって1件になる形は、元の本文の検出を採る（評価の指摘）
        (
            "東京都千代田区丸の内1-2-3" + chr(0x200B) + "03-1234-5678",
            {("address", "東京都千代田区丸の内1-2-3"), ("phone", "03-1234-5678")},
        ),
        ("山田様" + chr(0x200B) + "鈴木様", {("name", "山田様"), ("name", "鈴木様")}),
        (
            "山田様" + chr(0x200E) + "鈴木様" + chr(0x200E) + "佐藤様",
            {("name", "山田様"), ("name", "鈴木様"), ("name", "佐藤様")},
        ),
        # 値の後ろの見えない書式の字は値に含めない（異体字セレクタは含める）
        ("山田太郎様" + chr(0x200B) + "。", {("name", "山田太郎様")}),
        ("taro@example.co.jp" + chr(0x00AD), {("email", "taro@example.co.jp")}),
        ("電話 03-1234-5678" + chr(0x200E), {("phone", "03-1234-5678")}),
    ],
)
def test_invisible_format_joined_hits_use_original(text, expected):
    _assert_separated(text, expected)


def test_invisible_format_in_long_line_searched_near_char():
    # 長い行では見えない字の前後だけを元の本文で探す。窓の外の検出も、窓の端で切れた検出も正しく残る
    pad = "あいうえお" * 100
    text = pad + "mail:taro@example.co.jp" + chr(0x200B) + "tel:03-1234-5678 " + pad + " hanako@example.jp"
    _assert_separated(
        text, {("email", "taro@example.co.jp"), ("phone", "03-1234-5678"), ("email", "hanako@example.jp")}
    )


@pytest.mark.parametrize(
    "body, expected",
    [
        (
            "東京都千代田区丸の内1-2-3" + chr(0x200B) + "03-1234-5678",
            {("address", "東京都千代田区丸の内1-2-3"), ("phone", "03-1234-5678")},
        ),
        ("山田様" + chr(0x200B) + "鈴木様", {("name", "山田様"), ("name", "鈴木様")}),
    ],
)
def test_invisible_format_second_char_near_window_end(body, expected):
    # 前の見えない字の窓の終わり近くに次の字があっても、窓を伸ばしてつながった検出を分ける（評価の2周目の指摘）
    k = body.index(chr(0x200B))
    text = "あ" * 300 + chr(0x200B) + "あ" * (498 - 301 - k) + body + " " + "い" * 300
    assert text.index(chr(0x200B), 301) == 498
    _assert_separated(text, expected)


def test_invisible_format_on_every_line():
    # 行ごとに見えない字がある本文（窓を合わせて本文の全体を1回探す）でも、行ごとの検出が揃う
    line = "山田太郎様 電話 03-1234-5678 taro@example.co.jp" + chr(0x200E)
    text = normalize("\n".join([line] * 50))
    hits = detect(text)
    assert sum(h.pii_type == "phone" for h in hits) == 50
    assert sum(h.pii_type == "email" for h in hits) == 50
    for h in hits:
        assert text[h.start : h.end] == h.value


def _assert_separated(text, expected):
    norm = normalize(text)
    hits = detect(norm)
    assert {(h.pii_type, h.value) for h in hits} == expected
    for h in hits:
        assert norm[h.start : h.end] == h.value
    assert [h.start for h in hits] == sorted(h.start for h in hits)


def test_invisible_format_allow_list_and_distinct_count():
    from pii_checker.engine import distinct_key
    from pii_checker.userrules import normalize_allow

    z = chr(0x200B)
    assert normalize_allow("山崎" + z + "太郎") == normalize_allow("山崎太郎")
    assert distinct_key("name", "山崎" + z + " 太郎様") == distinct_key("name", "山崎 太郎様")
    assert mask_value("name", "山崎" + z + " 太郎様") == mask_value("name", "山崎 太郎様")


@pytest.mark.parametrize(
    "text",
    [
        "名前: 戦略の名前。",  # 関数の引数の説明（2026-11-07・株のデータの台本の docstring）
        "名前: 報告に出す名前。省略すると関数名。",
        "名前: 表示用の名前。",
    ],
)
def test_name_label_followed_by_description_is_not_name(text):
    assert "name" not in types_of(text)


def _label_name_confidences(text):
    """「氏名の見出し語＋名前」の検出の確度の一覧。"""
    return [
        h.confidence.name
        for h in detect(normalize(text))
        if h.pii_type == "name" and h.rule.startswith("氏名の見出し語＋名前")
    ]


@pytest.mark.parametrize(
    "text",
    [
        # 固定幅の表の見出し行で、右の列の見出しが個人情報の見出しの語
        "氏名      住所      電話",
        "氏名　　住所　　電話番号　　生年月日",
    ],
)
def test_name_label_beside_pii_header_word_is_not_name(text):
    assert _label_name_confidences(text) == []


@pytest.mark.parametrize(
    "text",
    [
        # 固定幅の表の見出し行の右の列の見出しで、次の行がデータの行（2026-11-07・株のデータの報告の文）
        "名前          年率    超過    最大DD\nベンチ      5.2%    0.0%   -12%",
        "名前      年率      超過\n\nA戦略     3.1%      1.2%",  # 空行をはさんだデータの行
        "名前　　年率　　超過\nベンチ　　5.2%　　0.0%",  # 全角空白の区切り
        "氏名      部署      内線\n山田太郎    営業部    1234",  # 数字が値の列より右にある
        # 帳票の次の行が同じ形になるもの（見出しの語でない項目名＋数字）は、本物の名前でもあるので 低 で残す
        "氏名    山田太郎    営業部\n入社日    2024/01/01    正社員",
        "氏名    山田太郎    フリガナ\nヤマダタロウ    1990    男",
        # 見出しの語の一部の数字（2026-11-19・手元の設計の文書と株の報告）
        "宛先              件数   束の数   1束あたり\n窓口                70     18      3.89",
        # 広い見出し行の次の行で、左の語が空白で割れてセルが増える
        "名前              年率      超過     対照比     最良年除    上位5日除      t      p\n"
        "H1-2 営業CF|素          抜き  +6.67%  +4.06%  +3.42%   +0.91%   +0.45%   1.10  0.331",
        # 5セルの見出し行で、次の行（7セル）の値の列から右の6セルの半分ちょうどに数字がある
        "名前    年率    超過    対照比    勝年\nA戦略    抜き    1    2    3    -    -",
    ],
)
def test_name_label_in_fixed_width_header_row_is_low(text):
    assert _label_name_confidences(text) == ["LOW"]


@pytest.mark.parametrize(
    "text",
    [
        "名前      山田太郎",  # セルが2つだけ
        "名前    山田太郎    年齢 40",  # 行に数字がある（値の入った帳票の行）
        "名前 山田太郎 営業部\n鈴木 3.1% 1.2%",  # 空白1つの区切りは表の列とみなさない
        "氏名    山田太郎    営業部\n電話    03-1234-5678    内線12",  # 次の行の最初のセルが見出しの語
        "氏名    山田太郎    営業部\n勤務地    東京    大阪",  # 次の行に数字が無い
        "氏名    山田太郎    営業部\nA    1    2    3",  # 次の行のセルの数が違う
        "氏名    山田太郎    営業部\n3年    課長    営業",  # 値の列から右のセルに数字が無い
        "お名前    山田太郎    様\n001    田中    東京",
        "氏名    山田太郎    営業部\n\n\n\n2024    1    2",  # 空行が3つ以上はさまる
        "名前      年率      超過",  # 次の行が無く、値が見出しの語でもない（見落とさない側）
        "氏名    山田太郎    1丁目 3",  # 語に続かない数字は値の数
        # 年・月・歳の続く数字は帳票の値（評価で見つかった形）
        "氏名    山田太郎    2024年4月入社\n部署    営業    5",
        "氏名    山田太郎    3年目\n部署    営業    5",
        "氏名    山田太郎    1年目",
        "氏名    山田太郎    30才\n入社日    2024/01/01    正社員",
        "氏名    山田太郎    201号室\n入社日    2024/01/01    正社員",
        "氏名    山田太郎    3丁目\n電話    03-1234-5678    内線12",  # 語の一部の数字でも次の行が見出しの語
        # 広い行でも、次の行の値の列から右の数字が半分に届かない
        "氏名    山田太郎    営業部    課長    東京\n鈴木    花子    人事部    係長    大阪    1",
        # 4セルまでの帳票はセルの数が同じときだけ
        "氏名    山田太郎    営業部    課長\nA    1    2    3    4",
        "氏名    山田太郎    営業部    課長\n鈴木    花子    人事    1    2",
        # 5セルの見出し行で、次の行（7セル）の値の列から右の6セルのうち2セルだけに数字がある
        "名前    年率    超過    対照比    勝年\nA戦略    抜き    1    2    -    -    -",
    ],
)
def test_name_label_not_header_row_still_found(text):
    assert _label_name_confidences(text) == ["MEDIUM"]


@pytest.mark.parametrize(
    "text",
    [
        # 値が別の欄の見出しの語（項目の並び・書類の欄の説明）か、人の名前でない一般の語（2026-11-16・手元の文書）
        "顧客管理システムの情報 氏名 住所 電話番号 ※対象となる方",
        "お取引先のご担当者：氏名、メールアドレス",
        "宛先: 窓口（初回のみ）",
        "`名前: 本文` か本文だけ",
        "担当 組織・人材戦略部門",
    ],
)
def test_name_label_before_field_or_common_word_is_not_name(text):
    assert _label_name_confidences(text) == []


@pytest.mark.parametrize(
    "text",
    [
        # 「〜の名前」「〜の宛先」の項目名（物の名前・宛先）
        "書き出すファイルの名前: 設定ファイル",
        "引数の名前: 検索語は GET なら q",
        "窓口の宛先         再起動で変わった",
        # 値の字数の上限で切れて文が続くもの
        "電話番号、住所、氏名：突然送られてくるメールは無視する",
        "宛先: 提案ダッシュボード（台帳）",
    ],
)
def test_name_label_thing_or_cut_sentence_is_low(text):
    assert _label_name_confidences(text) == ["LOW"]


@pytest.mark.parametrize(
    "text",
    [
        "担当 伊藤佳子",
        "担当者の名前: 山田太郎",  # 「の」の前が物を指す語でない
        "お客様の宛先：佐藤花子",
        "母の名前: 山田花子",
        "お客さまの名前: 山田太郎",
        "請求書の宛先: 山田太郎",
        "送り手の名前: 山田太郎",  # 送り手・モデルは人も指すので物の語に入れない
        "問い合わせ窓口の名前: 佐藤花子",  # 窓口は宛先のときだけ物の語
        "氏名：山田太郎 新宿駅前のマンション",  # 上限で切れたのは空白の後の語
        "氏名：山田太郎様",
        "名前: メイ",  # 列見出しの語（メイ）と同じ仮名の名
    ],
)
def test_name_label_real_names_stay_medium(text):
    assert _label_name_confidences(text) == ["MEDIUM"]


def test_name_label_header_row_check_is_not_quadratic():
    # 改行の無い長い本文で、検出ごとに行の端を本文の全体から探さない（評価で 4 万回 4.9 秒だった）
    import time

    text = "名前    山田    " * 40000
    started = time.perf_counter()
    detect(text)
    assert time.perf_counter() - started < 3.0


@pytest.mark.parametrize(
    "text",
    [
        "名前: 鬼瓦権左衛門",
        # 値は空白の後の語まで取り込むので、後ろの「名前」の語で本物の名前ごと落とさない（評価で見つかった穴）
        "名前: 山田太郎 名前: 鈴木花子",
        "お名前: 山田太郎 お名前（ふりがな）",
        "氏名: 山田太郎 名前を変更した",
    ],
)
def test_name_label_with_real_name_still_found(text):
    assert "name" in types_of(text)


@pytest.mark.parametrize(
    "text",
    [
        # 住所の頭（「東京都千代田区丸」）を氏名として住所と二重に出さない
        "宛先: 東京都千代田区丸の内1丁目2-3 山田太郎",
        "宛名 大阪府大阪市北区梅田1-1-1",
        "宛先: 千代田区丸の内1-2-3",
        # 会社・部署宛て
        "宛先: 株式会社山田商事 御中",
        "宛先: 山田商事株式会社 総務部御中",
        "宛先: 株式会社山田商事",
        "宛先: 有限会社サンプル",
        "担当: 三井住友銀行",
        "宛先: 株式会社山田商事 総務部 御中",
        "宛先: みずほ銀行 新宿支店",
        "宛先: 東京都千代田区",  # 番地の無い地名
        # 地名の後ろへ移した語・位置にも、一般の語・コードの形の判定をかける（評価3周目）
        "宛先: 東京都 窓口",
        "宛先: 東京都千代田区 住所",
        "名前 = 東京都 営業利益 * 2",
        # 切ると1字・長音だけの値（評価で見つけた形。長音だけは落ちていた）
        "宛名: 山東京都港区芝1-2-3",
        "氏名: ーーー",
        "担当: 々々",
        "担当: ーー 東京都千代田区丸の内1-2-3",
    ],
)
def test_name_label_address_or_company_is_not_name(text):
    assert _label_name_confidences(text) == []


@pytest.mark.parametrize(
    "text, value",
    [
        ("氏名: 山田太郎 東京都千代田区丸の内1-2-3", "山田太郎"),
        ("宛先: 株式会社サンプル 山田太郎", "株式会社サンプル 山田太郎"),
        ("宛先: 山田太郎 大阪府大阪市北区梅田1-1-1", "山田太郎"),
        # 住所で切った値は「8字の上限で切れた」ではないので 中 のまま
        ("宛名: 山田太郎東京都港区芝1-2-3", "山田太郎"),
        # 人の名前の後ろの所属は、その語の手前で切る（名前ごと落とさない）
        ("担当: 山田太郎 みずほ銀行", "山田太郎"),
        ("氏名: 山田太郎 株式会社サンプル", "山田太郎"),
        ("宛先: 山田太郎 御中", "山田太郎"),
        ("担当: 阿部 総務部", "阿部"),
        # 会社の後ろに人の名前の語があれば、後ろの別の項目・誤った御中があっても残す（評価2周目で見つけた後退）
        ("担当: 株式会社サンプル 山田太郎 宛先: 鈴木商事御中", "株式会社サンプル 山田太郎"),
        ("宛先: 株式会社サンプル 山田太郎 御中", "株式会社サンプル 山田太郎"),
        ("担当: 株式会社サンプル 阿部", "株式会社サンプル 阿部"),
        # 姓で始まる値は、名前から当たった都道府県なしの住所の 低 では落とさない（評価2周目）
        ("氏名: 山田花子1-2-3", "山田花子"),
        # 番地の無い地名の後ろの名前・名前の後ろの地名
        ("宛先: 東京都千代田区 山田太郎", "山田太郎"),
        ("氏名: 山田太郎 東京都千代田区", "山田太郎"),
        # 住所の式が区切りをまたいで名前まで伸びても、名前は残す（評価3周目）
        ("東京都港区芝公園／担当：山田太郎／TEL：03-1234-5678", "山田太郎"),
        ("東京都港区芝公園|担当:山田太郎|03-1234-5678", "山田太郎"),
    ],
)
def test_name_label_value_stops_before_address(text, value):
    hits = [h for h in detect(normalize(text)) if h.rule.startswith("氏名の見出し語＋名前")]
    assert [(h.value, h.confidence.name) for h in hits] == [(value, "MEDIUM")]


@pytest.mark.parametrize(
    "value",
    [
        "株式会社サンプル",
        "サンプルホールディングス",
        "(株)サンプル",
        "㈱サンプル",
        "サンプル銀行",
        "Sample Holdings Inc.",
        "Ｓａｍｐｌｅ Ｉｎｃ．",  # 全角も normalize の後で同じに読む
        "Sample Inc_",  # 「_」は語の切れ目
        "サンプルホールディングス（株） *",  # 銘柄の表の注の印（記号だけの語）は語に数えない
        "（株）Sample Technologies",  # 頭に法人格・後ろの語に漢字が無い
        "（株）サンプル カンパニー",
    ],
)
def test_company_in_name_column_is_not_name(value):
    # 株の表の英語の見出し「name」の列の銘柄名（2026-11-07）。法人格・会社の語のある値は会社名
    assert "name" not in types_of(value, header="name")


@pytest.mark.parametrize(
    "value",
    [
        "株式会社サンプル 山田様",
        "三井住友銀行 山田太郎",  # 会社名の後に人の名前が続くもの（最後の語に会社の語が無い）
        "株式会社サンプル 山田太郎",  # 頭に法人格があっても、後ろに漢字の名前が続けば残す
        "鬼瓦 権左衛門",
        "Taro Yamada",
        "Ann Incorporated",  # Inc は語の頭だけでは当たらない
        "証田 太郎",
    ],
)
def test_person_in_name_column_still_found(value):
    # 敬称つきの担当者・会社名の後の人の名前・法人格の無い名前は残す（「証田」は語の「証券」でないので当たらない）
    assert "name" in types_of(value, header="name")


@pytest.mark.parametrize(
    "text, absent",
    [
        ("口座残高 1234567円", "bank_account"),  # 口座の語の後ろが金額
        ("口座 支払 1234567", "bank_account"),  # 前に金額の語
        ("振込先 0009-123-1234567円", "bank_account"),
        ("振込先 請求 0009-123-1234567", "bank_account"),
        ("製造番号 09012345678", "phone"),  # 区切りの無い11桁が注文・製造の番号の語の後ろ
        ("電話 0120123456 TEL 0570123456", "phone"),  # 個人の電話ではない番号
        ("被保険者番号 ABCD-EFGH", "health_insurance"),  # 数字を含まない
        ("運転免許 有 個人番号 123456789018", "drivers_license"),  # 個人番号の判定に回す
    ],
)
def test_excluded_forms(text, absent):
    assert absent not in types_of(text)


def test_bare_mobile_and_model_word_are_low():
    assert types_of("番号 09012345678") == {"phone": "low"}  # 区切りも電話の語も無い11桁
    assert types_of("電話 型番 0312345678") == {"phone": "low"}  # 電話の語の後ろに型番の語
    assert types_of("運転免許 有 個人番号 123456789018") == {"my_number": "high"}


@pytest.mark.parametrize(
    "text, pii_type, value, conf",
    [
        ("電話 〇三ー一二三四ー五六七八", "phone", "〇三ー一二三四ー五六七八", "MEDIUM"),
        ("携帯 〇九〇‐一二三四‐五六七八", "phone", "〇九〇‐一二三四‐五六七八", "MEDIUM"),
        ("TEL 〇九〇一二三四五六七八", "phone", "〇九〇一二三四五六七八", "MEDIUM"),  # 区切りなし
        ("電話（〇三）一二三四ー五六七八", "phone", "(〇三)一二三四ー五六七八", "MEDIUM"),  # 全角の括弧は半角になる
        ("電話 〇四五（六七八）九〇一二", "phone", "〇四五(六七八)九〇一二", "MEDIUM"),  # 名刺の縦書きの形
        ("株式会社山田商事 電話 〇三ー一二三四ー五六七八", "phone", "〇三ー一二三四ー五六七八", "LOW"),
        ("〒一〇〇-〇〇〇一 東京都千代田区", "postal_code", "〒一〇〇-〇〇〇一", "MEDIUM"),
        ("〒一二三ー四五六七", "postal_code", "〒一二三ー四五六七", "MEDIUM"),
        ("郵便番号 一〇〇ー〇〇〇一", "postal_code", "一〇〇ー〇〇〇一", "MEDIUM"),
    ],
)
def test_kanji_number_phone_postal(text, pii_type, value, conf):
    """漢数字で書いた電話番号・郵便番号（縦書きの文書・挨拶状）を拾う（両方の経路の後で足す）。"""
    t = normalize(text)
    hits = [h for h in detect(t) if h.pii_type == pii_type]
    assert [(h.value, h.confidence.name) for h in hits] == [(value, conf)]
    assert t[hits[0].start : hits[0].end] == value


@pytest.mark.parametrize(
    "text",
    [
        "電話番号：〇〇〇ー〇〇〇〇ー〇〇〇〇",  # 書式の見本
        "電話 〇三ー〇〇〇〇ー〇〇〇〇",
        "〒〇〇〇-〇〇〇〇",
        "〇三ー一二三四ー五六七八",  # 電話の語が無い
        "電話 一〇三ー一二三四ー五六七八",  # 長い漢数字の並びの途中
        "令和二年三月一〇日 一二三四ー五六七八",
        "フリーダイヤル 電話 〇一二〇ー一二三ー四五六",
    ],
)
def test_kanji_number_phone_postal_not_found(text):
    found = types_of(text)
    assert "phone" not in found and "postal_code" not in found


def test_kanji_number_mask():
    """漢数字の値も、半角の数字の値と同じだけ伏せる（郵便番号は下4桁を伏せ・電話は下4桁だけ残す）。"""
    assert mask_value("postal_code", "〒一〇〇-〇〇〇一") == "〒一〇〇-****"
    assert mask_value("phone", "〇三ー一二三四ー五六七八") == "**ー****ー五六七八"
    assert mask_value("phone", "03-1234-5678") == "**-****-5678"
    # 「ー」を区切りとみなすのは電話だけ（口座名義の「ギンコー」の長音は今までどおり伏せる）
    assert mask_value("bank_account", "ミズホ ギンコー 1234567") == "*** **** ***4567"


@pytest.mark.parametrize(
    "header, value, expected",
    [
        ("電話番号", "〇三ー一二三四ー五六七八", {"phone": "medium"}),
        ("郵便番号", "一〇〇ー〇〇〇一", {"postal_code": "medium"}),
        ("住所", "〒一〇〇ー〇〇〇一", {"postal_code": "medium"}),  # 住所の列でも郵便番号だけのセルは1件
        ("住所", "〒100-0001", {"postal_code": "medium"}),
        # 〇を伏せ字にした記入例と、頭が〇でない漢数字は拾わない（本文の経路と同じ線）
        ("電話番号", "〇〇〇-〇〇〇〇-〇〇〇〇", {}),
        ("携帯", "〇九〇ー〇〇〇〇ー〇〇〇〇", {}),
        ("郵便番号", "〒〇〇〇-〇〇〇〇", {}),
        ("電話番号", "二〇二四年一二月", {}),
        # 算用数字の番号があれば、名前・地名の漢数字を桁に混ぜない
        ("電話番号", "山田一郎 090-1234-5678", {"phone": "medium"}),
        ("電話番号", "二丁目 03-1234-5678", {"phone": "medium"}),
        ("郵便番号", "100-0001 三丁目", {"postal_code": "medium"}),
    ],
)
def test_kanji_number_in_header_column(header, value, expected):
    """表の列見出しが電話・郵便番号の列でも、漢数字の番号を算用数字と同じに扱う。"""
    assert types_of(value, header) == expected


@pytest.mark.parametrize(
    "text, value, rule",
    [
        ("〒100 - 0001 東京都千代田区", "〒100 - 0001", "〒＋7桁（空白つき）"),
        ("〒100 0001", "〒100 0001", "〒＋7桁（空白つき）"),
        ("〒100\t0001", "〒100\t0001", "〒＋7桁（空白つき）"),
        ("〒１００　０００１", "〒100 0001", "〒＋7桁（空白つき）"),  # 全角の数字・空白は半角になる
        ("〒100 -0001", "〒100 -0001", "〒＋7桁（空白つき）"),
        ("〒100- 0001", "〒100- 0001", "〒＋7桁（空白つき）"),
        ("〒  100-0001", "〒  100-0001", "〒＋7桁（空白つき）"),  # 〒の後の空白が2つ
        ("〒一〇〇 〇〇〇一", "〒一〇〇 〇〇〇一", "〒＋漢数字の7桁（空白つき）"),
        ("〒一〇〇 ー 〇〇〇一", "〒一〇〇 ー 〇〇〇一", "〒＋漢数字の7桁（空白つき）"),
        # 空白の無い形は今までどおり既存の規則で1件
        ("〒 100-0001", "〒 100-0001", "〒＋7桁"),
        ("〒100-0001", "〒100-0001", "〒＋7桁"),
        ("〒一〇〇-〇〇〇一", "〒一〇〇-〇〇〇一", "〒＋漢数字の7桁"),
    ],
)
@pytest.mark.parametrize("use_rust", [True, False])
def test_postal_mark_spaced(monkeypatch, text, value, rule, use_rust):
    """「〒」の後の郵便番号で、区切りの前後や「〒」の後に空白を入れた形も拾う（両方の経路の後で足す）。"""
    from pii_checker import detectors

    if not use_rust:
        monkeypatch.setattr(detectors, "_RUST", None)
    elif detectors._RUST is None:
        pytest.skip("Rust 拡張が無い")
    detectors._short_cache.clear()
    t = normalize(text)
    hits = [h for h in detect(t) if h.pii_type == "postal_code"]
    assert [(h.value, h.confidence.name, h.rule) for h in hits] == [(value, "MEDIUM", rule)]
    assert t[hits[0].start : hits[0].end] == value
    assert mask_value("postal_code", value).endswith("****")


@pytest.mark.parametrize(
    "text",
    [
        "〒100 00012",  # 桁が多い
        "〒1000 0001",
        "〒100\n0001",  # 改行をまたぐ
        "〒100    0001",  # 空白が4つ
        "〒〇〇〇 〇〇〇〇",  # 書式の見本
        "100 0001",  # 〒が無い
    ],
)
def test_postal_mark_spaced_not_found(text):
    assert "postal_code" not in types_of(text)


@pytest.mark.parametrize(
    "header, value",
    [("住所", "〒100 - 0001"), ("郵便番号", "〒100 0001"), ("住所", "〒一〇〇 〇〇〇一")],
)
def test_postal_mark_spaced_in_header_column(header, value):
    """列見出しのある表のセルでも、空白を入れた郵便番号は1件だけ拾う。"""
    assert types_of(value, header) == {"postal_code": "medium"}


@pytest.mark.parametrize(
    "text, value, rule",
    [
        ("郵便番号 100 0001 東京都千代田区", "100 0001", "郵便番号の語＋7桁（空白つき）"),
        ("郵便番号：100 - 0001", "100 - 0001", "郵便番号の語＋7桁（空白つき）"),
        ("郵便番号:100\t0001", "100\t0001", "郵便番号の語＋7桁（空白つき）"),
        ("郵便番号　１００　０００１", "100 0001", "郵便番号の語＋7桁（空白つき）"),  # 全角の数字・空白は半角になる
        ("郵便番号 100- 0001", "100- 0001", "郵便番号の語＋7桁（空白つき）"),
        ("郵便番号 一〇〇 〇〇〇一", "一〇〇 〇〇〇一", "郵便番号の語＋漢数字の7桁（空白つき）"),
        ("郵便番号 一〇〇 ー 〇〇〇一", "一〇〇 ー 〇〇〇一", "郵便番号の語＋漢数字の7桁（空白つき）"),
        # 後ろに階数・番地・電話・年が続く1行
        ("郵便番号 100 0001 2階", "100 0001", "郵便番号の語＋7桁（空白つき）"),
        ("郵便番号 100 0001 0120-123-456", "100 0001", "郵便番号の語＋7桁（空白つき）"),
        ("郵便番号 100 0001 0465-12-3456", "100 0001", "郵便番号の語＋7桁（空白つき）"),
        ("郵便番号 100 0001 2024年4月転居", "100 0001", "郵便番号の語＋7桁（空白つき）"),
        ("郵便番号 100 0001 1234番地", "100 0001", "郵便番号の語＋7桁（空白つき）"),
        ("郵便番号 100 0001 2024.4.1転居", "100 0001", "郵便番号の語＋7桁（空白つき）"),
        ("郵便番号 100 0001 1234,5678", "100 0001", "郵便番号の語＋7桁（空白つき）"),
        (
            "郵便番号 一〇〇 〇〇〇一 〇一二〇ー一二三ー四五六",
            "一〇〇 〇〇〇一",
            "郵便番号の語＋漢数字の7桁（空白つき）",
        ),
        ("郵便番号\t100 0001\t1-2-3", "100 0001", "郵便番号の語＋7桁（空白つき）"),
        ("郵便番号 100 0001 03 1234 5678", "100 0001", "郵便番号の語＋7桁（空白つき）"),
        (
            "郵便番号 一〇〇 〇〇〇一 〇三ー一二三四ー五六七八",
            "一〇〇 〇〇〇一",
            "郵便番号の語＋漢数字の7桁（空白つき）",
        ),
        # 空白の無い形は今までどおり既存の規則で1件
        ("郵便番号 100-0001", "100-0001", "郵便番号の語＋7桁"),
        ("郵便番号 一〇〇-〇〇〇一", "一〇〇-〇〇〇一", "郵便番号の語＋漢数字の7桁"),
    ],
)
@pytest.mark.parametrize("use_rust", [True, False])
def test_postal_label_spaced(monkeypatch, text, value, rule, use_rust):
    """「郵便番号」の語の後の郵便番号で、区切りの前後に空白を入れた形も拾う（両方の経路の後で足す）。"""
    from pii_checker import detectors

    if not use_rust:
        monkeypatch.setattr(detectors, "_RUST", None)
    elif detectors._RUST is None:
        pytest.skip("Rust 拡張が無い")
    detectors._short_cache.clear()
    t = normalize(text)
    hits = [h for h in detect(t) if h.pii_type == "postal_code"]
    assert [(h.value, h.confidence.name, h.rule) for h in hits] == [(value, "MEDIUM", rule)]
    assert t[hits[0].start : hits[0].end] == value


@pytest.mark.parametrize(
    "text",
    [
        "郵便番号 100 00012",  # 桁が多い
        "郵便番号 1000 0001",
        "郵便番号 100\n0001",  # 改行をまたぐ
        "郵便番号 100    0001",  # 空白が4つ
        "郵便番号 100 0001 2345",  # 長い数の並びの途中
        "郵便番号 100 0001 2345 6789",
        "郵便番号 100 0001 2345。",
        "郵便番号 一〇〇 〇〇〇一 二三四五",
        "郵便番号 〇〇〇 〇〇〇〇",  # 書式の見本
        "番号 100 0001",  # 郵便番号の語が無い
    ],
)
def test_postal_label_spaced_not_found(text):
    assert "postal_code" not in types_of(text)
