"""個人情報らしき値の検出規則。

- 本文の文字列からは正規表現＋検査数字（マイナンバー・Luhn）＋前後の手がかり語で検出する。
- 表形式（Excel・Access・CSV・Word の表）では、列見出しから列の意味を推定し、
  その列の値も検出に数える（「氏名」列の値は、辞書に無い名前でも拾える）。
- 返す値はマスク済み。生の値は呼び出し元へ返さない。
"""

from __future__ import annotations

import functools
import logging
import re
from bisect import bisect_left, bisect_right
from itertools import accumulate
import unicodedata
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Callable

from .models import Confidence
from .tlds import TLDS

# 種類のキー → 表示名。レポートの列順もこの順にする。
PII_TYPES: dict[str, str] = {
    "my_number": "マイナンバー",
    "credit_card": "クレジットカード番号",
    "bank_account": "銀行口座番号",
    "drivers_license": "運転免許証番号",
    "passport": "旅券番号",
    "pension": "基礎年金番号",
    "health_insurance": "保険証の記号番号",
    "residence_card": "在留カード番号",
    "resident_code": "住民票コード",
    "employment_insurance": "雇用保険被保険者番号",
    "id_document": "本人確認書類の写し",
    "sensitive": "要配慮個人情報",
    "member_id": "会員・社員などの番号",
    "name": "氏名",
    "address": "住所",
    "postal_code": "郵便番号",
    "phone": "電話番号",
    "email": "メールアドレス",
    "birthdate": "生年月日",
    "gender": "性別",
    "age": "年齢",
    "custom": "利用者の規則",  # 利用者が足した語・正規表現（userrules）。重要な種類には入れない
}

# これらは単独で漏れると被害が大きい（リスクの重み付けに使う）
CRITICAL_TYPES = {
    "my_number",
    "credit_card",
    "bank_account",
    "drivers_license",
    "passport",
    "pension",
    "health_insurance",
    "residence_card",
    "resident_code",
    "employment_insurance",
    "id_document",
    "sensitive",
}

H = r"[\-‐‑‒–—―ー−]"  # NFKC 後に残りうるハイフンの仲間
SEP = rf"(?:\s?{H}\s?|\s|\.)?"
NOT_DIGIT_BEFORE = rf"(?<![0-9])"
NOT_DIGIT_AFTER = r"(?![0-9])"

PREFECTURES = (
    "北海道|青森県|岩手県|宮城県|秋田県|山形県|福島県|茨城県|栃木県|群馬県|埼玉県|千葉県|東京都|"
    "神奈川県|新潟県|富山県|石川県|福井県|山梨県|長野県|岐阜県|静岡県|愛知県|三重県|滋賀県|京都府|"
    "大阪府|兵庫県|奈良県|和歌山県|鳥取県|島根県|岡山県|広島県|山口県|徳島県|香川県|愛媛県|高知県|"
    "福岡県|佐賀県|長崎県|熊本県|大分県|宮崎県|鹿児島県|沖縄県"
)

# よくある姓（敬称つき・空白区切りの氏名を拾う手がかり。網羅ではない）
SURNAMES = (
    "佐藤|鈴木|高橋|田中|伊藤|渡辺|渡邊|山本|中村|小林|加藤|吉田|山田|佐々木|山口|松本|井上|木村|林|"
    "斎藤|斉藤|清水|山崎|森|池田|橋本|阿部|石川|山下|中島|石井|小川|前田|岡田|長谷川|藤田|後藤|近藤|"
    "村上|遠藤|青木|坂本|斉木|福田|太田|西村|藤井|金子|岡本|藤原|中野|三浦|原田|中川|松田|竹内|小野|"
    "田村|中山|和田|石田|森田|上田|原|柴田|酒井|工藤|横山|宮崎|宮本|内田|高木|安藤|谷口|大野|丸山|"
    "今井|河野|藤本|村田|武田|上野|杉山|増田|平野|大塚|千葉|久保|松井|小島|岩崎|桜井|野口|松尾|野村|"
    "木下|菊地|菊池|佐野|大西|杉本|新井|浜田|菅原|市川|水野|小松|島田|古川|小山|高野|西田|菊田|山内|"
    "西川|五十嵐|北村|安田|中田|川口|平田|川崎|飯田|吉川|本田|久保田|沢田|辻|関|吉村|渡部|岩田|中西|"
    "服部|樋口|福島|川上|永井|松岡|田口|山中|森本|土屋|矢野|広瀬|秋山|石原|松下|大橋|松浦|吉岡|小池|"
    "馬場|浅野|荒木|大久保|野田|小沢|田辺|川村|星野|黒田|堀|尾崎|望月|永田|熊谷|内藤|松村|西山|大谷|"
    "平井|大島|岩本|片山|本間|早川|横田|岡崎|荒井|大石|鎌田|成田|宮田|小田|石橋|篠原|須藤|河合|大川"
)

MY_NUMBER_KW = re.compile(r"(個人番号|マイナンバー|my\s?number|my\s?ナンバー|通知カード)", re.I)
CARD_KW = re.compile(r"(カード|card|クレジット|クレカ|visa|master|jcb|amex)", re.I)
PHONE_KW = re.compile(r"(電話|tel|携帯|連絡先|自宅|phone|mobile|fax)", re.I)
BIRTH_KW = re.compile(r"(生年月日|誕生日|生まれ|dob|birth)", re.I)
LICENSE_KW = re.compile(r"(免許)")

RE_MY_NUMBER = re.compile(
    rf"(?<![0-9])(?<![0-9][ \-])([0-9]{{4}}){SEP}([0-9]{{4}}){SEP}([0-9]{{4}})(?![0-9])(?![ \-][0-9])"
)
RE_CARD = re.compile(rf"{NOT_DIGIT_BEFORE}(?:[0-9][ \-]?){{12,18}}[0-9]{NOT_DIGIT_AFTER}")
# 括弧で区切る書き方（「090(1234)5678」「(090)1234-5678」。申込書の手書きの写しに多い）も拾う
RE_MOBILE = re.compile(
    rf"(?<![0-9{H[1:-1]}])(?:\(0[5789]0\)\s?[0-9]{{4}}{SEP}|0[5789]0(?:{SEP}[0-9]{{4}}{SEP}|\s?\(\s?[0-9]{{4}}\s?\)\s?))"
    rf"[0-9]{{4}}{NOT_DIGIT_AFTER}"
)
RE_MOBILE_INTL = re.compile(r"\+81[\s\-]?\(?0?\)?[5789]0[\s\-]?[0-9]{4}[\s\-]?[0-9]{4}(?![0-9])")
# 「+81-3-1234-5678」の固定電話（市外局番の頭の0を除いて9桁）。携帯（[5789]0）は RE_MOBILE_INTL で拾う
RE_LANDLINE_INTL = re.compile(
    # 区切りの無い「+81312345678」（vCard・連絡先の書き出し）も拾う。桁数（国内で9桁）は拾った後に確かめる
    # 数式・長い数字の中の「+81…」（「1e+81234567890」）は拾わない。区切りは国内の形と同じく「.」も許す
    r"(?<![0-9A-Za-z])\+81[\s\-.]?\(?0?\)?(?![5789]0)\(?[1-9][0-9]{0,3}\)?[\s\-.]?[0-9]{1,4}[\s\-.]?[0-9]{4}(?![0-9])"
)
HC = H[1:-1]  # 文字クラスの中身だけ
LAND_SEP = rf"(?:\s?{H}\s?|\.)"
RE_LANDLINE = re.compile(
    rf"(?<![0-9{HC}])(?:\(0[0-9]{{1,4}}\)\s?[0-9]{{1,4}}{LAND_SEP}"
    rf"|0[1-9][0-9]{{0,3}}(?:{LAND_SEP}|\s?\(\s?)[0-9]{{1,4}}(?:{LAND_SEP}|\s?\)\s?))"
    rf"[0-9]{{4}}(?![0-9{HC}])"
)
# 個人に結びつかない番号（フリーダイヤル・ナビダイヤル・ダイヤル Q2）。電話のどの書き方でも同じに外す
NON_PERSONAL_PHONE_PREFIXES = ("0120", "0800", "0570", "0990")
RE_LANDLINE_SPACE = re.compile(r"(?<![0-9])0[1-9][0-9]{0,3} [0-9]{1,4} [0-9]{4}(?![0-9])")
COMPANY_KW = re.compile(
    # FAX は個人の連絡先にも並ぶ（「山田太郎 TEL … FAX …」）ので会社の語にしない。施設の一覧の電話は、人の手がかりが
    # 無ければ 低 に落ちる（_classify_addresses の needs_person）
    r"(代表|本社|株式会社|有限会社|合同会社|\(株\)|\(有\)|支店|営業所|事業所|受付時間|"
    # 英文のレターヘッド・署名（「ABC Co., Ltd. Head Office +81-3-…」）
    # 語の途中（「zinc.」）に当たらないよう、英語の語は語の頭から
    r"\bco\.,?\s?ltd|\binc\.|\bcorporation|\bhead\s?office|\bheadquarters)",
    re.I,
)
# 横持ちの表の項目名（名前ではない語）。「UENO」「春日」のような実在の名前を落とさないよう、
# 完全一致か「2文字以上＋日」の形に限る
RE_LABEL_WORD = re.compile(
    r"^(?:.{0,6}(?:日付|年月日|番号|区分|コード|備考|所属|部署|部門|役職|時刻|金額|数量|単価|合計|状態|種別|分類|メモ|内容|件名|期限|会社名?|社名|項目)"
    r"|[一-龥]{2,3}日|ID|No\.?|NO|日)$"
)
RE_ANNOTATION = re.compile(r"[（(【\[〔<＜][^）)】\]〕>＞]{0,20}[）)】\]〕>＞]")
PERSONAL_PHONE_KW = re.compile(r"(自宅|携帯|個人|緊急連絡|本人|実家)")
ORDER_KW = re.compile(
    r"(注文|受注|発注|伝票|管理番号|品番|型番|製造番号|シリアル|serial|order|商品コード|jan|s/?n\b)", re.I
)
# 製品の番号の語（値の左にあれば、電話・カード番号の形をしていても製品の番号とみなして確度 低）。
# 整理番号・受付番号・伝票番号・お問い合わせ番号・追跡番号は入れない（名簿・受付票の「整理番号1 山田太郎 090-…」の
# ように、番号の列の右に人の電話が並ぶ書き方が多く、下げると個人の電話を見落とすため）
MODEL_KW = re.compile(
    r"(型番|品番|製品コード|商品コード|部品番号|図面番号|(?<![a-z])isbn(?![a-z])|(?<![a-z])jan(?![a-z]))",
    re.I,
)
# 値のすぐ前が ID の項目のキー（ログの「id=…」・JSON の「"user_id": "…"」・「requestId:」）。識別番号の数がカード番号の
# 形に偶然合ったものとみなす（2026-11-08・ログ 1600 行の「id=<14桁>」で 中 35件）。「paid=」「valid:」は ID のキーにしない。
# キーと値の間に改行をはさむものは見ない。日本語の項目名の「会員ID:」「支払いID:」はカード番号を書く欄でもあるので、
# キーが日本語の語に空白なしでつながるものは下げない（_id_key_before）。「処理完了 id=」「【ログ】id=」は下げる
RE_ID_KEY_BEFORE = re.compile(
    r"""(?<![A-Za-z0-9])["']?(?:id|ID|Id|[A-Za-z0-9]+[_\-.](?:id|ID|Id)|[A-Za-z0-9]*[a-z0-9](?:Id|ID))["']?[ \t]*[=:][ \t]*["']?\Z"""
)
ID_KEY_NOTE = "（すぐ前が ID の項目のキーで、識別番号とみなした）"
# 語が無ければ拾わない番号（クレジットカードの Luhn が合わないものを、打ち間違いとして 低 で残すときの語）
CARD_NUMBER_KW = re.compile(r"(カード番号|クレジット|クレカ|card\s?no|card\s?number)", re.I)
MONEY_AFTER = re.compile(r"^\s*(円|,|万|千|百|ドル|\.[0-9])")
MONEY_BEFORE = re.compile(r"(残高|金額|額|振替|手数料|入金|出金|支払|請求)")
RE_PHONE_BARE = re.compile(rf"{NOT_DIGIT_BEFORE}0[1-9][0-9]{{8,9}}{NOT_DIGIT_AFTER}")
RE_EMAIL = re.compile(
    r"(?<![A-Za-z0-9._%+\-])[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9\-]{1,63}(?:\.[A-Za-z0-9\-]{1,63})*\.[A-Za-z]{2,24}(?![A-Za-z])"
)
# 迷惑メール避けに @ を括弧つきの語に書き換えたアドレス「taro(at)example.co.jp」「taro [at] example [dot] co [dot] jp」
# 「taro(アットマーク)example.co.jp」「taro【atmark】example.co.jp」。括弧は NFKC 後の半角（全角の（）は寄せてある）と
# 【】〔〕。括弧の無い「taro at example.com」は「look at example.com」と見分けられないので拾わない
# （Rust 版には無く、_detect_plain で両方の経路の後に足す）。空白は行をまたがない2つまで
_AT_OPEN = r"[\[({<【〔]"
_AT_CLOSE = r"[\])}>】〕]"
_AT_SP = r"[ \t]{0,2}"
_AT_WORDS = r"at[ \t]?mark|at|@|アット(?:マーク)?|あっと(?:まーく)?"
_AT_WORD_SEP = rf"{_AT_SP}{_AT_OPEN}{_AT_SP}(?:{_AT_WORDS}){_AT_SP}{_AT_CLOSE}{_AT_SP}"
_DOT_WORD_SEP = rf"(?:\.|{_AT_SP}{_AT_OPEN}{_AT_SP}(?:dot|ドット|どっと){_AT_SP}{_AT_CLOSE}{_AT_SP})"
RE_EMAIL_AT_WORD = re.compile(
    rf"(?<![A-Za-z0-9._%+\-])[A-Za-z0-9._%+\-]{{1,64}}{_AT_WORD_SEP}[A-Za-z0-9\-]{{1,63}}"
    rf"(?:{_DOT_WORD_SEP}[A-Za-z0-9\-]{{1,63}})*{_DOT_WORD_SEP}[A-Za-z]{{2,24}}(?![A-Za-z])",
    re.I,
)
# 本文に括弧つきの at が無ければ上の式を通さない（ほとんどの本文はここで済む）
_RE_AT_WORD_HINT = re.compile(rf"{_AT_OPEN}{_AT_SP}(?:{_AT_WORDS}){_AT_SP}{_AT_CLOSE}", re.I)
_RE_AT_WORD_SEP = re.compile(_AT_WORD_SEP, re.I)
_RE_AT_WORD_PLAIN = re.compile(rf"{_AT_WORD_SEP}|{_DOT_WORD_SEP}", re.I)
EMAIL_AT_WORD_RULE = "メールアドレスの形（@ を (at) などに書き換えたもの）"
# ドメインの「.」を句点「。」で打ったアドレス「taro@example。co。jp」（日本語入力のまま打った宛先）。全角の「．」・半角の「｡」は
# NFKC で「.」「。」に寄せてある。「。」を1つ以上含むものだけ使う（含まないものは RE_EMAIL が拾う）。Rust 版には無く、
# _detect_plain で両方の経路の後に足す。ドメインのラベルは 10 個まで（「a@bb。bb。…」が長いと切り詰めが2乗の時間になるため）
RE_EMAIL_KUTEN = re.compile(
    r"(?<![A-Za-z0-9._%+\-])[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9\-]{1,63}(?:[.。][A-Za-z0-9\-]{1,63}){0,8}[.。][A-Za-z]{2,24}(?![A-Za-z])"
)
# 本文に「@ドメインの字…。英字」が無ければ上の式を通さない
_RE_EMAIL_KUTEN_HINT = re.compile(r"@[A-Za-z0-9\-.]{1,253}。[A-Za-z]")
EMAIL_KUTEN_RULE = "メールアドレスの形（「.」を「。」で打ったもの）"
RE_POSTAL_MARK = re.compile(rf"〒\s?[0-9]{{3}}{H}?[0-9]{{4}}{NOT_DIGIT_AFTER}")
# 「郵便番号 100-0005」（〒の印の代わりに語で書く）。値は7桁の部分
RE_POSTAL_LABEL = re.compile(rf"郵便番号[\s:：]{{0,3}}([0-9]{{3}}{H}?[0-9]{{4}}){NOT_DIGIT_AFTER}")
RE_POSTAL_BEFORE_PREF = re.compile(
    rf"(?<![0-9{H[1:-1]}])[0-9]{{3}}{H}[0-9]{{4}}(?![0-9{H[1:-1]}])(?=\s{{0,3}}(?:{PREFECTURES}))"
)
# 漢数字で1字ずつ書いた電話番号・郵便番号（縦書きの文書・挨拶状の「〇三ー一二三四ー五六七八」「〒一〇〇-〇〇〇一」）。
# 電話は頭が「〇」のものだけ（「一二三四ー五六七八」は日付・数の並びと見分けられない）。Rust 版には無く、
# _detect_plain で両方の経路の後に足す。「〇〇〇ー〇〇〇〇」の類の書式の見本は _kanji_number_hits で外す
_KANJI_DIGITS = "〇一二三四五六七八九"
_KANJI_TO_DIGIT = str.maketrans(_KANJI_DIGITS, "0123456789")
_KD = f"[{_KANJI_DIGITS}]"
_NOT_KD_AROUND = f"[{_KANJI_DIGITS}{H[1:-1]}]"
RE_KANJI_PHONE = re.compile(
    # 前の字が漢数字・ハイフンでないことは、後読みを式に入れると遅くなるので _kanji_number_hits で見る。
    # 形は「〇三ー一二三四ー五六七八」「(〇三)一二三四ー五六七八」「〇三(一二三四)五六七八」「〇三一二三四五六七八」
    rf"(?:〇{_KD}{{1,4}}{H}{_KD}{{1,4}}{H}|\(〇{_KD}{{0,4}}\)\s?{_KD}{{1,4}}{H}|〇{_KD}{{1,4}}\({_KD}{{1,4}}\)|〇{_KD}{{5,6}})"
    rf"{_KD}{{4}}(?!{_NOT_KD_AROUND})"
)
RE_KANJI_POSTAL_MARK = re.compile(rf"〒\s?({_KD}{{3}}{H}?{_KD}{{4}})(?!{_NOT_KD_AROUND})")
# 空白を入れた郵便番号「〒100 - 0001」「〒100 0001」「〒  100-0001」「〒一〇〇 〇〇〇一」。RE_POSTAL_MARK は区切りの
# 空白と「〒」の後の2つ以上の空白を許さない（Rust 版にも同じ式がある）ので、_detect_plain で両方の経路の後に足す。
# 式は空白の無い形にも当たるが、それは上の式が拾うので _postal_spaced_hits で外す（_dedupe 任せにすると、確度が
# 同じなので規則名が「（空白つき）」に化けうる）。空白は改行を含まず3字まで
_POSTAL_SP = r"[ \t　]"
_RE_POSTAL_SP = re.compile(_POSTAL_SP)
_POSTAL_SPACED_SEP = rf"(?:{_POSTAL_SP}{{0,3}}{H}{_POSTAL_SP}{{0,3}}|{_POSTAL_SP}{{0,3}})"
RE_POSTAL_MARK_SPACED = re.compile(rf"〒{_POSTAL_SP}{{0,3}}([0-9]{{3}}{_POSTAL_SPACED_SEP}[0-9]{{4}}){NOT_DIGIT_AFTER}")
RE_KANJI_POSTAL_MARK_SPACED = re.compile(
    rf"〒{_POSTAL_SP}{{0,3}}({_KD}{{3}}{_POSTAL_SPACED_SEP}{_KD}{{4}})(?!{_NOT_KD_AROUND})"
)
# 「郵便番号 100 0001」「郵便番号：一〇〇 - 〇〇〇一」（語の後の郵便番号で、区切りに空白を入れたもの）。値は7桁の部分。
# 区切りに空白の無い形は RE_POSTAL_LABEL・RE_KANJI_POSTAL_LABEL が拾うので _postal_spaced_hits で外す。
# 後ろに空白と、4桁で終わる数（後ろが空白・改行・「、」「。」・数字の続かない「,」「.」・本文の終わり）が続くもの
# （「郵便番号 100 0001 2345」）は、空白で区切った長い数の並びの途中とみて外す（電話・年・日付・階数・番地が続く
# 「郵便番号 100 0001 0120-123-456」「郵便番号 100 0001 2024年」「郵便番号 100 0001 2024.4.1」「郵便番号 100 0001 2階」は拾う）
_POSTAL_RUN_END = r"(?:\s|$|[、。]|[,.](?![0-9]))"
RE_POSTAL_LABEL_SPACED = re.compile(
    rf"郵便番号[\s:：]{{0,3}}([0-9]{{3}}{_POSTAL_SPACED_SEP}[0-9]{{4}}){NOT_DIGIT_AFTER}"
    rf"(?!{_POSTAL_SP}{{1,3}}[0-9]{{4}}{_POSTAL_RUN_END})"
)
RE_KANJI_POSTAL_LABEL_SPACED = re.compile(
    rf"郵便番号[\s:：]{{0,3}}({_KD}{{3}}{_POSTAL_SPACED_SEP}{_KD}{{4}})(?!{_NOT_KD_AROUND})"
    rf"(?!{_POSTAL_SP}{{1,3}}{_KD}{{4}}{_POSTAL_RUN_END})"
)
# 列の値が郵便番号だけ（fullmatch で使う）。「〒一〇〇 〇〇〇一」のように空白を入れた形も含める
RE_KANJI_POSTAL_ONLY = re.compile(rf"〒?\s?{_POSTAL_SP}{{0,2}}{_KD}{{3}}{_POSTAL_SPACED_SEP}{_KD}{{4}}")
RE_KANJI_POSTAL_LABEL = re.compile(rf"郵便番号[\s:：]{{0,3}}({_KD}{{3}}{H}?{_KD}{{4}})(?!{_NOT_KD_AROUND})")
NUM = r"(?:[0-9]+|[一二三四五六七八九十〇]+)"
# 郡部の「大字軽井沢9999」「字西原123」は番地に丁目・番・号を付けずに数だけで書くので、字の後の数も番地とみなす。
# 字の名は漢字・カタカナだけ（ひらがなを許すと本文の「小字の1件」を番地と読む）
ADDR_TAIL = rf"(?:{NUM}(?:丁目|番地|番|号|{H}[0-9]+)|大?字[一-龥々ァ-ヶー]{{1,10}}?[0-9]+)"
RE_ADDRESS = re.compile(
    # 市区町村の後の空白1つも許す（「東京都千代田区 丸の内1-1-1」と書く人がいる）。ただし空白の後が町名の文字で
    # 始まるときだけ（「東京都港区 03-1234-5678」「横浜市 10-15名」の数字を番地と取り違えない）。漢数字は外さない
    # （六本木・三田・九段・五反田など、漢数字で始まる町名が多い）。英字・「第」で始まるもの（「港区 Room3-1」
    # 「港区 第3会議室1番」）は部屋の名前で町名ではないので続けない
    rf"(?:{PREFECTURES})\s?[^\s、。,，「」()（）]{{1,20}}?[市区町村郡](?:\s(?=(?!第)[一-龥々ぁ-んァ-ヶー]))?"
    rf"[^\s、。,，「」()（）]{{0,25}}?{ADDR_TAIL}(?:{H}?[0-9]+)*"
)
# 住所の値の直後に続く番地（「一丁目2」で止まった後ろの「番3号」「番地3」「二番三号」「-401」）。
# RE_ADDRESS は最初の丁目・番・号で止まり、後ろは「-数」しか伸ばさないので、検出の後でここまで値を伸ばす
# （Rust 版も同じ式なので、式は変えずに _detect_plain の後段で伸ばす）。漢数字は単位つきのときだけ
# （「一丁目の三人」を伸ばさない）。単位の無い数は「番」「番地」の直後の3桁までで、年月日・時刻・金額・人数が
# 続かないものだけ（「号2024年入居」「番2024-04-01」「番地09012345678」「番12:00集合」「番3人」を伸ばさない）。
# 「番目」「番線」は番地ではない。「2番地の3」「2番地ノ3」の枝番も同じ条件で伸ばす。数の直後の「の数」
# （「1丁目2の3」「1-2の3」）と、丁目の後ろの漢数字を「の」でつないだもの（「一丁目二の三」）も伸ばす
_ADDR_UNIT = "(?:丁目|番地|番(?![目線])|号)"
_ADDR_SEP = H[1:-1].replace("\\", "")  # 番地の区切りのハイフンの仲間（値の終わりから落とす字）
# 「の数」の後ろが量・回数・建物の中の位置（「の1か月」「の1つ目」「の2階」「の5番出口」）なら伸ばさない。
# 「から」は伸ばす（「1-2の3から徒歩5分」）
_ADDR_TAIL_NOT_AFTER = r"(?![0-9年月日時分秒円人件名歳才回点位版条項章節つヶヵ箇百千万倍階棟番号%％:/.,，]|か(?!ら))"
RE_ADDRESS_TAIL = re.compile(
    rf"{_ADDR_UNIT}?(?:{H}[0-9]{{1,4}}(?![0-9])|[0-9]+{_ADDR_UNIT}|[一二三四五六七八九十〇]+{_ADDR_UNIT}"
    rf"|(?:(?<=番)|(?<=番地)|(?:(?<=番地)|(?<=[0-9]))[のノ])[0-9]{{1,3}}{_ADDR_TAIL_NOT_AFTER}"
    rf"|(?<=丁目)[一二三四五六七八九十]{{1,3}}(?:[のノ][一二三四五六七八九十〇]{{1,3}}){{1,2}}"
    rf"(?![一二三四五六七八九十〇])(?![年月日時分秒円人件名歳才回点位版条項章節つヶヵ箇百千万倍階棟番号]|か(?!ら)))*"
)
# 「四番町」「一番町」「二番丁」は町名なので、ADDR_TAIL の「番」で止まった値（「…四番」）を、町名のすぐ後ろから
# 始まる番地の終わりまで伸ばす（Rust 版も同じ式で止まるので、_extend_address_tails で両方の経路の後に）。
# 町名と番地のあいだに本文が挟まるもの（「四番町の会議室で2番目」「四番町5年前の3番」）は伸ばさない
RE_ADDRESS_BANCHO = re.compile(rf"[町丁]{NUM}(?:丁目|番地|番|号|{H}[0-9]+)(?:{H}?[0-9]+)*")
# 町名と番地のあいだに空白（3つまで）を置く書き方（「東京都千代田区丸の内 1-2-3」）。RE_ADDRESS は町名の後の
# 空白を越えないので、別の式で拾う（Rust 版には無く、_detect_plain で両方の経路の後に足す）。町名は次のどれかで、
# ひらがな・「様」「殿」で終わらないもの（「港区の会議室 3-1」「港区で 10-15名」「港区 山田様 1-2」を町名と読まない）:
# 漢字・カタカナで始まるもの・助詞でないひらがな4字までの後に漢字が続くもの（「みなみ野」「ひばりが丘」）・
# 「みなとみらい」。元号・役所や資料の語（「京都市 平成 3-4」「港区役所 1-2」「港区 背番号 10番」）は町名と
# 読まない。市区町村までに「の」を許さない（「大阪府の市場調査 2-3」「東京都内の市区町村 1-2」）。
# 番地は丁目・番・番地か「1-2-3」の形で、0 で始まるもの（電話）・年で始まるもの（「2024-12-01」「2023-2024」）・
# 郵便番号の形（「105-0011」）・単位の続くもの（「男性 20-29歳」）は外す。町名の末尾が「電話番号」「年代」
# などの語のものも外す。大字・字の後ろは数だけの番地（「大字軽井沢 1323」）も読む。
# 丁目・番の後ろは _extend_address_tails が伸ばす
_ADDR_SP = r"[ \t　]{1,3}"
_ADDR_SPACE_TOWN = (
    r"(?:(?:[一-龥々ァ-ヶー][一-龥々ぁ-んァ-ヶー]{0,11}|(?![のでにをはがとへもやまかよ])[ぁ-ん]{1,4}[一-龥々ァ-ヶー]"
    r"[一-龥々ぁ-んァ-ヶー]{0,8})(?<![ぁ-ん様殿])(?<!番号)(?<!品番)(?<!型番)(?<!年代)(?<!御中)(?<!担当)|みなとみらい)"
)
# 番地の数の直後に続くと、番地ではなく数の範囲・量・時刻とみなすもの（「男性 20-29歳」「参加者 10-20名」「12:00」）
_ADDR_SPACE_NUM_END = r"(?![0-9]|[歳才名人件円万度代時月日年分秒版回点位%％]|[.:][0-9])"
_ADDR_SPACE_NOT_TOWN = (
    r"明治|大正|昭和|平成|令和|役所|議会|区立|市立|区長|市長|資料|担当|期間|時間|営業時間|年齢|価格|定員|頁|章|節"
    r"|番号|背番号|打順|郵便番号|電話|内線|スコア|版"
)
RE_ADDRESS_SPACED = re.compile(
    rf"(?:{PREFECTURES})\s?[^\s、。,，「」()（）の]{{1,20}}?[市区町村郡](?:\s(?=(?!第)[一-龥々ぁ-んァ-ヶー]))?"
    # 数の並びは原子グループにする（後戻りして「10-20-30代」の「10-20」で止まり、単位の歯止めを抜けないように）
    rf"(?:[一-龥々ァ-ヶー]{{0,10}}?大?字[一-龥々ァ-ヶー]{{1,10}}{_ADDR_SP}(?>[1-9][0-9]{{0,4}}(?:{H}[0-9]{{1,4}})*)"
    rf"{_ADDR_SPACE_NUM_END}"
    rf"|(?!(?:{_ADDR_SPACE_NOT_TOWN}){_ADDR_SP}){_ADDR_SPACE_TOWN}{_ADDR_SP}"
    rf"(?!(?:19|20)[0-9]{{2}}{H}[0-9]|[0-9]{{3}}{H}[0-9]{{4}}(?![0-9]))"
    rf"(?:{NUM}(?:丁目|番地|番(?![目線]))(?:{H}?[0-9]+)*"
    rf"|(?>[1-9][0-9]{{0,3}}(?:{H}[0-9]{{1,4}}){{1,2}}){_ADDR_SPACE_NUM_END}))"
)
ADDRESS_SPACED_RULE = "都道府県＋市区町村＋番地（町名と番地のあいだに空白）"
# 番地を「の」でつないだ書き方（「丸の内1の2の3」「丸の内一の二の三」）と、漢数字をダッシュ・長音でつないだ書き方
# （「丸の内一ー二ー三」「丸の内一-二-三」）。RE_ADDRESS の番地は丁目・番・号か「数-数」なので拾えない（Rust 版にも
# 無く、_detect_plain で両方の経路の後に足す）。数は3つか4つ（部屋番号）並んだものだけ（「港区の1の2」のような
# 2つは番地と決めない・5つ以上は番地でない数の並び）。町名は空白つきの住所と同じ決まり（_ADDR_SPACE_TOWN・
# _ADDR_SPACE_NOT_TOWN）に、条文・図表の語（「港区条例第1の2の3」「港区別表1の2の3」）と「内の」で始まるもの
# （「港区内の店舗1の2の3」）を外す。後ろに数・単位の続くもの（「1の2の3歳」「一の二の三丁目」「1の2の3条」）は外す
_ADDR_KAN = "[一二三四五六七八九十〇]{1,4}"
_ADDR_KAN_SEP = rf"[のノ{H[1:-1]}]"
_ADDR_NUM_END = (
    r"(?![0-9一二三四五六七八九十〇]|[歳才名人件円万度代時月日年分秒版回点位条項章節%％丁番号]|[.:][0-9]"
    rf"|{_ADDR_KAN_SEP}[0-9一二三四五六七八九十〇])"
)
_ADDR_LINKED_NOT_TOWN = r"内の|条例|規則|様式|別表|別紙|図|表|資料|第"
RE_ADDRESS_LINKED = re.compile(
    rf"(?:{PREFECTURES})\s?[^\s、。,，「」()（）の]{{1,20}}?[市区町村郡](?:\s(?=(?!第)[一-龥々ぁ-んァ-ヶー]))?"
    rf"(?!{_ADDR_SPACE_NOT_TOWN}|{_ADDR_LINKED_NOT_TOWN}){_ADDR_SPACE_TOWN}"
    # 町名の末尾が文書・条文・設問・部屋の字（「港区報告書」「港区要綱」「港区附則」「港区問」「港区会議室」）、
    # 片仮名の語の終わりに多い「ン」「ル」（「ガイドライン」「マニュアル」）、漢数字・長音（「三田ー一ー二」の頭の数を
    # 町名に吸い込んで5つ以上の並びを番地と読まない）のものは外す
    rf"(?<![第表図書画綱示則問録添室挙策針案領項程知申達次告算計答報願情票考価ンル一二三四五六七八九十〇ー])"
    rf"(?<!資料)(?<!様式)(?<!別表)(?<!別紙)(?<!条例)(?<!規則)(?<!会議)"
    rf"(?:(?<![0-9])[1-9][0-9]{{0,3}}(?:[のノ][1-9][0-9]{{0,3}}){{2,3}}"
    rf"|(?<![一二三四五六七八九十〇]){_ADDR_KAN}(?:{_ADDR_KAN_SEP}{_ADDR_KAN}){{2,3}}){_ADDR_NUM_END}"
)
# 前置きの判定（「数の数」の形が本文にあるか）は式そのものより重かったので置かない（2026-12-09 に実測）
ADDRESS_LINKED_RULE = "都道府県＋市区町村＋番地（番地を「の」・ダッシュでつないだ形）"
RE_ADDRESS_NO_PREF = re.compile(
    rf"(?<![一-龥])[一-龥]{{1,5}}[市区][一-龥ぁ-んァ-ヶー]{{1,10}}(?:[0-9]+{H}[0-9]+(?:{H}[0-9]+)?|{NUM}丁目(?:{NUM}番地?)?(?:{NUM}号)?[0-9\-]*|{NUM}番地)"
)
DATE_WEST = r"(?:19|20)[0-9]{2}\s?[年/.\-]\s?[0-9]{1,2}\s?[月/.\-]\s?[0-9]{1,2}日?"
# 年が後ろの「01/04/1985」（英文の書式の日・月・年と月・日・年）。生年月日の語か列があるときだけ拾う（下の RE_DATE の使い方）
DATE_YEAR_LAST = r"[0-3]?[0-9][/.\-][0-3]?[0-9][/.\-](?:19|20)[0-9]{2}"
# 元号は1字の略（「昭60.4.1」「平2.12.24」。書類の欄の狭い書き方）も読む。語の無い和暦の日付を 低 で拾うのは
# 「昭和」「平成」「大正」と S・T・H だけのまま（1字の略は本文の「最大1.2.3」の類に当たるため）
DATE_ERA = r"(?:明治|大正|昭和|平成|令和|[明大昭平令MTSHR])\s?(?:[0-9]{1,2}|元)\s?[年.\-/]\s?[0-9]{1,2}\s?[月.\-/]\s?[0-9]{1,2}日?"
RE_DATE = re.compile(rf"(?:{DATE_WEST}|{DATE_ERA}|{DATE_YEAR_LAST})")
RE_DATE_ERA = re.compile(DATE_ERA)
# 「(普)」「(当)」は振込先の略記（「丸の内支店（普）1234567」。全角の括弧は NFKC で半角になる）
RE_BANK = re.compile(
    r"(?:口座番号|口座no\.?|口座|普通預金|当座預金|普通|当座|\(普\)|\(当\))[^0-9\n]{0,12}?([0-9]{7})(?![0-9])",
    re.I,
)
# ゆうちょ銀行の「記号 10120 番号 12345671」（記号は1で始まり0で終わる5桁・番号は8桁まで）。値は番号の部分
RE_YUCHO = re.compile(r"記号[\s:：]{0,3}1[0-9]{3}0[\s、,]{0,3}番号[\s:：]{0,3}([0-9]{6,8})(?![0-9])")
# 「運転免許 123…」（証・番号を付けない書き方）も免許証番号として拾う。免許の語があるとマイナンバーからは外すので、
# ここで拾わないとどちらにも数えられずに落ちていた（不具合の修正）
RE_LICENSE = re.compile(r"(?:免許証番号|免許番号|免許証|運転免許)[^0-9\n]{0,12}?([0-9]{12})(?![0-9])")
RE_PASSPORT = re.compile(
    r"(?:旅券番号|旅券|パスポート番号|パスポート|passport\s?no\.?)[^A-Za-z0-9\n]{0,12}?([A-Z]{2}[0-9]{7})(?![0-9])",
    re.I,
)
RE_PENSION = re.compile(rf"(?:基礎年金番号|年金番号)[^0-9\n]{{0,12}}?([0-9]{{4}}{H}?[0-9]{{6}})(?![0-9])")
RE_INSURANCE = re.compile(
    r"(?:被保険者番号|保険者番号|記号番号|保険証番号)[^0-9A-Za-z\n]{0,8}?([0-9A-Za-z][0-9A-Za-z\-]{3,19})"
)
# 記号と番号を分けて書いた保険証（「被保険者証 記号 12345 番号 678」「保険証 記号:1234 番号:56」
# 「保険証 記号・番号 12345・678」「被保険者記号 12 被保険者番号 34」）。記号・番号とも短いので、保険証の語から
# 同じ文の 20 字以内に「記号」が来て、すぐ後ろに「番号」が続く形だけ（グループ1が語と記号のあいだ、2・3が記号と番号、
# 4・5が「記号・番号」の形の記号と番号）。
# 値は記号と番号の2件（あいだの「番号」の語は伏せない）。Rust 版には無く、_detect_plain で両方の経路の後に足す
_INS_SYM = r"([0-9A-Za-z][0-9A-Za-z\-]{0,9})(?![0-9A-Za-z\-])"
_INS_NUM = r"([0-9][0-9\-]{0,9})(?![0-9\-])"
RE_INSURANCE_SPLIT = re.compile(
    r"(?:被保険者証|保険証|資格確認書|被保険者(?=記号))([^\n。.!?]{0,20}?)記号(?:"
    rf"[ \t:=・]{{0,3}}{_INS_SYM}[ \t、,/]{{0,3}}(?:被保険者)?番号[ \t:=・]{{0,3}}{_INS_NUM}"
    rf"|[・/]番号[ \t:=]{{0,3}}{_INS_SYM}[・/]{_INS_NUM})"
)
# 保険証の語と記号のあいだにこの語があれば、ゆうちょ・銀行の「記号 … 番号 …」とみなして拾わない
_RE_INSURANCE_SPLIT_BANK = re.compile(r"振込|振替|口座|通帳|ゆうちょ|貯金|銀行|郵便")
INSURANCE_SPLIT_RULES = ("保険証の記号（番号と分けた形）", "保険証の番号（記号と分けた形）")
# 在留カード番号（英字2＋数字8＋英字2）。語の無いものは型番などと区別できないので拾わない
RE_RESIDENCE_CARD = re.compile(
    r"(?:在留カード番号|在留カード)[^A-Za-z0-9\n]{0,12}?([A-Z]{2}[0-9]{8}[A-Z]{2})(?![A-Za-z0-9])"
)
# 住民票コード（11桁）。検査数字の算式を公的な資料で確かめられていないので、桁数と語だけで判定する
RE_RESIDENT_CODE = re.compile(r"住民票コード[^0-9\n]{0,12}?([0-9]{11})(?![0-9])")
# 雇用保険被保険者番号（4桁-6桁-1桁、区切りの無い11桁も）
EMPLOYMENT_KW = re.compile(r"雇用保険\s?(?:の\s?)?(?:被保険者\s?)?番号")
RE_EMPLOYMENT = re.compile(
    rf"{EMPLOYMENT_KW.pattern}[^0-9\n]{{0,12}}?([0-9]{{4}}{H}[0-9]{{6}}{H}[0-9]|[0-9]{{11}})(?![0-9])"
)
# 会員・社員などの番号。それだけでは人を特定しにくいので確度 低（要確認）どまり
MEMBER_ID_WORDS = r"社員番号|職員番号|従業員番号|会員番号|顧客番号|お客様番号|学籍番号|患者番号|診察券番号"
RE_MEMBER_ID = re.compile(
    # 後ろに「年」「件」などの単位が続く数（「会員番号 2024年度から」「会員番号 1200件」）は番号ではない
    rf"(?:{MEMBER_ID_WORDS})[\s:：]{{0,3}}((?=[0-9A-Za-z\-]*[0-9])[0-9A-Za-z][0-9A-Za-z\-]{{3,19}})"
    r"(?![0-9A-Za-z\-]|\s?[年月日円件名人個回桁台])"
)
# 口座の「金融機関コード-支店番号-口座番号」（4桁-3桁-7桁）の書き方
RE_BANK_FULL = re.compile(
    rf"(?:口座番号|口座no\.?|口座|普通預金|当座預金|普通|当座|\(普\)|\(当\)|振込先)[^0-9\n]{{0,12}}?"
    rf"([0-9]{{4}}{H}[0-9]{{3}}{H}[0-9]{{7}})(?![0-9])",
    re.I,
)
NAME_CHARS = r"[一-龥々ぁ-んァ-ヶー]"
# 見出し語と値の区切り。「氏名: 山田」「氏名 山田」のほか、JSON・設定の書き方（`"氏名": "山田"`・`氏名="山田"`）と
# XML のタグ（`<氏名>山田</氏名>`）も読む（引用符・タグで区切りが切れて見落としていた）。Rust にもそのまま書き出す。
# 「>」は `<見出し語>` のタグの形のときだけ（パンくず「ホーム>担当>営業部」を拾わない。Rust は後読みが無いので選択肢で書く）
LABEL_SEP = r"""(?:["']?\s*[:：=]\s*["']?|[ 　]+)"""
NAME_LABEL_WORDS = (
    r"(?:氏名|お名前|名前|患者名|顧客名|利用者名|契約者名|申込者名|保護者名|受取人|宛名|宛先|担当者?|ふりがな|フリガナ)"
)
RE_NAME_LABEL = re.compile(
    rf"(?:<{NAME_LABEL_WORDS}>|{NAME_LABEL_WORDS}{LABEL_SEP})({NAME_CHARS}{{2,8}}(?:[ 　]{NAME_CHARS}{{1,8}})?)"
)
# 人を指す語（申込者・契約者など）は「申込者 山田太郎」と区切って書くので、区切り1つを許す。語の後ろが
# 施設・会社の名前（「利用者 中村病院」）になりやすい患者・利用者は入れない（よくある姓で始まる名前に当たってしまう）
NAME_TIGHT_PERSON_WORDS = r"(?:申込者|申請者|契約者|保護者|被保険者|加入者)[ 　:：]?"
RE_NAME_LABEL_TIGHT = re.compile(
    rf"(?:^|(?<=[\s　:：、,|]))(?:氏名|お名前|名前|患者名|顧客名|契約者名|{NAME_TIGHT_PERSON_WORDS})"
    rf"((?:{SURNAMES})[ 　]?[一-龥々]{{1,3}})(?![一-龥々])"
)
# 英語の見出し語＋日本語の名前（「Name: 山田太郎」「Customer name = 佐藤花子」）。「name:」は YAML・設定の項目名にも多いので、
# 値がよくある姓で始まり、漢字の名が続くものだけを拾う。区切りは「:」「=」だけ（空白だけの区切りは英文の途中に多い）。
# 見出し語の直前が英数字・「_」のもの（「filename:」「company_name:」）と、英字＋空白・「_」・「-」のもの（「company name:」）は
# 別の物の名前なので拾わない（iter_name_label_en が確かめる）
EN_NAME_LABEL_PREFIX = (
    r"(?:full|first|last|given|family|customer|client|user|contact|person|member|patient|display)[ _\-]?"
)
EN_NAME_LABEL_WORDS = rf"(?:{EN_NAME_LABEL_PREFIX})?name"
RE_NAME_LABEL_EN = re.compile(
    rf"""{EN_NAME_LABEL_WORDS}["']?\s*[:：=]\s*["']?((?:{SURNAMES})[ 　]?[一-龥々]{{1,3}})(?![一-龥々])""", re.I
)
RE_NAME_HONORIFIC = re.compile(rf"(?<![一-龥])(?:{SURNAMES})[ 　]?[一-龥々]{{0,3}}(?:様|殿|さん|君|くん|ちゃん)")
HONORIFIC_STOP = re.compile(
    r"(お客|皆|各位|関係者|担当者|会員|利用者|取引先|貴|御|責任者|代表者|社長|部長|課長|先生|保護者|ご家族|応募者|参加者|受講者|入居者|契約者)$"
)
RE_NAME_HONORIFIC_ANY = re.compile(r"(?<![一-龥々])([一-龥々]{3,5})(?:様|殿)(?![方])")
RE_NAME_SPACED = re.compile(rf"(?<![一-龥])(?:{SURNAMES})[ 　][一-龥々]{{1,3}}(?![一-龥々])")

# 上の RE_NAME_HONORIFIC・RE_NAME_SPACED は先頭が後読みなので、正規表現エンジンが「最初の1文字の候補」で
# 先へ飛ばす最適化を使えず、全部の位置で 190 通りの姓を順に試す（検出時間の3〜5割を占めていた）。
# 後読みを外した本体（姓の選択肢が先頭）で探し、直前が漢字かどうかは Python 側で確かめる。当たる範囲は元の式と同じ。
# （元の式は仕様の基準として残してあり、tests/test_detect_speedup.py が両者の一致を確かめる）
_RE_NAME_HONORIFIC_BODY = re.compile(rf"(?:{SURNAMES})[ 　]?[一-龥々]{{0,3}}(?:様|殿|さん|君|くん|ちゃん)")
_RE_NAME_SPACED_BODY = re.compile(rf"(?:{SURNAMES})[ 　][一-龥々]{{1,3}}(?![一-龥々])")
_HONORIFIC_WORD = re.compile(r"様|殿|さん|君|くん|ちゃん")


def _finditer_not_after_kanji(body: re.Pattern[str], text: str):
    """body が当たる位置のうち、直前の1文字が漢字（一〜龥）でないものを、重ならないよう左から順に返す。

    `(?<![一-龥])` + body を finditer した結果と同じになる（後読みで外れた位置は1文字進めて探し直す）。
    """
    search = body.search
    pos = 0
    while True:
        m = search(text, pos)
        if m is None:
            return
        s = m.start()
        if s > 0 and "一" <= text[s - 1] <= "龥":
            pos = s + 1
            continue
        yield m
        pos = m.end()


def iter_name_honorific(text: str):
    """RE_NAME_HONORIFIC.finditer(text) と同じ結果を、速く返す。敬称の語が無ければ当たりようが無いので走らせない。"""
    if not _HONORIFIC_WORD.search(text):
        return iter(())
    return _finditer_not_after_kanji(_RE_NAME_HONORIFIC_BODY, text)


def iter_name_spaced(text: str):
    """RE_NAME_SPACED.finditer(text) と同じ結果を、速く返す。空白（半角・全角）が無ければ当たりようが無いので走らせない。"""
    if " " not in text and "　" not in text:
        return iter(())
    return _finditer_not_after_kanji(_RE_NAME_SPACED_BODY, text)


# SURNAMES の読み（カタカナ）。宛名をカタカナで書いた「ヤマダ タロウ様」を拾う手がかり。読みの揺れ（ヤマザキ・ヤマサキ）も入れる
SURNAMES_KANA = (
    "サトウ|スズキ|タカハシ|タナカ|イトウ|ワタナベ|ヤマモト|ナカムラ|コバヤシ|カトウ|ヨシダ|ヤマダ|ササキ|"
    "ヤマグチ|マツモト|イノウエ|キムラ|ハヤシ|サイトウ|シミズ|ヤマザキ|ヤマサキ|モリ|イケダ|ハシモト|アベ|"
    "イシカワ|ヤマシタ|ナカジマ|ナカシマ|イシイ|オガワ|マエダ|オカダ|ハセガワ|フジタ|ゴトウ|コンドウ|"
    "ムラカミ|エンドウ|アオキ|サカモト|フクダ|オオタ|オータ|ニシムラ|フジイ|カネコ|オカモト|フジワラ|"
    "ナカノ|ミウラ|ハラダ|ナカガワ|マツダ|タケウチ|オノ|タムラ|ナカヤマ|ワダ|イシダ|モリタ|ウエダ|ハラ|"
    "シバタ|サカイ|クドウ|ヨコヤマ|ミヤザキ|ミヤモト|ウチダ|タカギ|アンドウ|タニグチ|オオノ|マルヤマ|"
    "イマイ|コウノ|カワノ|フジモト|ムラタ|タケダ|ウエノ|スギヤマ|マスダ|ヒラノ|オオツカ|チバ|クボ|"
    "マツイ|コジマ|イワサキ|サクライ|ノグチ|マツオ|ノムラ|キノシタ|キクチ|サノ|オオニシ|スギモト|アライ|"
    "ハマダ|スガワラ|イチカワ|コマツ|シマダ|フルカワ|コヤマ|タカノ|ニシダ|キクタ|ヤマウチ|ニシカワ|"
    "イガラシ|キタムラ|ヤスダ|ナカタ|カワグチ|ヒラタ|カワサキ|イイダ|ヨシカワ|ホンダ|クボタ|サワダ|"
    "ツジ|セキ|ヨシムラ|ワタベ|イワタ|ナカニシ|ハットリ|ヒグチ|フクシマ|カワカミ|ナガイ|マツオカ|"
    "タグチ|ヤマナカ|モリモト|ツチヤ|ヤノ|ヒロセ|アキヤマ|イシハラ|マツシタ|オオハシ|マツウラ|ヨシオカ|"
    "コイケ|ババ|アサノ|アラキ|オオクボ|ノダ|オザワ|タナベ|カワムラ|ホシノ|クロダ|ホリ|オザキ|モチヅキ|"
    "ナガタ|クマガイ|ナイトウ|マツムラ|ニシヤマ|オオタニ|ヒライ|オオシマ|イワモト|カタヤマ|ホンマ|"
    "ハヤカワ|ヨコタ|オカザキ|オオイシ|カマタ|ナリタ|ミヤタ|オダ|イシバシ|シノハラ|スドウ|カワイ|オオカワ|"
    "ミズノ|サイキ|ナカダ|オヤマ|オオヤ|クマガヤ|ミヤサキ|イワザキ|フジハラ|スガハラ|キッカワ|タカキ|カマダ|"
    # 長音で書いた読み（「サトー様」）
    "サトー|イトー|カトー|ゴトー|サイトー|コンドー|エンドー|クドー|アンドー|ナイトー|スドー|オーノ|オーツカ|"
    "オーニシ|オーハシ|オークボ|オータニ|オーシマ|オーイシ|オーカワ|オーヤ"
)
# カタカナの姓＋（名）＋様・殿。姓と名の区切りは空白か中黒。名は小さい字・「ン」で始まらず、長音を含まない8字まで
# （「コバヤシ ユーザー様」を名と読まない）。前がカタカナ（「セキュリティ様」の「セキ」）・後ろが「様方」「様式」「殿堂」のものは拾わない。
# 「さん」「くん」は拾わない（漢字の「よくある姓＋敬称」と違い、宛名の様・殿だけ）。姓は長い読みを先に試す（「オオタ」より「オオタニ」）
RE_NAME_KANA_HONORIFIC = re.compile(
    r"(?<![ァ-ヶー])(?:"
    + "|".join(sorted(set(SURNAMES_KANA.split("|")), key=len, reverse=True))
    + r")(?:([ 　・]?)((?![ァィゥェォッャュョヮヵヶン])[ァ-ヴ][ァ-ヶ]{0,7}))?[ 　]?(?:様(?![方式子相態])|殿(?![堂下方]))"
)
NAME_KANA_RULE = "カタカナのよくある姓（＋名）＋様・殿"
# 敬称の直前（空白1つを飛ばして）がカタカナか長音のものだけ窓を見る（「お客様」「皆様」で姓を試さない）
_RE_KANA_BEFORE_HONORIFIC = re.compile(r"[ァ-ヶー][ 　]?[様殿]")
_NAME_KANA_WINDOW = 16  # 姓（4字）＋区切り＋名（8字）＋空白＋敬称が収まる長さ


def _kana_name_hits(text: str) -> list[Hit]:
    """カタカナの姓（SURNAMES_KANA）で始まる宛名＋様・殿を拾う。

    全文を姓の選択肢で探すと遅い（手元の文章 56,935 件で 39 秒）ので、カタカナの直後の「様」「殿」の手前の窓だけを探し、
    その敬称で終わるものだけを採る。姓と名を空白・中黒で分けたものは 中、それ以外（「ヤマダタロウ様」「タナカ様」）は 低。
    """
    hits: list[Hit] = []
    last = 0
    for t in _RE_KANA_BEFORE_HONORIFIC.finditer(text):
        i = t.end() - 1
        for m in RE_NAME_KANA_HONORIFIC.finditer(text, max(last, i - _NAME_KANA_WINDOW), i + 2):
            if m.end() != i + 1:
                continue
            conf = Confidence.MEDIUM if m.group(1) and m.group(2) else Confidence.LOW
            hits.append(Hit("name", conf, m.group(0), m.start(), m.end(), NAME_KANA_RULE))
            last = m.end()
            break
    return hits


def _to_hiragana(s: str) -> str:
    """カタカナ（ァ〜ヶ）をひらがなに直す。長音・それ以外の字はそのまま。"""
    return "".join(chr(ord(c) - 0x60) if "ァ" <= c <= "ヶ" else c for c in s)


# ひらがなで書いた宛名（「やまだ たろう様」「やまだたろう様」）。姓は SURNAMES_KANA をひらがなに直したもの。
# 形と決まりはカタカナの宛名と同じ。ただし名は空白・中黒で区切ったときだけ採る（区切りの無い「やまだたろう様」は、
# 「かわいいおひめ様」「もりのかみ様」のような普通の語と見分けられない）。前がひらがなのもの（「こちらはやまだ様」の「は」）も、
# 文の途中の語の切れ端と見分けられないので拾わない（「おかだ」の中の「かだ」も同じ理由で外れる）。
# ただし「の」の前が漢字・カタカナ・英数字・閉じかっこのもの（「担当のやまだ様」「センターのさとう たろう様」「NTTのやまだ様」）は、
# 「の」で語が切れているので拾う。長音はカタカナの後のもの（「センター」）だけ（「せんせーの」は前がひらがなと同じに見る）
RE_NAME_HIRA_HONORIFIC = re.compile(
    r"(?:(?<![ぁ-ゖー])|(?<=[一-龥々ァ-ヺA-Za-z0-9Ａ-Ｚａ-ｚ０-９)）」』】〕]の)|(?<=[ァ-ヺ]ーの))(?:"
    + "|".join(sorted({_to_hiragana(s) for s in SURNAMES_KANA.split("|")}, key=len, reverse=True))
    + r")(?:([ 　・])((?![ぁぃぅぇぉっゃゅょゎゕゖん])[ぁ-ゔ][ぁ-ゖ]{0,7}))?[ 　]?(?:様(?![方式子相態])|殿(?![堂下方]))"
)
NAME_HIRA_RULE = "ひらがなのよくある姓（＋名）＋様・殿"
_RE_HIRA_BEFORE_HONORIFIC = re.compile(r"[ぁ-ゖー][ 　]?[様殿]")
# 姓の読みと同じで宛名でない語（「ばば様」＝祖母）。敬称の前の空白は詰めて比べる
_HIRA_NAME_STOP = frozenset({"ばば"})


def _hira_name_hits(text: str) -> list[Hit]:
    """ひらがなの姓で始まる宛名＋様・殿を拾う（_kana_name_hits のひらがな版）。

    姓と名を空白・中黒で分けたものは 中、姓だけ（「たなか様」）は 低。
    """
    hits: list[Hit] = []
    last = 0
    for t in _RE_HIRA_BEFORE_HONORIFIC.finditer(text):
        i = t.end() - 1
        for m in RE_NAME_HIRA_HONORIFIC.finditer(text, max(last, i - _NAME_KANA_WINDOW), i + 2):
            if m.end() != i + 1:
                continue
            if m.group(0)[:-1].rstrip(" 　") in _HIRA_NAME_STOP:
                break
            conf = Confidence.MEDIUM if m.group(1) and m.group(2) else Confidence.LOW
            hits.append(Hit("name", conf, m.group(0), m.start(), m.end(), NAME_HIRA_RULE))
            last = m.end()
            break
    return hits


# 敬称の前に空白を1つ置いた宛名（「山田太郎 様」「田中部長　殿」）。RE_NAME_HONORIFIC・RE_NAME_HONORIFIC_ANY（Rust 版も同じ式）は
# 敬称の直前の空白を越えないので、空白の後ろの敬称を手がかりに、空白を詰めた手前の窓で同じ判定をして足す。
# 「様式」「様子」「様態」「様々」「殿堂」「殿下」は敬称でない。「様方」は空白の無い形と同じく、よくある姓の経路だけで拾う
_RE_SPACE_BEFORE_HONORIFIC = re.compile(r"(?<=[一-龥々])[ 　](?:様(?![式子態々])|殿(?![堂下方]))")
_SPACED_HONORIFIC_WINDOW = 8  # 姓（3字）＋空白＋名（3字）が収まる長さ


def _is_kanji(c: str) -> bool:
    return "一" <= c <= "龥"


def _spaced_honorific_hits(text: str) -> list[Hit]:
    """敬称の前に空白がある宛名を、空白の無い形と同じ規則名・確度で拾う。値は空白と敬称を含む元の並び。

    よくある姓で始まるもの（RE_NAME_HONORIFIC と同じ形・4字以上は 中）を先に、無ければ漢字3〜5字（RE_NAME_HONORIFIC_ANY と
    同じ形・低）を試す。どちらも手前が漢字のものは拾わない。除外の語（HONORIFIC_STOP・仕様の類）は _drop_false_shapes が落とす。
    """
    hits: list[Hit] = []
    for t in _RE_SPACE_BEFORE_HONORIFIC.finditer(text):
        sp = t.start()
        lo = max(0, sp - _SPACED_HONORIFIC_WINDOW)
        win = text[lo:sp] + text[sp + 1 : t.end()]
        found = None
        for s in range(lo, sp):
            if s > 0 and _is_kanji(text[s - 1]):
                continue
            m = _RE_NAME_HONORIFIC_BODY.fullmatch(win, s - lo)
            if m is not None:
                conf = Confidence.MEDIUM if len(m.group(0)) >= 4 else Confidence.LOW
                found = (s, conf, "よくある姓＋敬称")
                break
        if found is None and text[t.end() : t.end() + 1] != "方":
            s = sp
            while s > 0 and (_is_kanji(text[s - 1]) or text[s - 1] == "々"):
                s -= 1
            if 3 <= sp - s <= 5 and not HONORIFIC_STOP.search(text[s:sp]):
                found = (s, Confidence.LOW, "漢字の名前＋様・殿")
        if found is not None:
            s, conf, rule = found
            hits.append(Hit("name", conf, text[s : t.end()], s, t.end(), rule))
    return hits


# ひらがなで書いた敬称「さま」（「山田太郎さま」「ヤマダタロウさま」「山田太郎 さま」）。Rust 版の式は「様」だけなので、
# 「さま」の手前の窓の「さま」を「様」に書き換えて様の形の判定（よくある姓＋敬称・漢字の名前・カタカナとひらがなの宛名・
# 敬称の前の空白）にかけ、その「様」で終わる当たりを元の位置へ戻して足す。値は「さま」を含む元の並び。
# 「さまざま」「さまよう」（の活用）「すさまじい」の「さま」は敬称でない（「山田さまより」「山田さまじゃない」は敬称）。
# 「皆さま」「お客さま」「神さま」は様の形と同じ決まりで落ちる
_RE_SAMA = re.compile(r"(?<=[一-龥々ァ-ヶーぁ-ゖ])(?!(?<=す)さまじ)[ 　]?さま(?!ざま|よ[わいうえおっ])")
_SAMA_WINDOW = 18  # カタカナの宛名の窓（姓＋区切り＋名＋空白）が収まる長さ（「さま」「先生」で共用）
# 敬称「先生」（「山田太郎先生」「山田先生」「山田太郎 先生」）も、「さま」と同じく2字なので同じ作りで様の形の判定にかける。
# 「高校の先生」「担任の先生」は手前に漢字が続かないので落ちる。「山田先生方」は様の形の「山田様方」と同じく「山田先生」を拾い、
# 漢字の名前（姓の一覧に無いもの）の形では「様方」と同じく落ちる。
# 「優先生産」「祖先生物」「取引先生活」は「…先」＋「生…」の語で敬称でないので、後ろが生の付く語の2字目なら拾わない
# （「山田先生活動報告」のような宛名も落ちるが、語の切れ目を見分けられないので漏らす側に倒す）。
# 表の見出しがつながった「緊急連絡先生年月日」も同じく「…先」＋「生年月日」なので拾わない
_RE_SENSEI = re.compile(r"(?<=[一-龥々ァ-ヶーぁ-ゖ])[ 　]?先生(?![産活物徒息涯存命]|年月日)")
# 漢字の名前（姓の一覧に無いもの）＋先生のうち、職・場所・立場・教科の語で終わるもの（「小学校先生」「主治医先生」「保健室先生」
# 「非常勤先生」「教育実習先生」「生活指導先生」「高校数学先生」）は人の名でない。
# 「士」「生」「学」は名にも来る（「篤士」「弥生」「学」）ので語で見る。
# 「長」は名の終わりにも来る（「信長」「道長」「秀長」）ので、前が職・場所の字のものだけ落とす（「校長」「院長」「委員長」
# 「看護師長」「学科長」「学年長」「病棟長」「部門長」「組合長」「裁判長」「機関長」「曹長」「酋長」「侍従長」「書記長」「板長」
# 「管長」「兵長」「車掌長」「警備長」「司令長」「神官長」「工場長」「研究長」「製造長」）。
# 「通信長」「保安長」「家長」の「信」「安」「家」は名（「信長」「安長」「家長」）と見分けられないので入れない
_SENSEI_ANY_STOP = re.compile(
    r"(?:[校院社部会園市町村区学所局課係室班組館店駅署議次総隊船機艦寮塾事務師員集場医理団番座首曹酋従記庁板任育"
    r"科年級攻程野婦護棟来門属業合防判房関海術車舎族管伍兵士掌備衛令官究発質産造転舗庫流送橋]長"
    r"|[医師任授員校塾科部官手者家会室園院館所局課係班組諭話]|[博修弁理税]士|[議書育計労務養護]士|学生|院生|研修生|実習生"
    r"|顧問|担当|監督|住職|大臣|常勤|実習|指導|数学|算数|英語|国語|理科|社会|音楽|体育|美術|書道|技術|家庭|保健|物理|化学"
    r"|生物|地理|歴史|日本史|世界史|現代文|古典|経済|情報)$"
)


def _sama_hits(text: str) -> list[Hit]:
    """敬称を「さま」と書いた宛名を、「様」と書いたときと同じ規則名・確度で拾う。"""
    return _honorific_alias_hits(text, _RE_SAMA)


def _sensei_hits(text: str) -> list[Hit]:
    """敬称を「先生」と書いた宛名を、「様」と書いたときと同じ規則名・確度で拾う。"""
    return _honorific_alias_hits(text, _RE_SENSEI, _SENSEI_ANY_STOP)


def _honorific_alias_hits(text: str, pattern: re.Pattern, any_stop: re.Pattern | None = None) -> list[Hit]:
    """2字の敬称（pattern の末尾の2字）を「様」に書き換えて様の形の判定にかけ、当たりを元の位置へ戻して返す。

    any_stop は、漢字の名前（姓の一覧に無いもの）の判定で、名前の部分がこれに当たれば落とす（敬称ごとの除外の語）。
    """
    hits: list[Hit] = []
    for t in pattern.finditer(text):
        p = t.end() - 2
        lo = max(0, p - _SAMA_WINDOW)
        win = text[lo:p] + "様" + text[p + 2 : p + 3]
        end = p - lo + 1
        found: list[tuple[int, Confidence, str]] = []
        for m in iter_name_honorific(win):
            if m.end() == end:
                found.append(
                    (m.start(), Confidence.MEDIUM if len(m.group(0)) >= 4 else Confidence.LOW, "よくある姓＋敬称")
                )
        for m in RE_NAME_HONORIFIC_ANY.finditer(win):
            if (
                m.end() == end
                and not HONORIFIC_STOP.search(m.group(1))
                and not (any_stop and any_stop.search(m.group(1)))
            ):
                found.append((m.start(), Confidence.LOW, "漢字の名前＋様・殿"))
        for h in _kana_name_hits(win) + _hira_name_hits(win) + _spaced_honorific_hits(win):
            if h.end == end:
                found.append((h.start, h.confidence, h.rule))
        for s, conf, rule in found:
            if s == 0 and lo > 0:
                continue  # 窓の頭から始まるものは、手前の字（漢字が続くか）を確かめられない
            hits.append(Hit("name", conf, text[lo + s : p + 2], lo + s, p + 2, rule))
    return hits


# 敬称の前の空白が2つ以上か、タブのもの（「山田太郎  様」「山田太郎　　殿」「山田太郎\t様」「ヤマダ タロウ  さま」「山田  先生」）。
# 上の空白つきの判定はどれも空白1つまでなので、空白の並びを1つに詰めた窓で同じ判定（様・殿・さま・先生）にかけ、
# 当たりを元の位置へ戻して足す。値は空白の並びを含む元の並び。空白が11個以上のものは、表を空白でそろえた別の欄とみなして拾わない。
# 空白の並びから探すと字下げの多いコードで遅い（1.2GB で 53 秒）ので、敬称の直前の空白1つを探してから手前へさかのぼる。
# 呼ぶのは本文に敬称の語があるときだけ（_detect_plain）
_RE_SPACE_THEN_HONORIFIC = re.compile(r"[ 　\t](?=様|殿|さま|先生)")
_HONORIFIC_SPACES = " 　\t"
_MULTI_SPACE_MAX = 10


def _multi_space_honorific_hits(text: str) -> list[Hit]:
    """敬称の前の空白が重なる宛名を、空白1つの形と同じ規則名・確度で拾う。"""
    hits: list[Hit] = []
    for t in _RE_SPACE_THEN_HONORIFIC.finditer(text):
        e = t.end()  # 敬称の始まり（空白の並びの終わり）
        sp = t.start()
        while sp > 0 and e - sp <= _MULTI_SPACE_MAX and text[sp - 1] in _HONORIFIC_SPACES:
            sp -= 1
        n = e - sp
        if sp == 0 or text[sp - 1].isspace() or n > _MULTI_SPACE_MAX:
            continue  # 手前が文の頭・改行（宛名が無い）か、空白が長すぎる
        if n == 1 and text[sp] != "\t":
            continue  # 空白1つの形は既存の判定が拾う
        lo = max(0, sp - _SAMA_WINDOW)
        win = text[lo:sp] + " " + text[e : e + 5]  # 敬称の後ろは「先生」＋「年月日」の除外が見える長さまで
        ws = sp - lo  # 窓の中の空白の位置
        word_len = 2 if text.startswith(("さま", "先生"), e) else 1
        end = ws + 1 + word_len  # 窓の中の敬称の終わり
        found: list[Hit] = []
        if word_len == 1:
            for m in iter_name_honorific(win):
                conf = Confidence.MEDIUM if len(m.group(0)) >= 4 else Confidence.LOW
                found.append(Hit("name", conf, m.group(0), m.start(), m.end(), "よくある姓＋敬称"))
            found += _kana_name_hits(win) + _hira_name_hits(win) + _spaced_honorific_hits(win)
        elif text.startswith("さま", e):
            found += _sama_hits(win)
        else:
            found += _sensei_hits(win)
        for h in found:
            if h.end != end or h.start >= ws:
                continue
            if h.start == 0 and lo > 0:
                continue  # 窓の頭から始まるものは、手前の字を確かめられない
            s = lo + h.start
            hits.append(Hit("name", h.confidence, text[s : e + word_len], s, e + word_len, h.rule))
    return hits


NAME_LABEL_EN_RULE = "英語の氏名の見出し語＋よくある姓の名前"
# 「My name: 山田太郎」「the name: …」のように、空白を挟んで前に置いても別の物の名前にならない語（小文字で比べる）
EN_NAME_LABEL_OK_BEFORE = frozenset(
    {"my", "your", "his", "her", "their", "our", "the", "a", "legal", "real", "official"}
)
# 値の末尾がこの語なら、姓で始まる地名・会社・部署（「石川県」「山田工業」「山田 営業部」）とみなして落とす。
# 人の名の末尾にまず来ない語だけ（「浩市」「英機」「美園」のように名にも来る字は下の _RE_NAME_EN_ORG_TAIL_WEAK）
_RE_NAME_EN_ORG_TAIL = re.compile(
    r"(?:業|県|府|区|郡|組|部|課|係|室|屋|会|社|店|署|館|院|校|場|薬|組合|商事|銀行|電機|工機|商店|書店|役所|学園)$"
)
# 地名・組織の語尾だが人の名の末尾にも来るもの（「松本市」と「鈴木浩市」・「内田洋行」と「山田 洋行」）。落とさず 低 にする
_RE_NAME_EN_ORG_TAIL_WEAK = re.compile(r"(?:[市町村所機園局]|洋行)$")
NAME_EN_SHORT_NOTE = "（空白の無い2字で、姓で始まる語と見分けられないため 低）"
NAME_EN_ORG_TAIL_NOTE = "（末尾が地名・組織の語の字で、名と見分けられないため 低）"


def _en_label_start_ok(text: str, start: int) -> bool:
    """英語の見出し語が start から始まってよいか。

    直前が英数字・「_」なら語の続き（「filename」）。直前が英字＋空白・「_」・「-」なら別の物の名前（「company name」）。
    ただし空白の前の語が EN_NAME_LABEL_OK_BEFORE（「My name」「the name」）なら始まってよい。
    """
    if start == 0:
        return True
    prev = text[start - 1]
    if prev.isascii() and (prev.isalnum() or prev == "_"):
        return False
    if prev in " _-" and start >= 2:
        prev2 = text[start - 2]
        if prev2.isascii() and prev2.isalpha():
            if prev != " ":
                return False
            i = start - 2
            while i > 0 and text[i - 1].isascii() and text[i - 1].isalpha():
                i -= 1
            return text[i : start - 1].lower() in EN_NAME_LABEL_OK_BEFORE
    return True


def iter_name_label_en(text: str):
    """RE_NAME_LABEL_EN が当たる位置のうち、_en_label_start_ok を満たすものを、重ならないよう左から順に返す。"""
    search = RE_NAME_LABEL_EN.search
    pos = 0
    while True:
        m = search(text, pos)
        if m is None:
            return
        if _en_label_start_ok(text, m.start()):
            yield m
            pos = m.end()
        else:
            pos = m.start() + 1


# SURNAMES_KANA のヘボン式の綴り（小文字）。長音の揺れ（Sato・Satoh・Satou・Ohta・Oota）とン＋b・m・p の m（Homma）も入れる
SURNAMES_ROMAJI = frozenset(
    (
        "abe akiyama ando andoh andoo andou aoki arai araki asano baba chiba endo endoh endoo endou fujihara fujii "
        "fujimoto fujita fujiwara fukuda fukushima furukawa goto gotoh gotoo gotou hamada hara harada hasegawa "
        "hashimoto hattori hayakawa hayashi higuchi hirai hirano hirata hirose homma honda honma hori hoshino ichikawa "
        "igarashi iida ikeda imai inoue ishibashi ishida ishihara ishii ishikawa ito itoh itoo itou iwamoto "
        "iwasaki iwata iwazaki kamada kamata kaneko katayama kato katoh katoo katou kawaguchi kawai kawakami kawamura "
        "kawano kawasaki kikkawa kikuchi kikuta kimura kinoshita kitamura kobayashi kohno koike kojima komatsu kondo "
        "kondoh kondoo kondou kono kouno koyama kubo kubota kudo kudoh kudoo kudou kumagai kumagaya kuroda maeda "
        "maruyama masuda matsuda matsui matsumoto matsumura matsuo matsuoka matsura matsushita matsuura miura miyamoto "
        "miyasaki miyata miyazaki mizuno mochizuki mori morimoto morita murakami murata nagai nagata naito naitoh "
        "naitoo naitou nakada nakagawa nakajima nakamura nakanishi nakano nakashima nakata nakayama narita nishida "
        "nishikawa nishimura nishiyama noda noguchi nomura oda ogawa ohashi ohishi ohkawa ohkubo ohnishi ohno "
        "ohshima ohta ohtani ohtsuka ohya oishi okada okamoto okawa okazaki okubo onishi ono oohashi ooishi ookawa "
        "ookubo oonishi oono ooshima oota ootani ootsuka ooya oshima ota otani otsuka oya oyama ozaki ozawa saiki "
        "saito saitoh saitoo saitou sakai sakamoto sakurai sano sasaki sato satoh satoo satou sawada seki shibata "
        "shimada shimizu shinohara sudo sudoh sudoo sudou sugahara sugawara sugimoto sugiyama suzuki taguchi takagi "
        "takahashi takaki takano takeda takeuchi tamura tanabe tanaka taniguchi tsuchiya tsuji uchida ueda ueno wada "
        "watabe watanabe yamada yamaguchi yamamoto yamanaka yamasaki yamashita yamauchi yamazaki yano yasuda yokota "
        "yokoyama yoshida yoshikawa yoshimura yoshioka"
    ).split()
)
# ローマ字で書いた日本の名前の綴り（ヘボン式の音節の並び。長音記号は母音1字に寄せ、「'」を除いてから比べる）。
# 「Build」「Tests」「Motor」「Swift」のような子音で終わる・子音が続く語は外れる。「Data」「Home」のように英語にも通る語は
# 下の _ROMAJI_NOT_NAMES で落とす
_RE_ROMAJI_WORD = re.compile(
    r"(?:(?:sh|ch|ts|[kgsztdnhbpmrfj]y|[kgsztdnhbpmyrwfj])?[aiueo]h?|n(?![aiueoy])|m(?=[bpm])|([kgstp])(?=\1)|t(?=ch))+"
)
_ROMAJI_FOLD = str.maketrans("āīūēōâîûêô", "aiueoaiueo", "'")
# ローマ字の綴りの形に当たる英語の語・地名（二か国語の様式の「氏名 NAME IN FULL」・「宛先: Tokyo Japan」）。小文字で比べる
_ROMAJI_NOT_NAMES = frozenset(
    (
        "name date data time base image home page none some make sure take same mode note size zone rate in on no "
        "age todo file line game tone site wine fine nine mine pine safe sale tune hide ride side wide made fade "
        "tokyo osaka kyoto japan nippon nihon yokohama nagoya sapporo fukuoka kobe shinjuku shibuya ikebukuro namba "
        "umeda sendai hiroshima okinawa hokkaido kanagawa saitama kyushu shikoku kanto kansai tohoku "
        "machine engine anime karaoke region domain rename message token node generate feature future database "
        "open session usage use see we you to do"
    ).split()
)
# 2語目がこの語なら地名（「Kita Ku」「Aichi Ken」「Kawasaki Shi」「Narita Kuko」）とみなす。小文字で比べる
_RE_HONORIFIC_AFTER_ROMAJI = re.compile(r"[ 　]?(?:様|殿|さま)")
_ROMAJI_PLACE_TAILS = frozenset("ku shi ken to fu cho machi gun mura son kuko eki".split())
# 見出し語の後のローマ字の氏名（「氏名: Taro Yamada」「氏名：YAMADA Taro」「Name: Yamada, Taro」「氏名: Shōhei Ōtani」）。
# 語は頭文字だけ大文字か全部大文字。2語の間は空白か「,」（姓を先に書く形）。
# 日本語の見出し語は区切りに空白も許し（RE_NAME_LABEL と同じ）、英語の見出し語は「:」「=」だけ（RE_NAME_LABEL_EN と同じ）
# 後ろが語・ファイル名・アドレスの続き（「Yamada2」「Yamada.txt」「Yamada@」）なら拾わない。文末の「.」・敬称の「-san」は許す
_ROMAJI_UP = "A-ZĀĪŪĒŌÂÎÛÊÔ"
_ROMAJI_LOW = "a-zāīūēōâîûêô"
_ROMAJI_WORD_SHAPE = rf"[{_ROMAJI_UP}][{_ROMAJI_LOW}]{{1,11}}(?:'[{_ROMAJI_LOW}]{{1,8}})?|[{_ROMAJI_UP}]{{2,12}}(?:'[{_ROMAJI_UP}]{{1,8}})?"
_ROMAJI_NAME = (
    rf"({_ROMAJI_WORD_SHAPE})(?:,[ 　]?|[ 　])({_ROMAJI_WORD_SHAPE})"
    rf"(?![{_ROMAJI_UP}{_ROMAJI_LOW}0-9_@]|[.'](?=[A-Za-z0-9])|-(?!(?:san|sama|kun|chan|sensei|shi|dono)(?![A-Za-z0-9])))"
)
RE_NAME_LABEL_ROMAJI = re.compile(rf"(?:<{NAME_LABEL_WORDS}>|{NAME_LABEL_WORDS}{LABEL_SEP}){_ROMAJI_NAME}")
# 上の式を本文の全部の位置で試すと遅い（英語のコード 1MB で 0.13 秒）ので、見出し語の手がかりの位置に固定して試す。
# 英語の見出し語（RE_NAME_LABEL_EN と同じ語）は「name」から後ろを式で、手前の「customer 」などを別の式で見る。
# 大文字小文字を問わないのは見出し語だけ（名前の語は頭文字が大文字のものに限る。「name: taro yamada」は設定の値に多い）
_RE_NAME_LABEL_ROMAJI_HINT = re.compile(rf"<?{NAME_LABEL_WORDS}")
_RE_NAME_EN_HINT = re.compile(r"[Nn][Aa][Mm][Ee]")
_RE_NAME_EN_ROMAJI_TAIL = re.compile(rf"""(?i:name)["']?\s*[:：=]\s*["']?{_ROMAJI_NAME}""")
_RE_EN_NAME_PREFIX_BEFORE = re.compile(rf"(?i:{EN_NAME_LABEL_PREFIX})\Z")
_ROMAJI_LABEL_BACK = 20  # 「name」の前の「customer 」などの長さ
# 名前の語か、その後ろに続けば会社・団体の名前（「Name: Honda Giken」「氏名: Sato Shoji Co」）とみなして拾わない語。
# 後ろの「Company:」「Co-founder」は次の項目の見出し語・別の語なので会社の語と読まない
_ROMAJI_ORG_WORDS = (
    r"(?:Inc|Corp|Corporation|Co|Ltd|LLC|Company|Holdings|Group|K\.?K|Kabushiki|Kaisha|Bank|Ginko|Shoken|Hoken"
    r"|Shoten|Shoji|Shokai|Tsusho|Kogyo|Sangyo|Seisakusho|Giken|Denki|Kensetsu|Fudosan|Zosen|Yakuhin|Seiyaku"
    r"|Gakuen|Daigaku|Byoin|Kyokai|Kumiai|Jimusho|Zoo|Motors?)"
)
_RE_ROMAJI_ORG_WORD = re.compile(_ROMAJI_ORG_WORDS, re.I)
_RE_ROMAJI_ORG_AFTER = re.compile(rf"[ 　,]*{_ROMAJI_ORG_WORDS}(?![A-Za-z:：=\-])", re.I)
NAME_LABEL_ROMAJI_RULE = "氏名の見出し語＋ローマ字の名前"
NAME_LABEL_EN_ROMAJI_RULE = "英語の氏名の見出し語＋ローマ字のよくある姓の名前"


def _romaji_name_ok(text: str, m: re.Match) -> bool:
    """2つの語がどちらもヘボン式の綴りの形で、英語の語・地名・会社の語でなく、後ろにも会社の語が続かないか。"""
    for w in (m.group(1), m.group(2)):
        f = w.lower().translate(_ROMAJI_FOLD)
        if _RE_ROMAJI_WORD.fullmatch(f) is None or f in _ROMAJI_NOT_NAMES or _RE_ROMAJI_ORG_WORD.fullmatch(w):
            return False
    # 「Kita Ku」「Aichi Ken」「Narita Kuko」。名にもある「Ken」は、1語目がよくある姓なら名とみなす
    # （「Yamada Ken」。「Chiba Ken」は千葉県と見分けられず拾う）
    tail = m.group(2).lower().translate(_ROMAJI_FOLD)
    if tail in _ROMAJI_PLACE_TAILS and not (
        tail == "ken" and m.group(1).lower().translate(_ROMAJI_FOLD) in SURNAMES_ROMAJI
    ):
        return False
    return not _RE_ROMAJI_ORG_AFTER.match(text, m.end())


def _has_romaji_surname(m: re.Match) -> bool:
    """2つの語のどちらかが、よくある姓の綴り（SURNAMES_ROMAJI）か。"""
    return any(w.lower().translate(_ROMAJI_FOLD) in SURNAMES_ROMAJI for w in (m.group(1), m.group(2)))


def _romaji_label_hits(text: str) -> list[Hit]:
    """見出し語の後のローマ字の氏名を拾う。

    どちらの語もヘボン式の綴りの形のものだけ。英語の見出し語（「name:」は設定の項目名に多い）と「宛先」（場所の宛て先
    「宛先: Chiyoda, Chiba」にも使う）は、さらにどちらかの語がよくある姓の綴り（SURNAMES_ROMAJI）のものだけにする。
    会社の語を含む・続くものは拾わない。式は見出し語の手がかりの位置に固定して試す（前の当たりの中の手がかりは飛ばす）。
    """
    hits: list[Hit] = []
    pos = 0
    for t in _RE_NAME_LABEL_ROMAJI_HINT.finditer(text):
        if t.start() < pos:
            continue
        m = RE_NAME_LABEL_ROMAJI.match(text, t.start())
        if m is None or not _romaji_name_ok(text, m):
            continue
        # 「宛先」の後ろの「,」で区切った2語は英語の書き方の住所（「Chiyoda, Chiba」。Chiba は姓にもある）。
        # 後ろに「様」「殿」が続けば人の宛名なので、この条件はかけない
        if (
            "宛先" in t.group(0)
            and (not _has_romaji_surname(m) or "," in text[m.end(1) : m.start(2)])
            and not _RE_HONORIFIC_AFTER_ROMAJI.match(text, m.end())
        ):
            continue
        pos = m.end()
        h = Hit("name", Confidence.MEDIUM, text[m.start(1) : m.end(2)], m.start(1), m.end(2), NAME_LABEL_ROMAJI_RULE)
        # 「ファイルの名前: Kokoro Monogatari」のような物の名前の項目は 低（漢字・仮名の名前と同じ扱い）
        if _RE_THING_LABEL_BEFORE.search(text, max(0, m.start() - 20), m.start(1)):
            h.confidence, h.rule = Confidence.LOW, h.rule + NAME_LABEL_THING_NOTE
        hits.append(h)
    pos = 0
    for t in _RE_NAME_EN_HINT.finditer(text):
        i = t.start()
        if i < pos:
            continue
        m = _RE_NAME_EN_ROMAJI_TAIL.match(text, i)
        if m is None:
            continue
        # 見出し語の始まりは、「name」の手前の「customer 」などがあればその頭、無ければ「name」の頭
        # （iter_name_label_en が式を左から探して _en_label_start_ok で確かめるのと同じ順に試す）
        p = _RE_EN_NAME_PREFIX_BEFORE.search(text, max(pos, i - _ROMAJI_LABEL_BACK), i)
        if not ((p is not None and _en_label_start_ok(text, p.start())) or _en_label_start_ok(text, i)):
            continue
        if _romaji_name_ok(text, m) and _has_romaji_surname(m):
            hits.append(
                Hit(
                    "name",
                    Confidence.MEDIUM,
                    text[m.start(1) : m.end(2)],
                    m.start(1),
                    m.end(2),
                    NAME_LABEL_EN_ROMAJI_RULE,
                )
            )
            pos = m.end()
    return hits


# 見出し語の後ろに括弧の注記が付く形（「氏名（フリガナ）ヤマダ タロウ」「お名前（カナ）：ヤマダ タロウ」「氏名（漢字）山田太郎」）。
# Rust 版の式は見出し語の直後に区切りを求めるので、注記を外して「見出し語＋：＋値」の窓に組み直し、見出し語の形
# （RE_NAME_LABEL・ローマ字の形）にかけて、当たりを元の位置へ戻して足す。規則名・確度は見出し語の形と同じなので、
# 会社・部署・見出し語の並びの除外（_drop_false_shapes）もそのままかかる。
# 注記の後ろの区切りが「:」「=」でない形（区切りなし・空白だけ）は記入欄の説明の文（「氏名（フリガナ）は全角で」
# 「氏名（漢字）欄」「氏名（注） 下記参照」）と見分けにくいので、値の頭がカタカナの語・よくある姓で始まる語・
# 空白で分けたひらがなの2語（説明の文はふつう空白で語を分けない）・ローマ字の名前のものだけにし、値はその語で切る
# （1行の帳票の「氏名（フリガナ）ヤマダタロウ 電話 …」の後ろの欄を値に入れない）。区切りの無い形は改行をまたがない。
# 見出し語と括弧のあいだの空白（「氏名 （フリガナ）」）も許す
_RE_NAME_LABEL_NOTE = re.compile(rf"({NAME_LABEL_WORDS})[ 　]{{0,2}}[（(【〔\[]([^）)】〕\]\n]{{1,10}})[）)】〕\]]")
# 会社・法人の略号の注記（「宛名（株）山田」の後ろは会社の名前）
# 合名会社の「名」は入れない（姓と名を分けた帳票の「氏名（名）太郎」のほうがずっと多い）
_ORG_ABBREV_NOTES = frozenset("株 有 同 合 資 社 財 医 学 宗 福 特非 一社 一財 公社 公財 NPO".split())
_RE_NAME_LABEL_WORD = re.compile(NAME_LABEL_WORDS)
_RE_LABEL_SEP = re.compile(LABEL_SEP)
# 長音を含むカタカナの語（「パートナー」「ユーザー」）は名と読まない（カタカナの宛名と同じ）
_RE_KATAKANA_WORD = re.compile(r"[ァ-ヶ]{2,}")
_RE_HIRAGANA_WORD = re.compile(r"[ぁ-ゖー]+")
_RE_GIVEN_KANJI = re.compile(r"[一-龥々]{1,3}")
_LABEL_NOTE_WINDOW = 40  # 値（名前の2語・ローマ字の2語）が収まる長さ


def _label_note_loose_value(value: str) -> str | None:
    """区切りが「:」「=」でない形の値から、名前と読める頭の1語か2語を返す（読めなければ None）。"""
    words = _RE_SPACE.split(value)
    w0 = words[0]
    w1 = words[1] if len(words) >= 2 else ""
    # 2語目が次の欄の見出し語（「氏名（姓）山田　氏名（名）太郎」の「氏名」）なら1語目だけ
    if w1 and (
        _RE_NAME_LABEL_WORD.match(w1) or (w1 not in _KANA_NAMES_LIKE_HEADER and header_category(w1) is not None)
    ):
        w1 = ""
    two = value[: len(w0) + 1 + len(w1)]  # 2語のあいだの空白は1字（RE_NAME_LABEL の値の形）
    if _RE_KATAKANA_WORD.fullmatch(w0):
        return two if w1 and _RE_KATAKANA_WORD.fullmatch(w1) else w0
    if len(w0) >= 2 and w1 and _RE_HIRAGANA_WORD.fullmatch(w0) and _RE_HIRAGANA_WORD.fullmatch(w1):
        return two
    if _RE_SURNAME_WORD.match(w0):
        return two if w1 and _RE_SURNAME_WORD.fullmatch(w0) and _RE_GIVEN_KANJI.fullmatch(w1) else w0
    return None


def _label_note_hits(text: str) -> list[Hit]:
    """見出し語と値の間に括弧の注記がある氏名を、注記の無い見出し語の形と同じ規則名・確度で拾う。"""
    hits: list[Hit] = []
    for t in _RE_NAME_LABEL_NOTE.finditer(text):
        note = t.group(2).strip()
        # 英数字だけの注記はログ・コードの識別子（「最終宛先[JJSCJD00] パートナー[…]」）。会社の略号の後ろは会社の名前
        if note.isascii() or note in _ORG_ABBREV_NOTES:
            continue
        sep = _RE_LABEL_SEP.match(text, t.end())
        v = sep.end() if sep is not None else t.end()
        colon = sep is not None and any(c in sep.group() for c in ":：=")
        # 窓の頭の区切りは、元の区切りが「:」「=」なら「：」、そうでなければ空白（「：」の後ろの \s* が改行を越えないように）
        prefix = t.group(1) + ("：" if colon else " ")
        win = prefix + text[v : v + _LABEL_NOTE_WINDOW]
        shift = v - len(prefix)  # 窓の位置 → 本文の位置
        # 物の名前の項目（「ファイルの名前（英字）: 山田太郎」）は、注記の無い形と同じく 低
        thing = _RE_THING_LABEL_BEFORE.search(text[max(0, t.start() - 20) : t.start()] + t.group(1) + "：") is not None
        found: list[Hit] = []
        m = RE_NAME_LABEL.match(win)
        if m is not None:
            value = m.group(1)
            if not colon:
                value = _label_note_loose_value(value)
            elif (w := _RE_SPACE.split(value, maxsplit=1))[1:] and _RE_NAME_LABEL_WORD.match(w[1]):
                value = w[0]  # 「お名前（姓）：山田　お名前（名）：太郎」の次の欄の見出し語は値に入れない
            if value is not None:
                s = m.start(1) + shift
                found.append(Hit("name", Confidence.MEDIUM, value, s, s + len(value), "氏名の見出し語＋名前"))
        for h in _romaji_label_hits(win):
            if h.start >= len(prefix):
                h.start += shift
                h.end += shift
                found.append(h)
        for h in found:
            if thing and h.confidence == Confidence.MEDIUM:
                h.confidence, h.rule = Confidence.LOW, h.rule + NAME_LABEL_THING_NOTE
            hits.append(h)
    return hits


SENSITIVE_WORDS = r"(?:病名|病歴|既往歴|診断名|傷病名|障害等級|障害者手帳|犯罪歴|前科|信仰|宗教|信条|本籍)"
RE_SENSITIVE = re.compile(
    # 区切りは氏名と同じく引用符・「=」・XML のタグ（`<病名>…`）も読む。空白の区切り（「病名 不明」）は今までどおり読まない
    rf"""(?:<{SENSITIVE_WORDS}>|{SENSITIVE_WORDS}["']?\s*[:：=]\s*["']?)([^\s、。,"'<]{{1,30}})"""
)
ROLE_EMAIL = re.compile(
    r"^(info|support|noreply|no-reply|admin|sales|contact|webmaster|postmaster|help|service)@",
    re.I,
)

# 列見出し → 種類。完全一致（短い語）と部分一致（長い語）に分ける。
HEADER_EXACT = {
    "姓": "name",
    "名": "name",
    "氏": "name",
    "氏名": "name",
    "名前": "name",
    "お名前": "name",
    "name": "name",
    "fullname": "name",
    "firstname": "name",
    "lastname": "name",
    "surname": "name",
    "カナ": "name",
    "かな": "name",
    "セイ": "name",
    "メイ": "name",
    "age": "age",
    "年齢": "age",
    "性別": "gender",
    "gender": "gender",
    "sex": "gender",
    "〒": "postal_code",
    "zip": "postal_code",
    "tel": "phone",
    "fax": "phone",
    "mail": "email",
    "email": "email",
    "e-mail": "email",
    "住所": "address",
    "担当者": "name",
    "担当": "name",
    "宛先": "name",
    "宛名": "name",
    "受取人": "name",
    "address": "address",
    "addr": "address",
}
HEADER_CONTAINS: list[tuple[re.Pattern[str], str]] = [
    # 「在留カード番号」はカード番号の語を、「雇用保険被保険者番号」は保険証の語（被保険者番号）を含むので先に見る。
    # 「雇用保険料」の列は番号ではない
    (re.compile(r"(在留カード番号|在留カードno)", re.I), "residence_card"),
    (re.compile(r"(雇用保険.{0,6}番号)"), "employment_insurance"),
    (re.compile(r"(住民票コード)"), "resident_code"),
    (re.compile(r"(マイナンバー|個人番号|mynumber|individualnumber)", re.I), "my_number"),
    # 「Acc Number」（口座の略）の途中の ccnumber はカード番号にしない
    (re.compile(r"(カード番号|クレジット|cardno|cardnumber|creditcard|(?<![a-z])ccnumber)", re.I), "credit_card"),
    (re.compile(r"(口座番号|口座no|口座)", re.I), "bank_account"),
    (re.compile(r"(免許証番号|免許番号|免許証|drivers?'?s?license)", re.I), "drivers_license"),
    (re.compile(r"(旅券|パスポート|passport)", re.I), "passport"),
    (re.compile(r"(年金番号)"), "pension"),
    (re.compile(r"(被保険者番号|保険者番号|保険証|記号番号)"), "health_insurance"),
    (re.compile(rf"({MEMBER_ID_WORDS})"), "member_id"),
    (
        re.compile(r"(病名|病歴|既往歴|診断|傷病|障害|犯罪|前科|宗教|信条|本籍|信仰)"),
        "sensitive",
    ),
    (re.compile(r"(生年月日|誕生日|birthday|birthdate|dateofbirth|dob)", re.I), "birthdate"),
    (re.compile(r"(郵便番号|postal|zipcode|postcode)", re.I), "postal_code"),
    (re.compile(r"(メール|mail)", re.I), "email"),
    (re.compile(r"(住所|番地|address|居所)", re.I), "address"),
    (re.compile(r"(電話|携帯|連絡先|phone|mobile|tel)", re.I), "phone"),
    (re.compile(r"(メール|mail)", re.I), "email"),
    # 英語の見出し（姓・名・ふりがな）。「name」だけの語は値の列（「file name」など）にも多いので完全一致の表で見る
    (
        re.compile(r"(氏名|名前|フリガナ|ふりがな|ﾌﾘｶﾞﾅ|カナ氏名|姓名|surname|givenname|familyname|furigana)", re.I),
        "name",
    ),
    # 顧客表・申込の控えでよく見る、人を指す見出し（2026-10-18 評価で、これらの列が氏名にならず住所・電話が 低 に落ちた）
    (
        re.compile(
            r"(お客様名|お客様氏名|契約者|申込者|送り主|依頼主|届け?先名|加入者|customername|clientname|ご?芳名)"
        ),
        "name",
    ),
    (
        re.compile(
            r"(顧客|会員|患者|社員|従業員|職員|生徒|学生|児童|園児|利用者|申込者|契約者|担当者|"
            r"保護者|入居者|受講者|参加者|応募者|受取人|被保険者|世帯主|代表者|本人|家族)(名|氏名|の名前)"
        ),
        "name",
    ),
    (re.compile(r"(性別)"), "gender"),
    (re.compile(r"(年齢)"), "age"),
]
# 「〜名」でも個人名でないもの（誤検出を防ぐ）
HEADER_NOT_PII = re.compile(
    r"((mac|ip|url|web)\s*(address|アドレス)|本社|所在地|会社名|社名|法人名|団体名|商品名|品名|製品名|店舗名|店名|部署名|部門名|課名|ファイル名|シート名|"
    r"項目名|件名|地名|駅名|施設名|学校名|銀行名|支店名|機種名|型名|品目|メールサーバ|作成者|更新者)"
)


@dataclass
class Hit:
    """検出1件（内部用。値は生のまま。外へ出す前に mask する）。"""

    pii_type: str
    confidence: Confidence
    value: str
    start: int
    end: int
    rule: str
    # 住所だけ: 人と結びつく手がかり（同じファイルの氏名など）があって初めて確度 中にするもの。
    # 集める側（engine.Collector）が、手がかりが無ければ 低 にする
    needs_person: bool = False


# 住所を「個人の住所」とみなす手がかりの語（近くにあれば、人の手がかりを待たずに確度 中）
PERSONAL_ADDRESS_KW = re.compile(
    # 「勤務先 〇〇高校 …」は施設の所在地でも、その人の勤め先として人と結びつく
    r"(自宅|現住所|本人|実家|居所|住民票|本籍|転居|引越|引っ越し|お届け先|届け先|送付先|配送先|送り先|宛先|宛名|緊急連絡|勤務先)"
)
# 公共施設・会社などの所在地を示す語（住所の前にあれば確度 低。公共施設の所在地や市区町村の番地の一覧を
# 「個人情報の可能性あり」にしないため。拾わないと言い切りに反するので、消さずに 低＝要確認にする）
FACILITY_KW = re.compile(
    r"(所在地|市役所|区役所|町役場|村役場|役場|役所|庁舎|出張所|支所|図書館|図書室|公民館|体育館|美術館|博物館|資料館|"
    # 「大学生」「高校生」「専門学校生」のように人を指す言い方は除く
    r"会館|ホール|センター|プラザ|小学校(?!生)|中学校(?!生)|高等学校(?!生)|高校(?!生)|大学(?!生|院生)|学校(?!生)|"
    r"幼稚園|保育園|保育所|こども園|病院|医院|"
    # 「駅」は「駅前」「最寄駅」を除く（個人の住所の欄の前によく出る）
    r"クリニック|診療所|薬局|郵便局|警察署|交番|消防署|(?<!最寄)(?<!最寄り)駅(?!前|から|まで|徒歩)|公園|ホテル|会場|施設|株式会社|有限会社|合同会社|\(株\)|"
    r"本社|支店|営業所|事業所|工場|店舗)"
)
# 人と結びつける手がかりになる種類（同じファイルにあれば住所を確度 中にする）。電話・メール・郵便番号は施設の一覧にも
# 普通に載るので手がかりにしない
PERSON_CUE_TYPES = frozenset({"name", "birthdate"}) | frozenset(CRITICAL_TYPES)
# 人の情報を集めた書類の題（ファイル名か本文の先頭にあれば、そのファイルの住所・固定電話を人と結びつける）。
# 見出し語の無い名前（「山田 太郎」）しか無い連絡網・履歴書で、住所・電話が 低 に落ちないようにする
PERSON_DOC_TITLE = re.compile(
    r"(履歴書|職務経歴書|名簿|連絡網|緊急連絡|申込書|申込み書|申し込み書|住所録|顧客|会員|社員|職員|従業員|生徒|児童|園児|"
    r"患者|入居者|利用者|受講者|参加者|応募者|宛名|年賀状|カルテ|身上書)"
)


RE_MOBILE_PREFIX = re.compile(r"^(?:\+81[\s\-]?\(?0?\)?)?0?[5789]0")


def _classify_addresses(hits: list[Hit], context_text: str, offset: int) -> None:
    """確度 中の住所を、近くの語で「個人の住所（中のまま）」「施設の所在地（低）」「人の手がかり待ち」に分ける。

    確度 中の固定電話も「人の手がかり待ち」にする（施設の一覧の電話の列を「可能性あり」にしない・2026-10-18 評価）。
    携帯と、近くに「自宅」「緊急連絡」などがある番号は待たない。
    """
    for h in hits:
        if h.confidence != Confidence.MEDIUM:
            continue
        if h.pii_type == "phone":
            s, e = h.start + offset, h.end + offset
            near = context_text[max(0, s - 12) : s] + " " + context_text[e : e + 6]
            if not RE_MOBILE_PREFIX.match(h.value.strip()) and not PERSONAL_PHONE_KW.search(near):
                h.needs_person = True
            continue
        if h.pii_type != "address":
            continue
        s, e = h.start + offset, h.end + offset
        # 前の30文字。ただし前の行・前のセル（改行・タブ・カンマ・| の前）は見ない（前の行の建物名で施設扱いにしない）
        before = re.split(r"[\n\t,|]", context_text[max(0, s - 30) : s])[-1]
        after = re.split(r"[\n\t,|]", context_text[e : e + 12])[0]
        if h.start == 0 and h.end == len(h.value) and h.rule.startswith("列見出し"):
            # 「住所」列の値は丸ごと1件なので、値の中で住所の形より前（「港区役所 東京都港区…」の施設名）も前の語として見る。
            # 都道府県の位置で切らないのは、「大阪府立病院 大阪府…」のように施設名が都道府県で始まることがあるため
            addr = RE_ADDRESS.search(h.value)
            if addr:
                before += " " + h.value[: addr.start()]
        personal = PERSONAL_ADDRESS_KW.search(before + " " + after)
        if personal:
            h.rule += f"（近くに「{personal.group(0)}」の語）"
            continue
        facility = None
        for m in FACILITY_KW.finditer(before):
            facility = m
        # 「住所」の語が施設の語より住所に近ければ、施設の名前の後に個人の住所の欄が続く形（「〇〇病院 患者 住所 …」）
        if facility and "住所" not in before[facility.end() :]:
            h.confidence = Confidence.LOW
            h.rule += f"（前に「{facility.group(0)}」があり、施設・会社の所在地とみなした）"
        else:
            h.needs_person = True


# 全角英数・全角記号（U+FF01〜FF5E）と全角空白 → 互換分解した先の ASCII。
# 長い本文に「：」が1つあるだけで NFKC は本文全体を分解・合成し直す（280 文字で約 20µs）ので、
# よく来るこれらの文字だけ先に写してから NFKC に回す。文字をその互換分解に置き換えても NFKC の結果は変わらない
# （NFKC は互換分解してから合成するので、分解済みの形から始めても同じところに行き着く。試験が総当たりで確かめる）
_PREMAP = {chr(c): unicodedata.normalize("NFKD", chr(c)) for c in [*range(0xFF01, 0xFF5F), 0x3000]}
_RE_PREMAP = re.compile("[！-～　]")


def _premap(m: re.Match) -> str:
    return _PREMAP[m.group()]


def normalize(text: str) -> str:
    """全角英数・全角記号を半角へ寄せる（NFKC）。"""
    if unicodedata.is_normalized("NFKC", text):
        return text
    return unicodedata.normalize("NFKC", _RE_PREMAP.sub(_premap, text))


# 姓に使う異体字・互換漢字 → 姓の一覧（SURNAMES）にある標準の字。どれも1文字を1文字に写すので位置は変わらない。
# 「﨑」（U+FA11）と「𠮷」（U+20BB7）は NFKC でも標準の字にならず、漢字の文字クラス（一-龥）にも入らないので、
# 寄せないと「山﨑 太郎様」「宮﨑県宮﨑市…」を1件も拾えない
VARIANT_FOLD = {
    "﨑": "崎",
    "嵜": "崎",
    "㟢": "崎",
    "𠮷": "吉",
    "髙": "高",
    "槗": "橋",
    "邊": "辺",
    "邉": "辺",
    "齋": "斎",
    "齊": "斉",
    "嶋": "島",
    "嶌": "島",
    "澤": "沢",
    "濱": "浜",
    "濵": "浜",
    "櫻": "桜",
    "廣": "広",
    # 漢字の文字クラスの中の旧字。寄せないと姓の一覧に当たらず「增田 太郎様」「廣瀨 一郎さん」が0件になる。
    # 寄せて姓の一覧に当たる字だけを置く（德・眞・國・曾・澁・惠・龍・萬・冨・檜 は今の字も一覧に無いので効かない）。
    # 「關」は1字の姓「関」になり、バイナリの乱れた並び（「關 狆」）を拾うので置かない（実ファイル 4,000 件で3件）
    "增": "増",
    "黑": "黒",
    "瀨": "瀬",
    "淺": "浅",
    "靑": "青",
    "淸": "清",
    "埜": "野",
}
# 上の表に無い、漢字の文字クラス（一-龥）の外の漢字（拡張A・U+9FA6 以降・互換漢字のうち NFKC で残る12字・拡張B 以降）は、
# どの規則の語にも無い漢字1字に置き換えて「漢字の1字」として数える（名の「𠀋」など）。値は元の字で返す
_KANJI_STANDIN = "丨"
_RE_VARIANT = re.compile("[" + "".join(VARIANT_FOLD) + "㐀-䶿龦-鿿豈-﫿\U00020000-\U000323af]")


def _fold_one(m: re.Match) -> str:
    return VARIANT_FOLD.get(m.group(), _KANJI_STANDIN)


# 仮名の踊り字（ゝ・ゞ・ヽ・ヾ）。名前の字の範囲（ぁ-ん・ァ-ヶ）に無く、「氏名: 金子みすゞ」が「金子みす」で切れ、
# 「さとう みすゞ様」が0件だった。Rust 版の式は変えず、前の字を繰り返した字（ゞ・ヾは濁った字）に寄せて探し、値は元の字で返す
_RE_KANA_ITERATION = re.compile("[ゝゞヽヾ]")
_KANA_ITERATION_SCRIPT = {"ゝ": ("ぁ", "ゖ"), "ゞ": ("ぁ", "ゖ"), "ヽ": ("ァ", "ヶ"), "ヾ": ("ァ", "ヶ")}


def _fold_kana_iteration(text: str) -> str:
    """踊り字を前の字の繰り返しに寄せる（「みすゞ」→「みすず」・「こゝろ」→「こころ」）。長さと位置は変えない。

    前の字が同じ仮名（ひらがなの踊り字ならひらがな）でないもの（文の頭・漢字の後・カタカナの後のゝ）はそのまま。
    ゝ・ヽは前の字の清音（「ずゝ」→「ずす」）、ゞ・ヾは濁音（濁らない字ならその字のまま）にする。
    """
    chars = list(text)
    for m in _RE_KANA_ITERATION.finditer(text):
        i = m.start()
        lo, hi = _KANA_ITERATION_SCRIPT[chars[i]]
        if i == 0 or not lo <= chars[i - 1] <= hi:
            continue
        base = unicodedata.normalize("NFD", chars[i - 1])[0]  # 濁点・半濁点を外した字
        if chars[i] in "ゞヾ":
            voiced = unicodedata.normalize("NFC", base + "゙")
            base = voiced if len(voiced) == 1 else base
        chars[i] = base
    return "".join(chars)


def fold_variants(text: str) -> str:
    """異体字・一-龥 の外の漢字・仮名の踊り字を、検出の規則が扱える字へ1文字ずつ寄せる（長さと位置は変えない）。"""
    if text.isascii():
        return text
    if _RE_VARIANT.search(text):  # 日本語の本文で検出の約3%
        text = _RE_VARIANT.sub(_fold_one, text)
    if _RE_KANA_ITERATION.search(text):
        text = _fold_kana_iteration(text)
    return text


# 異体字セレクタ（字形を選ぶ印。「葛」の後ろの U+E0100 など・IVS と標準の FE00〜FE0F）。字の後ろに付く見えない文字で、
# NFKC でも消えない。挟まると「山崎 太郎様」の姓と名がつながらず0件になるので、落として探し、位置を元の本文へ写し戻す。
# 見えない書式の字（ゼロ幅の空白・つなぎ U+200B〜200F・語をつなぐ U+2060〜2064・BOM の U+FEFF・ソフトハイフン U+00AD）も
# 同じく NFKC で消えず、Web からの写しなどで氏名・電話・メールの途中に挟まって0件にするので、同じ道で落とす
_INVISIBLE_CHARS = (
    chr(0xFE00)
    + "-"
    + chr(0xFE0F)
    + chr(0xE0100)
    + "-"
    + chr(0xE01EF)
    + chr(0x200B)
    + "-"
    + chr(0x200F)
    + chr(0x2060)
    + "-"
    + chr(0x2064)
    + chr(0xFEFF)
    + chr(0x00AD)
)
_RE_INVISIBLE = re.compile("[" + _INVISIBLE_CHARS + "]")
# 異体字セレクタだけ（字の後ろに付く印。検出の値の後ろに付いていれば値に含める）
_RE_VS = re.compile("[" + chr(0xFE00) + "-" + chr(0xFE0F) + chr(0xE0100) + "-" + chr(0xE01EF) + "]")
# 見えない書式の字だけ（区切りにも使われる。_detect_uncached が元の本文でも探す）
_RE_FORMAT = re.compile(
    "[" + chr(0x200B) + "-" + chr(0x200F) + chr(0x2060) + "-" + chr(0x2064) + chr(0xFEFF) + chr(0x00AD) + "]"
)
# 見えない書式の字の前後で元の本文を探し直す幅（字数）。行がこれより長ければ行の中をこの幅に絞る
_FORMAT_WINDOW = 200


def strip_selectors(text: str) -> tuple[str, list[int] | None]:
    """異体字セレクタ・見えない書式の字を落とした本文と、落とした所の一覧を返す（無ければ (text, None)）。

    一覧は、落とした1字ごとに「落とした本文でその字の直後に来る字の位置」を昇順に並べたもの（_orig_pos で元の位置へ戻す）。
    本文の字数ぶんの対応表は作らない（数百万字の本文で 300MB を超えたため。絵文字の U+FE0F の多い本文もこの道を通る）。
    """
    if text.isascii() or not _RE_INVISIBLE.search(text):
        return text, None
    marks = [m.start() - k for k, m in enumerate(_RE_INVISIBLE.finditer(text))]
    return _RE_INVISIBLE.sub("", text), marks


def _orig_pos(marks: list[int], i: int) -> int:
    """セレクタを落とした本文の位置 i の字の、元の本文での位置。"""
    return i + bisect_right(marks, i)


def my_number_is_valid(digits: str) -> bool:
    """マイナンバー（個人番号）12桁の検査数字を確かめる。"""
    if len(digits) != 12 or not digits.isdigit():
        return False
    if len(set(digits)) == 1:
        return False
    body = digits[:11]
    total = 0
    for n in range(1, 12):
        p = int(body[11 - n])
        q = n + 1 if n <= 6 else n - 5
        total += p * q
    remainder = total % 11
    check = 0 if remainder <= 1 else 11 - remainder
    return check == int(digits[11])


def luhn_is_valid(digits: str) -> bool:
    """クレジットカード番号の Luhn 検査。"""
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def card_prefix_is_plausible(digits: str) -> bool:
    """国際ブランドの番号体系（IIN）に合うか。"""
    n = len(digits)
    if digits[0] == "4" and n in (16, 19):
        return True  # VISA
    if n == 16 and (51 <= int(digits[:2]) <= 55 or 2221 <= int(digits[:4]) <= 2720):
        return True  # Mastercard
    if n == 15 and digits[:2] in ("34", "37"):
        return True  # AMEX
    if n in (16, 17, 18, 19) and 3528 <= int(digits[:4]) <= 3589:
        return True  # JCB
    if n == 14 and (digits[:2] in ("36", "38") or 300 <= int(digits[:3]) <= 305):
        return True  # Diners
    if n == 16 and (digits[:4] == "6011" or digits[:2] == "65"):
        return True  # Discover
    return False


def _context_find(text: str, start: int, end: int, pattern: re.Pattern[str], width: int = 20) -> str | None:
    """検出箇所の前（width 文字）と後ろ（6文字）で pattern に当たった語。無ければ None。"""
    m = pattern.search(text[max(0, start - width) : start]) or pattern.search(text[end : end + 6])
    return m.group(0) if m else None


def _context_has(text: str, start: int, end: int, pattern: re.Pattern[str], width: int = 20) -> bool:
    return _context_find(text, start, end, pattern, width) is not None


def _model_word_before(context_text: str, start: int, width: int = 20) -> str | None:
    """値の左（width 文字）にある型番・伝票番号などの語。無いか、その語と値のあいだに電話の語があれば None。

    「型番 X-100 TEL 090-…」のように、電話の語が値のすぐ左にあるなら電話の語を優先する。
    """
    left = context_text[max(0, start - width) : start]
    last = None
    for m in MODEL_KW.finditer(left):
        last = m
    if last is None or PHONE_KW.search(left[last.end() :]):
        return None
    return last.group(0)


def _phone_unless_model(m: re.Match, rule: str, model_word: Callable[[int], str | None], category: str | None) -> Hit:
    """電話の語つきの番号を 中 で返す。ただし値の左に型番などの語があれば 低 にする（列見出しが電話なら下げない）。"""
    model = model_word(m.start()) if category != "phone" else None
    if model:
        return Hit(
            "phone",
            Confidence.LOW,
            m.group(0),
            m.start(),
            m.end(),
            rule + f"（前に「{model}」の語があり、型番などの番号とみなした）",
        )
    return Hit("phone", Confidence.MEDIUM, m.group(0), m.start(), m.end(), rule)


def _landline_context(context_text: str, start: int, end: int) -> tuple[str | None, str | None]:
    """固定電話の近くの (会社の語, 個人の語)。会社の語があり個人の語が無ければ、会社の代表番号とみなす。"""
    return (
        _context_find(context_text, start, end, COMPANY_KW, width=30),
        _context_find(context_text, start, end, PERSONAL_PHONE_KW, width=12),
    )


RE_ASCII_ALPHA = re.compile(r"[A-Za-z]")


def _scoped(p: re.Pattern[str]) -> str:
    """パターンを、そのフラグを内側だけに効かせた (?i:…) / (?:…) の形にする。HEADER_CONTAINS のフラグは re.I の有無だけ
    （ほかのフラグを足すときはここも直すこと）。"""
    flag = "i" if p.flags & re.I else ""
    return f"(?{flag}:{p.pattern})"


# HEADER_CONTAINS のどれかに当たるかを1回で見る下見（当たらない文字列を25本の正規表現に通さない）
_HEADER_ANY = re.compile("|".join(_scoped(p) for p, _ in HEADER_CONTAINS))


def cannot_be_header(text: str) -> bool:
    """英字を含まない ASCII だけの文字列（数・日付・記号）か。見出し語はどれも英字・かな・漢字・〒を含むので、
    これに当たる文字列は見出しではない。表の値の大半（番号・日付）を、覚え込みの表を汚さずに素早く弾くために使う。"""
    return text.isascii() and RE_ASCII_ALPHA.search(text) is None


@functools.lru_cache(maxsize=65536)
def header_category(header: str | None) -> str | None:
    """列見出しから、その列が何の個人情報かを推定する。当てはまらなければ None。

    同じ見出しがセルごとに来るので覚えておく。表の値（番号・日付）を渡す側は、先に cannot_be_header で弾くこと
    （覚え込みの表を値で押し流さないため）。
    """
    if not header:
        return None
    h = normalize(str(header)).strip()
    if not h or len(h) > 40:
        return None
    # 「姓（漢字）」「〒（7桁）」の括弧書きは丸ごと除いてから照合する（中身が残ると「姓漢字」になり当たらない）
    core = RE_ANNOTATION.sub("", h).strip()
    if core:
        h = core
    # アポストロフィも除く（Word などが自動で曲げた「Driver’s License」も Driver's と同じに読む）
    key = re.sub(r"[\s_\-・()（）\[\]【】:：'’‘]", "", h).lower()
    if key in HEADER_EXACT:
        return HEADER_EXACT[key]
    if not _HEADER_ANY.search(key):
        return None
    if HEADER_NOT_PII.search(h.lower()):
        return None
    for pattern, category in HEADER_CONTAINS:
        if pattern.search(key):
            return category
    return None


@functools.lru_cache(maxsize=4096)
def _header_prefix(header: str | None) -> str:
    """本文の前に置く見出し（正規化して空白を1つ足す）。同じ見出しがセルごとに来るので覚えておく。"""
    return (normalize(header) + " ") if header else ""


# _header_value_hit で値ごとに使う正規表現（文字列のまま渡すと、呼ぶたびに re のキャッシュを引くので先に作る）
_RE_NON_DIGIT = re.compile(r"[^0-9]")
_RE_NON_ALNUM = re.compile(r"[^0-9A-Za-z]")
_RE_WORD_CHAR = re.compile(r"[A-Za-z一-龥ぁ-んァ-ヶ]")
_RE_YYYYMMDD = re.compile(r"(19|20)[0-9]{6}")
_RE_ISO_DATE_HEAD = re.compile(r"^\d{4}-\d{2}-\d{2}")
_RE_DATE_SERIAL = re.compile(r"[0-9]{4,5}(\.0+)?")
_RE_PLAIN_NUMBER = re.compile(r"[0-9]{1,9}(\.[0-9]+)?")
_RE_AT_WORD = re.compile(r"[\[(（]\s*at\s*[\])）]|\sat\s|アットマーク", re.I)
# プログラムの識別子・コードの断片（見出しが住所・氏名の列に入っていても、人の住所・名前ではない）。ASCII の値だけに使う。
# 人の名前・地名も空白なしにつなぐと識別子の形になる（MacDonaldSmith・Taro_Yamada・Bldg(3F)・Oak St.; Apt 4）ので、
# 形だけでは外さず、次の2つに限る:
# (1) 空白の無い語を、こぶ（小文字の後の大文字）か「_」で語に割ったとき、2つ目より後ろにプログラムでよく使う語がある
#     （AddressBookType の Type・ContactAddressIndex の Index・user_name の name）。人の名前・地名にこの語はまず続かない
# (2) 文の記号: 「=」・「{」「}」・「::」・「->」・小文字で始まる識別子のメソッドの呼び出し（cookie_pair.split( の形）・
#     引数の無い呼び出し（getName()）。「;」・括弧の注記・引用符で始まる値・a.b.c の形だけでは外さない
_RE_IDENT_TOKEN = re.compile(r"[A-Za-z][A-Za-z0-9]*(?:_[A-Za-z0-9]+)+|[A-Za-z][a-z0-9]*(?:[A-Z][a-z0-9]*)+")
_RE_IDENT_PART = re.compile(r"[A-Z]?[a-z0-9]+|[A-Z]+(?![a-z])")
_CODE_WORDS = frozenset(
    "type types index idx id ids name names address addr properties property props flag flags info data list map set "
    # 姓にもある語（Key・Field・Book・Count など）は入れない（Anna_Field・JohnKey を落とさないため）
    "get value values kind mode status format class enum keys code str num obj ptr ref "
    "handler callback config options param params attr attrs item items node table row col column entry".split()
)
# 呼び出しは小文字で始まる識別子に限る（Apt.3B(2F)・Bldg.A(3F)・Mr.Smith(Jr)・Smith() は住所・名前の書き方）
_RE_CODE_MARK = re.compile(r"[={}]|::|->|[a-z_]\w*\.[a-z_]\w*\(|(?<![\w.])[a-z_]\w*\(\s*\)")


def _looks_like_code(v: str) -> bool:
    """ASCII の値が、プログラムの識別子（コードの語を含む）か文の断片か。"""
    if _RE_CODE_MARK.search(v):
        return True
    v = v.strip("'\"[](),")  # コードを表として読んだセルの 'DisplayName', の引用符・括弧・カンマ
    if not _RE_IDENT_TOKEN.fullmatch(v):
        return False
    parts = [p.lower() for p in _RE_IDENT_PART.findall(v)]
    return len(parts) >= 2 and any(p in _CODE_WORDS for p in parts[1:])


# 英語の見出しに使う語。英字だけの値は、語がすべてこの中にあるときだけ見出し語そのもの（項目名）とみなす。
# 見出しの判定は語の一部でも当たる（usermail・homephone を拾うため）ので、値の「Patel」「Ismail」「Dobson」が
# tel・mail・dob を含むだけで項目名になり、氏名の列から落ちていた（2026-11-07）。
# 横持ちの表の見出しの側でも使う（en_header_word_backed: この語を1つも含まない英字のセルは見出しにしない）
_EN_HEADER_WORDS = frozenset(
    "name names full first last given family middle sur surname kana furigana kanji roman "
    "address addr line street city zip code postal postcode zipcode home work office mailing current permanent "
    "phone tel telephone mobile cell fax no number num contact emergency primary secondary "
    "email mail e date of birth birthday birthdate dob gender sex age "
    "card credit cc my individual passport driver drivers s license licence customer client user person".split()
)
_RE_EN_WORD = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])")
_RE_ALPHA_RUN = re.compile(r"[a-z]+")
# Word などが自動で曲げたアポストロフィ。英語の項目名（Driver’s License）が ASCII でない扱いにならないよう ' に揃える
_CURLY_APOSTROPHES = str.maketrans("’‘", "''")


def _is_header_word_value(v: str) -> bool:
    """表の値が「住所」「電話」「Date of Birth」などの見出し語そのもの（横持ちの表の項目名）か。"""
    if cannot_be_header(v) or header_category(v) is None:
        return False
    v = v.translate(_CURLY_APOSTROPHES)
    if not v.isascii():
        return len(v) <= 12
    words = [w.lower() for w in _RE_EN_WORD.findall(v)]
    if words and all(w in _EN_HEADER_WORDS for w in words):
        return True
    # 区切りの無い全部大文字・全部小文字の1語（HOMEPHONE・TELNO・emailaddress）は、見出しの語のつなぎも項目名とみなす。
    # 頭だけ大文字の語（Ageno など、つなぎに当たる名前）は名前として残す
    return len(words) == 1 and (v.isupper() or v.islower()) and _is_en_header_compound(words[0])


def _is_en_header_compound(word: str) -> bool:
    """小文字の英語の語が、見出しの語を2字以上ずつつないだもの（usermail・homephone・dateofbirth）か。"""
    ok = [True] + [False] * len(word)
    for end in range(2, len(word) + 1):
        ok[end] = any(ok[start] and word[start:end] in _EN_HEADER_WORDS for start in range(0, end - 1))
    return ok[-1]


@functools.lru_cache(maxsize=4096)
def en_header_word_backed(core: str) -> bool:
    """ASCII の見出しの候補に、見出しの語そのもの（またはそのつなぎ）でできた語が1つでもあるか。

    見出しの判定は語の一部でも当たるので、横持ちの表の値の「Patel」「Raj Patel」「Ismail」が tel・mail を含むだけで
    見出しになり、右隣の値を電話・メールの見出しで読んでいた。「Shipping Address」「Guardian Phone」は Address・Phone の
    語があるので見出しのまま。英字の語が無いもの・ASCII でないものは判定しない（True）。
    """
    core = core.translate(_CURLY_APOSTROPHES)
    if not core.isascii():
        return True
    words = [w.lower() for w in _RE_EN_WORD.findall(core)]
    if not words:
        return True
    # こぶで割った語に加え、英字の連なりを丸ごと小文字にしたものも見る（DoB を Do と B に割ると見出しの語が無くなる）
    words += _RE_ALPHA_RUN.findall(core.lower())
    return any(w in _EN_HEADER_WORDS or _is_en_header_compound(w) for w in words)


# 番号の列の値として、ありえない形（2026-11-07・株のデータの検査）。横持ちの表で左隣のセルを見出しに読むと、
# 社名「パスポート」・備考「…当選口座: …」・書類番号「S100ETEL」の右隣の、市場名・URL・コード「E31640」を番号にしていた。
# 電話の列で、英字の頭に数字が続くだけの値はコード（TEL・FAX・No の頭の電話番号は残す）
_RE_URL_LIKE = re.compile(r"://|www\.", re.I)
_RE_LETTER_CODE = re.compile(r"(?!(?:tel|fax|no)[.:]?[0-9])[A-Za-z]{1,4}[0-9]{3,}", re.I)
# 氏名の列の値のうち会社名とわかる語（法人格・持株会社・金融機関など。2026-11-07・株のデータの銘柄名の列）。
# 「工業」「産業」のような語は社名の一部でも人の名前と紛れないが、印として弱いので入れない（法人格の無い社名は見落とす）
_RE_ORG_NAME = re.compile(
    r"株式会社|有限会社|合同会社|合資会社|合名会社|一般社団法人|一般財団法人|公益社団法人|公益財団法人|"
    r"[(（](?:株|有|同)[)）]|㈱|㈲|ホールディングス|投資法人|銀行|証券|信託|生命保険|損害保険|"
    r"(?<![A-Za-z])(?:Inc|Corp|Corporation|Co\.,? ?Ltd|Ltd|LLC|Holdings|PLC)(?![A-Za-z])",
    re.I,
)
_RE_HONORIFIC_IN_VALUE = re.compile(r"様|殿|さん|さま")
_RE_WHITESPACE = re.compile(r"\s+")
_RE_ORG_PREFIX = re.compile(r"株式会社|有限会社|合同会社|[(（](?:株|有|同)[)）]|㈱|㈲")
_RE_KANJI = re.compile(r"[一-龥々]")


def name_value_has_honorific(value: str) -> bool:
    """氏名の列の値が敬称（様・殿・さん・さま）を含むか（人宛ての宛名。会社名の列でも人として扱う）。"""
    return bool(_RE_HONORIFIC_IN_VALUE.search(value))


def org_name_marked(value: str) -> bool:
    """氏名の列の値が会社の印（法人格・持株会社・金融機関など）を含むか。敬称つきは人宛てなので含めない。

    表の列ごとの「会社名の列か」の判定（engine の _ColumnOrgs）に使う。
    """
    return not _RE_HONORIFIC_IN_VALUE.search(value) and bool(_RE_ORG_NAME.search(value))


def _header_value_hit(category: str, value: str) -> Hit | None:
    """見出しが個人情報の列の値を、検出として扱うかを決める。"""
    v = value.strip()
    if not v or len(v) > 300:
        return None
    if v.lower() in ("null", "none", "nan", "-", "ー", "なし", "無し", "n/a", "na", "0"):
        return None
    if _is_header_word_value(v):
        return None  # 「住所」「電話」などの見出し語そのもの（横持ちの表の項目名）は値ではない
    if category in ("address", "name") and v.isascii() and _looks_like_code(v):
        return None  # コードを表として読んだときの識別子・文の断片は、住所・名前ではない
    conf = Confidence.MEDIUM
    digits = _RE_NON_DIGIT.sub("", v)
    # 電話・郵便番号の列で算用数字の桁が足りないときは、漢数字で1字ずつ書いた番号（「〇三ー一二三四ー五六七八」）とみて
    # 漢数字も桁に数える。算用数字の番号があるとき（「山田一郎 090-1234-5678」「100-0001 三丁目」）は名前・地名の漢数字を混ぜない
    kanji_digits = category in ("phone", "postal_code") and len(digits) < 5 and any(c in _KANJI_DIGITS for c in v)
    if kanji_digits:
        digits = _RE_NON_DIGIT.sub("", v.translate(_KANJI_TO_DIGIT))
    if category == "name":
        # 数字だけ・記号だけの値は名前ではない
        if not _RE_WORD_CHAR.search(v):
            return None
        # 横持ちの表の項目名（入社日・所属・備考など）は名前ではない
        if len(v) <= 8 and RE_LABEL_WORD.fullmatch(v):
            return None
        # 法人格・会社の語で終わる値は会社名（株の表の英語の見出し「name」の列の銘柄名）。空白で区切った最後の語に
        # 会社の語があるときだけ落とし、会社名の後に人の名前が続くもの（「三井住友銀行 山田太郎」）と敬称つきは残す。
        # 記号だけの語（銘柄の表の注の印「（株） *」）は語に数えない
        # 頭に法人格のある社名（「（株）Sun Asterisk」「（株）ライフドリンク カンパニー」）も、2つ目より後ろの語に
        # 漢字が無ければ会社名とみなす（「株式会社サンプル 山田太郎」は残す）
        words = [w for w in _RE_WHITESPACE.split(v) if _RE_WORD_CHAR.search(w)]
        if not _RE_HONORIFIC_IN_VALUE.search(v) and (
            _RE_ORG_NAME.search(words[-1])
            or (_RE_ORG_PREFIX.match(v) and not any(_RE_KANJI.search(w) for w in words[1:]))
        ):
            return None
    elif category == "my_number":
        if my_number_is_valid(digits):
            conf = Confidence.HIGH
        elif len(digits) < 8:
            return None
    elif category == "birthdate":
        if RE_DATE.search(v) or _RE_YYYYMMDD.fullmatch(digits) or _RE_ISO_DATE_HEAD.match(v):
            conf = Confidence.HIGH
        elif _RE_DATE_SERIAL.fullmatch(v) and 1000 < float(v) < 60000:
            conf = Confidence.HIGH  # Excel の日付シリアル値（xlsb・書式の無いセル）
        else:
            return None
    elif category in ("phone", "postal_code", "bank_account", "credit_card", "pension"):
        if len(digits) < 5 or _RE_URL_LIKE.search(v):
            return None
        # 英字の頭のコード。電話は桁を問わず、口座・カード・年金は数字が7桁未満のもの（「E31640」）だけ落とす
        # （口座の「A1234567」は残す）。郵便番号は桁数で見る（「T1000005」「JP1000005」は〒・国の頭として残す）
        if category != "postal_code" and (category == "phone" or len(digits) < 7) and _RE_LETTER_CODE.fullmatch(v):
            return None
        if category == "postal_code" and len(digits) not in (6, 7):
            return None  # 6桁は数値として先頭の0が落ちたもの
        if kanji_digits:
            # 漢数字の値は本文の経路（_kanji_number_hits）と同じ線で見る: 〇を伏せ字にした記入例（「〇〇〇-〇〇〇〇-〇〇〇〇」
            # 「〇三ー〇〇〇〇ー〇〇〇〇」「〒〇〇〇-〇〇〇〇」）と、電話の列の頭が「〇」でない漢数字（「二〇二四年一二月」）は外す
            if set(digits) <= {"0"} or (category == "phone" and (digits[0] != "0" or digits.endswith("0000"))):
                return None
            if category == "postal_code" and digits.startswith("000"):
                return None
        if category == "credit_card" and luhn_is_valid(digits):
            conf = Confidence.HIGH
        if category == "bank_account":
            conf = Confidence.HIGH
    elif category in ("drivers_license", "passport", "health_insurance"):
        # 旅券・免許証・保険証の番号には数字がある（数字の無い「JASDAQ スタンダード」は番号ではない）
        alnum = len(_RE_NON_ALNUM.sub("", v))
        if alnum < 4 or not digits or _RE_URL_LIKE.search(v):
            return None
        # 旅券番号は区切りを除いて6文字以上とみなす（日本は英字2＋数字7・ICAO 9303 の欄は9文字。5文字以下の国は知られていない前提）。
        # 5桁の証券コード「75770」（社名「パスポート」の右隣）は番号ではない
        if category == "passport" and alnum < 6:
            return None
        conf = Confidence.HIGH if category != "health_insurance" else Confidence.MEDIUM
    elif category == "residence_card":
        if len(_RE_NON_ALNUM.sub("", v)) < 8 or not digits:
            return None
        conf = Confidence.HIGH
    elif category == "resident_code":
        if len(digits) != 11:
            return None
        conf = Confidence.HIGH
    elif category == "employment_insurance":
        if len(digits) != 11:
            return None
        conf = Confidence.HIGH
    elif category == "member_id":
        # 社員番号などの列。数字を含む短い値だけ（それだけでは人を特定しにくいので 低）
        if not digits or len(v) > 30:
            return None
        conf = Confidence.LOW
    elif category == "email":
        # 見出しが「メール」でも、@ の無い値（コードを表として読んだときの「'」「(」で始まる断片など）はメールではない。
        # 「taro[at]example.jp」のように @ を書き換えたものは残す（全角の ＠ は normalize で @ になっている）
        if "@" not in v and "＠" not in v and not _RE_AT_WORD.search(v):
            return None
    elif category in ("gender", "age"):
        # 数だけの値が年齢にありえない大きさなら年齢ではない（競馬の表の「age」列の 1879 など・2026-11-02 実物の検査）
        if category == "age" and _RE_PLAIN_NUMBER.fullmatch(v.strip()) and float(v) > 130:
            return None
        conf = Confidence.LOW
    elif category == "sensitive":
        conf = Confidence.MEDIUM
    elif category == "address":
        # 漢数字の郵便番号だけのセル（「〒一〇〇ー〇〇〇一」）は、算用数字の「〒100-0001」と同じく住所の値にしない
        # （郵便番号として別に拾うので、同じ値を二重に数えない）
        if not _RE_WORD_CHAR.search(v) or RE_KANJI_POSTAL_ONLY.fullmatch(v):
            return None
    return Hit(category, conf, v, 0, len(v), f"列見出しが「{PII_TYPES[category]}」の列の値")


def _detect_py(text: str, header: str | None = None) -> list[Hit]:
    """detect の Python 版（正規表現は標準の re）。Rust 拡張が無いとき・使えない本文のとき、こちらで検出する。"""
    hits: list[Hit] = []
    category = header_category(header)
    if category:
        hv = _header_value_hit(category, text)
        if hv:
            hits.append(hv)
    if not text or len(text) < 3:
        return hits
    context_text = _header_prefix(header) + text
    offset = len(context_text) - len(text)

    def ctx(start: int, end: int, pattern: re.Pattern[str]) -> bool:
        return _context_has(context_text, start + offset, end + offset, pattern)

    def model_word(start: int) -> str | None:
        return _model_word_before(context_text, start + offset)

    has_digit = any(c.isdigit() for c in text)

    if has_digit:
        # 運転免許証（12桁）はマイナンバーより先に判定する
        license_spans: list[tuple[int, int]] = []
        for m in RE_LICENSE.finditer(text):
            if MY_NUMBER_KW.search(text[m.start() : m.start(1)]) and my_number_is_valid(m.group(1)):
                # 「運転免許：有 個人番号：…」の数字は個人番号（マイナンバーの判定に回す）。検査数字が合わなければ
                # マイナンバーにもならないので、免許証番号として拾う（「免許証番号（個人番号ではない）…」）
                continue
            hits.append(Hit("drivers_license", Confidence.HIGH, m.group(1), m.start(1), m.end(1), "免許証の語＋12桁"))
            license_spans.append((m.start(1), m.end(1)))
        for m in RE_MY_NUMBER.finditer(text):
            digits = m.group(1) + m.group(2) + m.group(3)
            if any(s <= m.start() < e for s, e in license_spans):
                continue
            if not my_number_is_valid(digits):
                if len(set(digits)) > 1 and ctx(m.start(), m.end(), MY_NUMBER_KW):
                    # 語はあるのに検査数字が合わない: 打ち間違いの可能性があるので、消さずに 低 で残す
                    hits.append(
                        Hit(
                            "my_number",
                            Confidence.LOW,
                            m.group(0),
                            m.start(),
                            m.end(),
                            "12桁・個人番号の語あり・検査数字が合わない（打ち間違いの可能性）",
                        )
                    )
                continue
            if ctx(m.start(), m.end(), MY_NUMBER_KW) or category == "my_number":
                conf, rule = Confidence.HIGH, "12桁・検査数字一致・個人番号の語"
            elif ctx(m.start(), m.end(), LICENSE_KW):
                continue
            elif digits.startswith(NON_PERSONAL_PHONE_PREFIXES):
                # 語の無い「0800 1234 5678」はフリーダイヤルの書き方にも見える。拾わないことはせず、低 のまま理由を添える
                conf, rule = (
                    Confidence.LOW,
                    "12桁・検査数字一致（手がかり語なし。フリーダイヤル等の番号の形にも見える）",
                )
            else:
                conf, rule = Confidence.LOW, "12桁・検査数字一致（手がかり語なし）"
            hits.append(Hit("my_number", conf, m.group(0), m.start(), m.end(), rule))
        for m in RE_CARD.finditer(text):
            raw = m.group(0)
            digits = re.sub(r"[^0-9]", "", raw)
            if not (13 <= len(digits) <= 19) or len(set(digits)) == 1:
                continue
            if not luhn_is_valid(digits):
                if ctx(m.start(), m.end(), CARD_NUMBER_KW):
                    # 語はあるのに Luhn 検査が合わない: 打ち間違いの可能性があるので、消さずに 低 で残す
                    hits.append(
                        Hit(
                            "credit_card",
                            Confidence.LOW,
                            raw,
                            m.start(),
                            m.end(),
                            "13〜19桁・カード番号の語あり・Luhn 検査が合わない（打ち間違いの可能性）",
                        )
                    )
                continue
            if not card_prefix_is_plausible(digits):
                continue
            grouped = bool(re.fullmatch(r"[0-9]{4}([ \-])[0-9]{4}\1[0-9]{4}\1[0-9]{1,7}", raw))
            rule = "Luhn一致・ブランド番号体系一致"
            model = model_word(m.start())
            if ctx(m.start(), m.end(), CARD_KW) or category == "credit_card":
                conf = Confidence.HIGH
            elif ctx(m.start(), m.end(), ORDER_KW) or model:
                conf = Confidence.LOW  # 注文番号・品番などの偶然の一致（4桁ずつ区切ってあっても）
                if model:
                    rule += f"（前に「{model}」の語があり、型番などの番号とみなした）"
            elif grouped:
                conf = Confidence.HIGH  # 4桁ずつの区切りは注文番号などではまず見ない書き方
            else:
                conf = Confidence.MEDIUM
            hits.append(Hit("credit_card", conf, raw, m.start(), m.end(), rule))
        for m in RE_MOBILE.finditer(text):
            separated = not m.group(0).isdigit()
            rule = "携帯電話番号の形"
            if separated or ctx(m.start(), m.end(), PHONE_KW) or category == "phone":
                conf = Confidence.MEDIUM
                model = model_word(m.start())
                if model and category != "phone":
                    conf = Confidence.LOW
                    rule += f"（前に「{model}」の語があり、型番などの番号とみなした）"
            elif ctx(m.start(), m.end(), ORDER_KW):
                continue
            else:
                conf = Confidence.LOW  # 区切りの無い11桁は製造番号などと区別できない
            hits.append(Hit("phone", conf, m.group(0), m.start(), m.end(), rule))
        for m in RE_MOBILE_INTL.finditer(text):
            hits.append(Hit("phone", Confidence.MEDIUM, m.group(0), m.start(), m.end(), "携帯電話番号（+81）"))
        for m in RE_LANDLINE_INTL.finditer(text):
            # 国番号 81 と、国内の頭の0（「+81(0)3-…」の「(0)」）を除いた残りが9桁
            national = re.sub(r"^0", "", re.sub(r"[^0-9]", "", m.group(0))[2:])
            if len(national) != 9 or ("0" + national).startswith(NON_PERSONAL_PHONE_PREFIXES):
                continue
            rule = "固定電話番号・+81 の形"
            company, personal = _landline_context(context_text, m.start() + offset, m.end() + offset)
            if company and not personal:
                conf = Confidence.LOW  # 会社の代表番号（英文のレターヘッド等）
                rule += f"（近くに「{company}」の語があり、会社の番号とみなした）"
            else:
                conf = Confidence.MEDIUM  # +81 で書く数字の並びは電話のほかにまず無い
                if personal:
                    rule += f"（近くに「{personal}」の語）"
            hits.append(Hit("phone", conf, m.group(0), m.start(), m.end(), rule))
        for m in RE_LANDLINE.finditer(text):
            digits = re.sub(r"[^0-9]", "", m.group(0))
            if len(digits) != 10 or digits.startswith(NON_PERSONAL_PHONE_PREFIXES):
                continue
            company, personal = _landline_context(context_text, m.start() + offset, m.end() + offset)
            rule = "固定電話番号の形"
            if company and not personal:
                conf = Confidence.LOW  # 会社の代表番号（レターヘッド等）
                rule += f"（近くに「{company}」の語があり、会社の番号とみなした）"
            elif (model := model_word(m.start())) and category != "phone":
                conf = Confidence.LOW
                rule += f"（前に「{model}」の語があり、型番などの番号とみなした）"
            elif ctx(m.start(), m.end(), PHONE_KW) or category == "phone":
                conf = Confidence.MEDIUM
                if personal:
                    rule += f"（近くに「{personal}」の語）"
            else:
                conf = Confidence.LOW
            hits.append(Hit("phone", conf, m.group(0), m.start(), m.end(), rule))
        for m in RE_LANDLINE_SPACE.finditer(text):
            if re.sub(r"[^0-9]", "", m.group(0)).startswith(NON_PERSONAL_PHONE_PREFIXES):
                continue
            if (ctx(m.start(), m.end(), PHONE_KW) or category == "phone") and not _context_has(
                context_text, m.start() + offset, m.end() + offset, COMPANY_KW, width=30
            ):
                hits.append(_phone_unless_model(m, "電話の語＋空白区切りの番号", model_word, category))
        for m in RE_PHONE_BARE.finditer(text):
            if ctx(m.start(), m.end(), PHONE_KW) or category == "phone":
                if m.group(0).startswith(NON_PERSONAL_PHONE_PREFIXES):
                    continue
                hits.append(_phone_unless_model(m, "電話の語＋区切りなし番号", model_word, category))
        for m in RE_POSTAL_MARK.finditer(text):
            hits.append(Hit("postal_code", Confidence.MEDIUM, m.group(0), m.start(), m.end(), "〒＋7桁"))
        for m in RE_POSTAL_LABEL.finditer(text):
            hits.append(Hit("postal_code", Confidence.MEDIUM, m.group(1), m.start(1), m.end(1), "郵便番号の語＋7桁"))
        for m in RE_POSTAL_BEFORE_PREF.finditer(text):
            if ctx(m.start(), m.end(), ORDER_KW):
                continue
            hits.append(Hit("postal_code", Confidence.MEDIUM, m.group(0), m.start(), m.end(), "7桁＋都道府県"))
        for m in RE_DATE.finditer(text):
            if ctx(m.start(), m.end(), BIRTH_KW) or category == "birthdate":
                hits.append(Hit("birthdate", Confidence.HIGH, m.group(0), m.start(), m.end(), "生年月日の語＋日付"))
            elif RE_DATE_ERA.fullmatch(m.group(0)) and re.match(r"(昭和|平成|大正|[STH])", m.group(0)):
                hits.append(
                    Hit("birthdate", Confidence.LOW, m.group(0), m.start(), m.end(), "和暦の日付（生年月日の可能性）")
                )
        for m in RE_BANK.finditer(text):
            if MONEY_AFTER.match(text[m.end(1) : m.end(1) + 3]) or MONEY_BEFORE.search(text[m.start() : m.start(1)]):
                continue  # 「口座残高 1234567円」など金額
            hits.append(Hit("bank_account", Confidence.HIGH, m.group(1), m.start(1), m.end(1), "口座の語＋7桁"))
        for m in RE_BANK_FULL.finditer(text):
            if MONEY_AFTER.match(text[m.end(1) : m.end(1) + 3]) or MONEY_BEFORE.search(text[m.start() : m.start(1)]):
                continue
            hits.append(
                Hit(
                    "bank_account",
                    Confidence.HIGH,
                    m.group(1),
                    m.start(1),
                    m.end(1),
                    "口座の語＋金融機関コード-支店番号-口座番号",
                )
            )
        for m in RE_YUCHO.finditer(text):
            hits.append(Hit("bank_account", Confidence.HIGH, m.group(1), m.start(1), m.end(1), "ゆうちょの記号＋番号"))
        for m in RE_PENSION.finditer(text):
            hits.append(Hit("pension", Confidence.HIGH, m.group(1), m.start(1), m.end(1), "年金番号の語＋10桁"))
        for m in RE_PASSPORT.finditer(text):
            hits.append(Hit("passport", Confidence.HIGH, m.group(1), m.start(1), m.end(1), "旅券の語＋番号"))
        for m in RE_RESIDENCE_CARD.finditer(text):
            hits.append(
                Hit("residence_card", Confidence.HIGH, m.group(1), m.start(1), m.end(1), "在留カードの語＋番号")
            )
        for m in RE_RESIDENT_CODE.finditer(text):
            hits.append(
                Hit("resident_code", Confidence.HIGH, m.group(1), m.start(1), m.end(1), "住民票コードの語＋11桁")
            )
        employment_spans: list[tuple[int, int]] = []
        for m in RE_EMPLOYMENT.finditer(text):
            employment_spans.append((m.start(1), m.end(1)))
            hits.append(
                Hit(
                    "employment_insurance",
                    Confidence.HIGH,
                    m.group(1),
                    m.start(1),
                    m.end(1),
                    "雇用保険の番号の語＋11桁",
                )
            )
        for m in RE_INSURANCE.finditer(text):
            if not any(c.isdigit() for c in m.group(1)):
                continue
            if "雇用保険" in context_text[max(0, m.start() + offset - 20) : m.start(1) + offset]:
                # 「雇用保険被保険者番号」は保険証の番号ではない。4桁-6桁-1桁の形なら上で拾っている。形が違っても
                # 落とさず、雇用保険の番号として 中 で残す
                if not any(s < m.end(1) and m.start(1) < e for s, e in employment_spans):
                    hits.append(
                        Hit(
                            "employment_insurance",
                            Confidence.MEDIUM,
                            m.group(1),
                            m.start(1),
                            m.end(1),
                            "雇用保険の番号の語＋番号（4桁-6桁-1桁の形ではない）",
                        )
                    )
                continue
            hits.append(
                Hit("health_insurance", Confidence.MEDIUM, m.group(1), m.start(1), m.end(1), "保険証の語＋番号")
            )
        for m in RE_MEMBER_ID.finditer(text):
            hits.append(
                Hit("member_id", Confidence.LOW, m.group(1), m.start(1), m.end(1), "会員・社員などの番号の語＋番号")
            )

    # 住所は漢数字だけの番地（六丁目十番一号）もあるので、算用数字の有無に関係なく調べる
    if has_digit or any(c in text for c in "丁番号"):
        for m in RE_ADDRESS.finditer(text):
            hits.append(Hit("address", Confidence.MEDIUM, m.group(0), m.start(), m.end(), "都道府県＋市区町村＋番地"))
        for m in RE_ADDRESS_NO_PREF.finditer(text):
            hits.append(Hit("address", Confidence.LOW, m.group(0), m.start(), m.end(), "市区＋町名＋番地"))

    if "@" in text:
        for m in RE_EMAIL.finditer(text):
            conf = Confidence.LOW if ROLE_EMAIL.match(m.group(0)) else Confidence.MEDIUM
            hits.append(Hit("email", conf, m.group(0), m.start(), m.end(), "メールアドレスの形"))

    for m in RE_NAME_LABEL.finditer(text):
        hits.append(Hit("name", Confidence.MEDIUM, m.group(1), m.start(1), m.end(1), "氏名の見出し語＋名前"))
    for m in RE_NAME_LABEL_TIGHT.finditer(text):
        hits.append(
            Hit("name", Confidence.MEDIUM, m.group(1), m.start(1), m.end(1), "氏名の見出し語＋よくある姓の名前")
        )
    for m in iter_name_label_en(text):
        hits.append(Hit("name", Confidence.MEDIUM, m.group(1), m.start(1), m.end(1), NAME_LABEL_EN_RULE))
    for m in iter_name_honorific(text):
        conf = Confidence.MEDIUM if len(m.group(0)) >= 4 else Confidence.LOW
        hits.append(Hit("name", conf, m.group(0), m.start(), m.end(), "よくある姓＋敬称"))
    # 「様」「殿」が無ければ当たりようが無い（全位置を調べる前に飛ばす）
    if "様" in text or "殿" in text:
        for m in RE_NAME_HONORIFIC_ANY.finditer(text):
            if not HONORIFIC_STOP.search(m.group(1)):
                hits.append(Hit("name", Confidence.LOW, m.group(0), m.start(), m.end(), "漢字の名前＋様・殿"))
    for m in iter_name_spaced(text):
        hits.append(Hit("name", Confidence.LOW, m.group(0), m.start(), m.end(), "よくある姓＋空白＋名"))
    for m in RE_SENSITIVE.finditer(text):
        hits.append(Hit("sensitive", Confidence.MEDIUM, m.group(0), m.start(), m.end(), "要配慮の見出し語＋記載"))

    hits = _dedupe(hits)
    _classify_addresses(hits, context_text, offset)
    return hits


# ---- Rust 拡張（pii_rs_detect）。本文の検出の中心を Rust に置き換える。無ければ上の Python 版で動く ----
# 環境変数 PII_CHECKER_NO_RUST が空でなければ、拡張があっても使わない（拡張なしの動作の確認・不具合の切り分け用）
_CONFIDENCE_NUM = {Confidence.LOW: 1, Confidence.MEDIUM: 2, Confidence.HIGH: 3}
_CONFIDENCE_BY_NUM = {1: Confidence.LOW, 2: Confidence.MEDIUM, 3: Confidence.HIGH}


def _xor_ranges(a: list[tuple[int, int]], b: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """2 つの範囲の列（それぞれ重ならない [開始, 終了]）の、片方にだけある範囲（対称差）。"""
    parity: dict[int, int] = {}
    for lo, hi in a + b:
        parity[lo] = parity.get(lo, 0) ^ 1
        parity[hi + 1] = parity.get(hi + 1, 0) ^ 1
    out: list[tuple[int, int]] = []
    start = -1
    for point in sorted(p for p, v in parity.items() if v):
        if start < 0:
            start = point
        else:
            out.append((start, point - 1))
            start = -1
    return out


def _rust_guard_ranges(ext) -> list[tuple[int, int]]:
    """Python の re と Rust の regex で「語の文字（\\w・\\b の元）」「空白（\\s）」の判定が食い違う文字の範囲。

    どちらも Unicode の表から決まるので、表の版が違う（Python の版と拡張の版のずれ）と食い違う。片方向だけでなく
    両方向（Python だけが語の文字とみなす ² ³ など・Rust だけがみなす結合文字など）を求める。この文字を含む本文は
    Rust を使わず Python の経路で検出する。
    """
    everything = "".join(map(chr, range(0x110000)))
    out: list[tuple[int, int]] = []
    for kind, py_pattern in (("word", r"\w+"), ("space", r"\s+")):
        py_ranges = [(m.start(), m.end() - 1) for m in re.finditer(py_pattern, everything)]
        out += _xor_ranges(py_ranges, [tuple(r) for r in ext.class_ranges(kind)])
    # 2 種の範囲を 1 つの列にまとめる（重なり・隣り合いはつなぐ）
    merged: list[tuple[int, int]] = []
    for lo, hi in sorted(out):
        if merged and lo <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
        else:
            merged.append((lo, hi))
    return merged


def _guard_key(ext) -> list[str]:
    """食い違う範囲の計算結果を使い回してよいかの鍵。Python の Unicode データの版と、拡張の Unicode の表（regex-syntax）の版。"""
    import unicodedata

    return [unicodedata.unidata_version, ext.unicode_key()]


def _guard_ranges_for(ext) -> list[tuple[int, int]]:
    """食い違う範囲。ビルド時に求めて同梱した表(_rust_guard.py)の鍵が今の環境と一致すればそれを使い、
    無い・一致しないときは、その場で求める（約 0.15 秒）。"""
    try:
        from . import _rust_guard

        if list(_rust_guard.KEY) == _guard_key(ext):
            return [tuple(r) for r in _rust_guard.RANGES]
    except ImportError:
        pass
    except Exception as exc:  # noqa: BLE001 - 表が途中で切れた・項目が無いなど。その場で求め直せば正しい
        _record_engine_event(f"同梱の範囲の表（_rust_guard.py）が読めないため、その場で求め直した: {exc!r}")
    return _rust_guard_ranges(ext)


def _load_rust():
    """Rust 拡張を読み込んで、使える状態にして返す。使えなければ None（Python 版で動く）。"""
    import os

    global _RUST_NOTE
    if os.environ.get("PII_CHECKER_NO_RUST"):
        _RUST_NOTE = "環境変数 PII_CHECKER_NO_RUST により使っていない"
        return None
    try:
        import pii_rs_detect as ext
    except ModuleNotFoundError:
        _RUST_NOTE = "拡張が入っていない"
        return None
    except ImportError as exc:  # 入っているのに読めない（DLL の読み込みの失敗など）
        _RUST_NOTE = f"拡張を読み込めない（{exc!r}）"
        _record_engine_event(f"Rust 拡張を読み込めないため、Python の経路で検出する: {exc!r}")
        return None
    try:
        ext.set_mismatch_ranges(_guard_ranges_for(ext))
    except Exception as exc:  # noqa: BLE001 - 拡張が壊れていても、検出は Python 版で続ける
        _RUST_NOTE = f"拡張の読み込みに失敗した（{exc!r}）"
        _record_engine_event(f"Rust 拡張を使えないため、Python の経路で検出する: {exc!r}")
        return None
    return ext


def engine_log_path() -> Path:
    """検出エンジンの出来事（Rust 拡張を使えなくなった理由など）を追記するファイル。検査の記録と同じフォルダ。"""
    import os

    return Path(os.environ.get("LOCALAPPDATA") or str(Path.home())) / "PiiChecker" / "engine.log"


def _record_engine_event(message: str) -> None:
    """検出エンジンの出来事を logging と engine.log に残す。

    画面の版や作業用プロセス（spawn の子）には標準エラーが無く、warnings や logging の既定の出力は捨てられる。
    検査の途中で Rust から Python に切り替わると結果は同じまま遅くなるだけなので、後から理由を追えるようファイルに書く。
    書けなくても検査は止めない。
    """
    import datetime
    import os

    _log.warning("%s", message)
    try:
        path = engine_log_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        stamp = datetime.datetime.now().isoformat(timespec="seconds")
        with open(path, "a", encoding="utf-8") as f:
            f.write(f"{stamp} pid={os.getpid()} {message}\n")
    except OSError:
        pass


# Rust 拡張を使っていないときの理由（使っていれば空）。--version などで利用者に見せる
_RUST_NOTE = ""
_log = logging.getLogger(__name__)
_RUST = _load_rust()


def rust_enabled() -> bool:
    """本文の検出に Rust 拡張を使っているか。"""
    return _RUST is not None


def rust_status() -> str:
    """検出エンジンの説明（利用者向け）。Rust を使っていないときは理由を添える。"""
    if _RUST is not None:
        return "Rust 拡張"
    return f"Python（Rust 拡張なし: {_RUST_NOTE}）" if _RUST_NOTE else "Python（Rust 拡張なし）"


def _disable_rust(error: BaseException) -> None:
    """拡張が想定外の失敗をした（panic など）ので、以後は使わず Python 版で検出する。

    結果は Python 版で同じものが出るので検査は続く。遅くなった理由を後から追えるよう、ログ（logging）にも残す。
    画面の版や作業用プロセスでは標準エラーが無いことがあるので、warnings だけには頼らない。
    """
    global _RUST, _RUST_NOTE
    _RUST = None
    _RUST_NOTE = f"検査の途中で拡張が失敗した（{error!r}）"
    _record_engine_event(f"Rust 拡張が失敗したため、以後は Python の経路で検出する: {error!r}")
    import warnings

    warnings.warn(f"Rust 拡張が失敗したため、以後は Python の経路で検出します: {error!r}", RuntimeWarning, stacklevel=3)


def _detect_rust(text: str, header: str | None = None) -> list[Hit] | None:
    """detect の Rust 版。Python 版と同じ結果を返す。この本文を Rust で扱えないとき（語の文字の判定が
    Python と食い違う文字を含む・サロゲートを含む・拡張が失敗した）は None を返し、呼び出し側が Python 版で検出する。"""
    category = header_category(header)
    hdr = None
    hv = None
    if category:
        hv = _header_value_hit(category, text)
        if hv:
            hdr = (hv.pii_type, _CONFIDENCE_NUM[hv.confidence], hv.value, hv.rule)
    if not text or len(text) < 3:
        return [hv] if hv else []
    prefix = _header_prefix(header)
    try:
        rows = _RUST.detect_body(text, prefix, category, hdr)
    except UnicodeEncodeError:
        return (
            None  # 単独のサロゲート（壊れた文字）を含む本文は Rust の文字列にできない。この本文だけ Python 版で検出する
        )
    except (KeyboardInterrupt, SystemExit, GeneratorExit):
        raise
    except BaseException as exc:  # noqa: BLE001 - pyo3 の PanicException は BaseException 由来
        _disable_rust(exc)
        return None
    if rows is None:
        return None
    return [Hit(t, _CONFIDENCE_BY_NUM[c], v, s, e, rule, needs) for (t, c, v, s, e, rule, needs) in rows]


# 短い本文の検出結果の覚え書き（(本文, 見出し) → 検出のタプル）。表では同じ短い値（性別・続柄・用途・年・区分など）が
# 行ごとに繰り返し来るので、正規表現を通し直さずに返す。値ごとに異なる列でも溢れたら空にするだけなので、メモリは上限で止まる
# （約 17MB。異なる値が続く列では空にし直すたびに覚え直すので効きは薄れるが、結果は変わらない）。
# 覚えるのは Hit のフィールドを順に並べたタプル（Hit にフィールドを足したら、ここで写す並びも足すこと。試験が数を確かめる）
_SHORT_CACHE_LEN = 24
_SHORT_CACHE_LIMIT = 32768
_short_cache: dict[tuple[str, str | None], tuple[tuple, ...]] = {}


def detect(text: str, header: str | None = None) -> list[Hit]:
    """文字列から個人情報らしきものを探す。header は表の列見出し（無ければ None）。

    text は呼び出し側で normalize 済みであること（位置がずれないように）。
    Rust 拡張があればそれで検出する（結果は Python 版と同じ）。無いとき・Rust で扱えない本文のときは Python 版。
    短い本文は結果を覚えておき、同じ本文・見出しには覚えた結果を新しい Hit にして返す（呼び出し側が Hit を書き換えるため）。
    """
    if len(text) > _SHORT_CACHE_LEN:
        return _detect_uncached(text, header)
    key = (text, header)
    got = _short_cache.get(key)
    if got is None:
        hits = _detect_uncached(text, header)
        if len(_short_cache) >= _SHORT_CACHE_LIMIT:
            _short_cache.clear()
        _short_cache[key] = tuple(
            (h.pii_type, h.confidence, h.value, h.start, h.end, h.rule, h.needs_person) for h in hits
        )
        return hits
    return [Hit(*t) for t in got]


def _detect_uncached(text: str, header: str | None) -> list[Hit]:
    """detect の本体（覚え書きを通さない）。

    異体字を寄せた本文（fold_variants）で探し、値は元の本文の同じ位置の字に戻す（「山﨑 太郎様」は「山崎 太郎様」ではなく元の字で返す）。
    異体字セレクタは落として探し（strip_selectors）、位置と値を元の本文へ写し戻す（値は字の後ろのセレクタも含めて返す）。
    見えない書式の字（ゼロ幅の空白など）は区切りにも使われ、落とすと「メール＋ZWSP＋tel:」「住所＋ZWSP＋電話」
    「山田様＋ZWSP＋鈴木様」がつながって拾えない・1件になるので、その字の近くは元の本文でも探し（_format_window_hits）、
    つながった検出の範囲に元の本文の検出が2件以上あるか種類が違えば元の本文の検出を採り、ほかは重ならないものを足す。
    """
    stripped, marks = strip_selectors(text)
    if marks is None:
        return _detect_plain(text, header)
    hits = _detect_plain(stripped, None if header is None else strip_selectors(header)[0])
    for h in hits:
        _map_back(h, text, stripped, marks)
    if not _RE_FORMAT.search(text, 1):  # 先頭の1字（ファイルの頭の BOM など）は区切りではない
        return hits
    orig = sorted(_format_window_hits(text, header), key=lambda h: (h.start, h.end))
    if not orig:
        return hits
    starts = [h.start for h in orig]
    reach = list(accumulate((h.end for h in orig), max))  # i 番目までの検出の終わりの最大

    def overlapping(s: int, e: int) -> list[Hit]:
        """元の本文の検出のうち [s, e) と重なるもの。"""
        found = []
        j = bisect_left(starts, e) - 1  # e より前に始まる検出のうち最後のもの
        while j >= 0 and reach[j] > s:  # reach[j] <= s なら orig[:j+1] はどれも s までに終わる
            if orig[j].end > s:
                found.append(orig[j])
            j -= 1
        return found

    kept = []
    for h in hits:
        inside = overlapping(h.start, h.end) if _RE_FORMAT.search(text, h.start, h.end) else []
        if len(inside) >= 2 or any(o.pii_type != h.pii_type for o in inside):
            continue  # 見えない字の区切りをまたいでつながった検出。元の本文の検出を採る
        kept.append(h)
    spans = sorted((h.start, h.end) for h in kept)
    k_starts = [s for s, _ in spans]
    k_reach = list(accumulate((e for _, e in spans), max))
    extra = []
    for o in orig:
        i = bisect_left(k_starts, o.end) - 1  # o の終わりより前に始まる検出のうち最後のもの
        if i < 0 or k_reach[i] <= o.start:
            extra.append(o)
    if not extra and len(kept) == len(hits):
        return hits
    return sorted(kept + extra, key=lambda h: (h.start, h.end))


def _format_window_hits(text: str, header: str | None) -> list[Hit]:
    """見えない書式の字（先頭の1字を除く）を含む行を、元の本文のまま探した検出（位置は text の中）。

    長い行は字の前後 _FORMAT_WINDOW 字に絞る（130万字の本文に1字あるだけで全体を2回探すと2〜4倍遅かった）。
    絞った窓の端に触れる検出は、窓で切れた値かもしれないので捨てる（行の頭と終わり・本文の端は切れていない）。
    見出しは窓が本文の全体のときだけ渡す（見出しの規則は本文の全体を1つの値とみるため）。
    窓の中の字でも窓の終わりを伸ばし（伸ばさないと、その字の後ろの値が窓の端で切れて捨てられ、つながった検出が残った）、
    間が _FORMAT_WINDOW 字以内の窓は合わせる（行ごとに字のある本文で、2万行を1行ずつ探すと全体を2回探すより遅かった）。
    窓の合計が本文の半分を超えたら、本文の全体を1回探す。
    """
    n = len(text)
    windows: list[list[int]] = []
    for m in _RE_FORMAT.finditer(text, 1):
        p = m.start()
        s = text.rfind("\n", max(0, p - _FORMAT_WINDOW), p) + 1 or max(0, p - _FORMAT_WINDOW)
        e = text.find("\n", p, p + _FORMAT_WINDOW + 1)
        if e < 0:
            e = min(n, p + _FORMAT_WINDOW + 1)
        if windows and s <= windows[-1][1] + _FORMAT_WINDOW:
            windows[-1][1] = max(windows[-1][1], e)
        else:
            windows.append([s, e])
    if sum(e - s for s, e in windows) * 2 > n:
        windows = [[0, n]]
    found = []
    for s, e in windows:
        whole = s == 0 and e == n
        cut_head = s > 0 and text[s - 1] != "\n"
        cut_tail = e < n and text[e] != "\n"
        for h in _detect_plain(text[s:e], header if whole else None):
            if (cut_head and h.start == 0) or (cut_tail and h.end == e - s):
                continue
            h.start += s
            h.end += s
            found.append(h)
    return found


def _kanji_number_hits(text: str) -> list[Hit]:
    """漢数字で1字ずつ書いた電話番号（電話の語が近くにあるもの）と郵便番号（〒・郵便番号の語の後）を拾う。

    桁の数と頭の番号は半角の数字の電話と同じに見る（固定は10桁・携帯は 050/070/080/090 の11桁・2桁目が 0 でない・
    フリーダイヤルの類は外す）。末尾の4桁が「〇〇〇〇」のもの・郵便番号の頭3桁が「〇〇〇」のものは書式の見本として外す。
    """
    hits = []
    if "〇" in text:
        for m in RE_KANJI_PHONE.finditer(text):
            if m.start() and (text[m.start() - 1] in _KANJI_DIGITS or re.match(H, text[m.start() - 1])):
                continue  # 長い漢数字の並びの途中
            digits = re.sub(r"[^0-9]", "", m.group(0).translate(_KANJI_TO_DIGIT))
            mobile = len(digits) == 11 and digits[:3] in ("050", "070", "080", "090")
            if not (len(digits) == 10 or mobile) or digits[1] == "0" or digits[-4:] == "0000":
                continue
            if digits.startswith(NON_PERSONAL_PHONE_PREFIXES) or not _context_has(text, m.start(), m.end(), PHONE_KW):
                continue
            rule = "電話の語＋漢数字の電話番号"
            hit = Hit("phone", Confidence.MEDIUM, m.group(0), m.start(), m.end(), rule)
            if not mobile:
                company, personal = _landline_context(text, m.start(), m.end())
                if company and not personal:
                    hit.confidence = Confidence.LOW  # 会社の代表番号（レターヘッド等）
                    hit.rule += f"（近くに「{company}」の語があり、会社の番号とみなした）"
                elif not personal:
                    # 算用数字の固定電話と同じく、同じファイルに人の手がかりが無ければ 低 に落とす（_classify_addresses）
                    hit.needs_person = True
            hits.append(hit)
    if "〒" in text:
        for m in RE_KANJI_POSTAL_MARK.finditer(text):
            if not m.group(1).startswith("〇〇〇"):
                hits.append(Hit("postal_code", Confidence.MEDIUM, m.group(0), m.start(), m.end(), "〒＋漢数字の7桁"))
    if "郵便番号" in text:
        for m in RE_KANJI_POSTAL_LABEL.finditer(text):
            if not m.group(1).startswith("〇〇〇"):
                hits.append(
                    Hit("postal_code", Confidence.MEDIUM, m.group(1), m.start(1), m.end(1), "郵便番号の語＋漢数字の7桁")
                )
    return hits


def _postal_spaced_hits(text: str) -> list[Hit]:
    """「〒」・「郵便番号」の語の後の郵便番号で、空白を入れたもの（「〒100 - 0001」「〒100 0001」「〒  100-0001」
    「郵便番号 100 0001」）を拾う。

    算用数字と漢数字の両方を見る。区切りに空白が無く「〒」の後の空白が1つまでの形・区切りに空白の無い「郵便番号」の語の形
    （既存の式が拾う）は外す。漢数字の頭3桁が「〇〇〇」のものは、空白の無い形と同じく書式の見本として外す。
    値は既存の式に合わせ、「〒」の形は「〒」から、「郵便番号」の語の形は7桁の部分だけにする。
    """
    hits = []
    if "〒" in text:
        for pattern, rule in (
            (RE_POSTAL_MARK_SPACED, "〒＋7桁（空白つき）"),
            (RE_KANJI_POSTAL_MARK_SPACED, "〒＋漢数字の7桁（空白つき）"),
        ):
            for m in pattern.finditer(text):
                if m.group(1).startswith("〇〇〇"):
                    continue
                # 区切りに空白が無く「〒」の後の空白が1つまでの形（「〒100-0001」「〒 100-0001」）は既存の式が拾う
                if m.start(1) - m.start() <= 2 and not _RE_POSTAL_SP.search(m.group(1)):
                    continue
                hits.append(Hit("postal_code", Confidence.MEDIUM, m.group(0), m.start(), m.end(), rule))
    if "郵便番号" in text:
        for pattern, rule in (
            (RE_POSTAL_LABEL_SPACED, "郵便番号の語＋7桁（空白つき）"),
            (RE_KANJI_POSTAL_LABEL_SPACED, "郵便番号の語＋漢数字の7桁（空白つき）"),
        ):
            for m in pattern.finditer(text):
                # 区切りに空白の無い形（「郵便番号 100-0001」）は既存の式が拾う
                if m.group(1).startswith("〇〇〇") or not _RE_POSTAL_SP.search(m.group(1)):
                    continue
                hits.append(Hit("postal_code", Confidence.MEDIUM, m.group(1), m.start(1), m.end(1), rule))
    return hits


def _detect_plain(text: str, header: str | None) -> list[Hit]:
    """1つの本文の検出（異体字は寄せて探し、値を元の字に戻す）。セレクタ・見えない字の扱いは _detect_uncached が受け持つ。"""
    original = text
    text = fold_variants(text)
    if header is not None:
        header = fold_variants(header)
    hits = _detect_rust(text, header) if _RUST is not None else None
    if hits is None:
        hits = _detect_py(text, header)
    if _RE_AT_WORD_HINT.search(text):
        at_hits = _email_at_word_hits(text)
        if at_hits:  # 列見出しが「メール」の値と重なれば1件にまとめる
            hits = _dedupe(hits + at_hits)
    if _RE_EMAIL_KUTEN_HINT.search(text):
        kuten_hits = _email_kuten_hits(text)
        if kuten_hits:
            # 「taro@example.co。jp」で RE_EMAIL が拾った頭の「taro@example.co」は、句点の形の検出の中に収まるので外す
            # （「taro@example.co.jp。TEL」のような文の区切りの後の語は _email_kuten_trim が外すので、正しい値は残る）
            hits = [
                h
                for h in hits
                if not (h.pii_type == "email" and any(k.start <= h.start and h.end <= k.end for k in kuten_hits))
            ]
            hits = _dedupe(hits + kuten_hits)
    if "記号" in text:
        # 口座・電話など別の種類の検出と重なる値は、その種類の値とみなして足さない（同じ値を二重に数えない）
        split_hits = _insurance_split_hits(text)
        if split_hits:
            others = sorted((h.start, h.end) for h in hits if h.pii_type != "health_insurance")
            starts = [s for s, _ in others]
            max_end = list(accumulate((e for _, e in others), max))
            split_hits = [s for s in split_hits if not ((i := bisect_left(starts, s.end)) and max_end[i - 1] > s.start)]
        if split_hits:
            hits = _dedupe(hits + split_hits)
    if "様" in text or "殿" in text:
        # カタカナの宛名は Rust 版の式に無いので、両方の経路の後で足す（空白つきの住所が氏名との重なりを見るので先に）
        kana_hits = _kana_name_hits(text) + _hira_name_hits(text) + _spaced_honorific_hits(text)
        if kana_hits:
            hits = _dedupe(hits + kana_hits)
    if "さま" in text:
        # ひらがなの敬称「さま」も Rust 版の式に無いので、両方の経路の後で足す
        sama_hits = _sama_hits(text)
        if sama_hits:
            hits = _dedupe(hits + sama_hits)
    if "先生" in text:
        # 敬称「先生」も Rust 版の式に無いので、両方の経路の後で足す
        sensei_hits = _sensei_hits(text)
        if sensei_hits:
            hits = _dedupe(hits + sensei_hits)
    if "様" in text or "殿" in text or "さま" in text or "先生" in text:
        # 敬称の前の空白が重なる宛名も Rust 版の式に無いので、両方の経路の後で足す
        multi_hits = _multi_space_honorific_hits(text)
        if multi_hits:
            hits = _dedupe(hits + multi_hits)
    # ローマ字の氏名と、見出し語に括弧の注記が付く氏名も Rust 版の式に無いので、両方の経路の後で足す
    label_hits = _romaji_label_hits(text) + _label_note_hits(text)
    if label_hits:
        hits = _dedupe(hits + label_hits)
    # 漢数字の電話・郵便番号も Rust 版の式に無いので、両方の経路の後で足す
    kanji_hits = _kanji_number_hits(text)
    if kanji_hits:
        hits = _dedupe(hits + kanji_hits)
    if "〒" in text or "郵便番号" in text:
        # 区切りや「〒」の後に空白を入れた郵便番号も Rust 版の式に無いので、両方の経路の後で足す
        postal_hits = _postal_spaced_hits(text)
        if postal_hits:
            hits = _dedupe(hits + postal_hits)
    hits = _address_spaced_hits(text, header, hits)
    if hits:
        hits = _drop_false_shapes(text, _drop_inside_hash(text, hits))
        _extend_address_tails(text, hits)
    if text is not original:
        for h in hits:
            if text[h.start : h.end] == h.value:
                h.value = original[h.start : h.end]
                continue
            # 位置と値が合わない検出（列見出しの値は空白を除いて位置 0 から返す）は、寄せた本文の中の値の位置で戻す。
            # 位置より後ろに無ければ寄せた値のまま（別の位置の同じ値を拾わない）
            i = text.find(h.value, h.start)
            if i >= 0:
                h.value = original[i : i + len(h.value)]
    return hits


def _extend_address_tails(text: str, hits: list[Hit]) -> None:
    """住所の値を、直後に続く番地（RE_ADDRESS_TAIL）の終わりまで伸ばす。

    誤った形を落とした後で伸ばす（「文字コード1番」を伸ばした値で番地ありと読まない）。
    値と位置の切り出しが合わない検出（列見出しの値）は伸ばさない。伸ばした先に別の種類の検出があれば
    その手前まで（「2番地03-1234-5678」は「2番地」まで・電話は別の1件）。
    """
    others = None
    for h in hits:
        if h.pii_type != "address" or text[h.start : h.end] != h.value:
            continue
        # 「…四番」で止まった値は、番町・番丁のすぐ後ろの番地まで伸ばしてから続きを見る
        m = RE_ADDRESS_BANCHO.match(text, h.end) if h.value.endswith("番") else None
        end = h.end if m is None else m.end()
        end = RE_ADDRESS_TAIL.match(text, end).end()
        if end == h.end:
            continue
        if others is None:
            others = sorted((o.start, o.end) for o in hits if o.pii_type != "address")
            o_starts = [s for s, _ in others]
            o_reach = list(accumulate((e for _, e in others), max))  # i 番目までの終わりの最大
        k = bisect_left(o_starts, h.end)  # 値の終わりから後ろで始まる別の種類の検出のうち最初のもの
        if k > 0 and o_reach[k - 1] > h.end:
            continue  # 値の終わりをまたぐ検出がある
        if k < len(others) and others[k][0] < end:
            end = others[k][0]  # その検出の手前まで（区切りの「-」は値に入れない）
            while end > h.end and text[end - 1] in _ADDR_SEP:
                end -= 1
            if end == h.end:
                continue
        h.end = end
        h.value = text[h.start : end]


def _orig_span(text: str, stripped_len: int, marks: list[int], start: int, end: int) -> tuple[int, int]:
    """見えない字を落とした本文の [start, end) を元の本文の範囲にする。

    終わりの字の後ろの異体字セレクタは含める（字の一部）。見えない書式の字は区切りかもしれないので含めない。
    """
    if start >= stripped_len:
        return len(text), len(text)
    o_start = _orig_pos(marks, start)
    if end <= start:
        return o_start, o_start
    o_end = _orig_pos(marks, min(end, stripped_len) - 1) + 1
    while o_end < len(text) and _RE_VS.match(text[o_end]):
        o_end += 1
    return o_start, o_end


def _map_back(h: Hit, text: str, stripped: str, marks: list[int]) -> None:
    """見えない字を落とした本文で見つけた検出の位置と値を、元の本文（text）へ写し戻す。"""
    n = len(stripped)
    if stripped[h.start : h.end] == h.value:
        h.start, h.end = _orig_span(text, n, marks, h.start, h.end)
        h.value = text[h.start : h.end]
        return
    # 位置と値が合わない検出（列見出しの値）は、位置はそのまま写し、値は位置より後ろの同じ並びから戻す
    i = stripped.find(h.value, h.start) if h.value else -1
    h.start, h.end = _orig_span(text, n, marks, h.start, h.end)
    if i >= 0:
        vs, ve = _orig_span(text, n, marks, i, i + len(h.value))
        h.value = text[vs:ve]


# カード番号の区切り方として普通の並び（4桁ずつ・最後だけ1〜7桁、Amex の 4-6-5、Diners の 4-6-4）
_CARD_GROUPS = re.compile(
    r"[0-9]{4}(?:[ \-][0-9]{4}){2}[ \-][0-9]{1,7}|[0-9]{4}(?:[ \-][0-9]{4}){3}[ \-][0-9]{1,3}"  # 19桁の 4-4-4-4-3 も
    r"|[0-9]{4}[ \-][0-9]{6}[ \-][0-9]{4,5}"
)
# 「様」「殿」で終わっても敬称ではない語（名前の終わりになりにくい字に限る。「健一様」「和正様」は落とさない）
_HONORIFIC_WORDS = (
    "仕様",
    "同様",
    "模様",
    "異様",
    "態様",
    "紋様",
    "有様",
    "両様",
    "別様",
    "各様",
    "神様",
    "王様",
    "逆様",  # 「上下逆さま」「天地逆さま」
    "宮殿",
    "神殿",
    "本殿",
    "拝殿",
    "社殿",
    "寝殿",
    "仏殿",
    "霊殿",
)
# 様式・様子・多様性・様態・殿堂（「様相」は「○○様相談」のように人の名前の後ろにも来るので入れない）
_HONORIFIC_NOT_AFTER = "式子性態堂"
# 敬称の直前がこの字なら、人の名前ではなく立場・相手先の語（「加盟店様」「事業者様」「協力会社様」「得意先様」）。
# どれも名前の終わりの字にならない（客向けの文で「加盟店さま」のように多い）。
# 組織・役の語（「従業員さま」「総務課様」「事務局様」「税務署様」「小学校様」「取締役殿」「東京都庁様」）も同じ。
# 「園」「合」「人」「部」「生」は名の終わりになる（美園・百合・直人・長谷部・弥生）ので入れない
_HONORIFIC_NOT_NAME_END = "店者社先員課局署校役庁"
# 「所」「室」「会」「部」は姓・名の終わりになる（田所・別所・小室・氷室・千会・長谷部）ので字では落とさず、
# 敬称の前がこの語で終わるときだけ落とす
_HONORIFIC_NOT_NAME_END_WORDS = (
    "事務所",
    "役所",
    "研究所",
    "営業所",
    "出張所",
    "支所",
    "診療所",
    "保健所",
    "製作所",
    "事業所",
    "裁判所",
    "作業所",
    "相談所",
    "取引所",
    "研修所",
    "工業所",
    "刑務所",
    "会議室",
    "教室",
    "研究室",
    "事務室",
    "応接室",
    "医務室",
    "控室",
    "職員室",
    "保健室",
    "社長室",
    "院長室",
    "理事会",
    "委員会",
    "取締役会",
    "役員会",
    "協会",
    "総会",
    "議会",
    "学会",
    "町内会",
    "自治会",
    "商工会",
    "後援会",
    "保護者会",
    "同窓会",
    "研究会",
    "連合会",
    "医師会",
    "説明会",
    "懇親会",
    "勉強会",
    "法人会",
    "総務部",
    "人事部",
    "営業部",
    "経理部",
    "事業部",
    "技術部",
    "開発部",
    "製造部",
    "企画部",
)
# 「様」で終わる語のうち、終わりの2文字だけでは名前と分けられないもの（「美歩様」は名前なので「歩様」では落とさない）
# 「多様」「三様」は「宇喜多様」「東海林健三様」と分けられないので四字熟語のまま持つ。「御馳走さま」は「さま」を「様」に直して比べる
_HONORIFIC_LONG_WORDS = (
    "交差歩様",  # 馬の歩き方（競馬の調教の寸評）
    "多種多様",
    "種々多様",
    "三者三様",
    "百人百様",
    "十人十様",
    "二者二様",
    "馳走様",
)
# 「よくある姓＋敬称」の値の末尾の敬称（RE_NAME_HONORIFIC の終わりと同じ並び）
_RE_HONORIFIC_TAIL = re.compile(r"(?:様|殿|さん|さま|先生|君|くん|ちゃん)\Z")
_RE_SPACE_RUN = re.compile(r"[ 　\t]+")  # 宛名の値の中の空白・タブ（除外の語と比べる前に詰める）
# 手がかり語の無い番号の形（数字ばかりの並びの中にあれば、数値のデータとみなして捨てる）
_BARE_NUMBER_RULES = frozenset(
    {
        "12桁・検査数字一致（手がかり語なし）",
        "12桁・検査数字一致（手がかり語なし。フリーダイヤル等の番号の形にも見える）",
        "Luhn一致・ブランド番号体系一致",
        "携帯電話番号の形",
        "固定電話番号の形",
    }
)
# 年月日（19xx・20xx の年＋月＋日）で始まる12桁。レースの ID・時刻つきのファイル名（202205020606・202610211234）
_RE_DATE_PREFIX_12 = re.compile(r"(?:19|20)[0-9]{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12][0-9]|3[01])[0-9]{4}")
_RE_DATE_NUMBERS = re.compile(r"[0-9]+|元")
_NUMERIC_CHARS = frozenset("0123456789.+-:/,")
_RE_NUMBER_CHUNK_SPLIT = re.compile(r"[\s,]+")
# 番号（電話・カード・マイナンバー）にならない長さ（20桁以上）の数字の連続が、空白と、英字の欄1つ（「A」「A1」の
# ASCII の英字1〜2字＋数字1つまで）だけをはさんで後ろ・前にあるもの（_beside_long_digit_run。前のほうは窓の終わり＝検出の直前で終わる形）
_RE_LONG_RUN_AFTER = re.compile(r"[ \t　]*(?:[A-Za-z]{1,2}[0-9]?[ \t　]+)?[0-9]{20}")
_RE_LONG_RUN_BEFORE = re.compile(r"[0-9]{20}[ \t　]*(?:[A-Za-z]{1,2}[0-9]?[ \t　]*)?\Z")
# 16進のダンプの行。od・hexdump の「0000030  36 32 34 4B …」（番地7〜8桁＋2桁の組が8つ以上）・
# od -Ax の「000030 36 32 34 4b …」（番地6桁＋2桁の組が12以上）と、
# xxd の「00000030: 3632 344b …」（番地8桁＋コロン＋4桁の組が4つ以上）・xxd -g1 の「00000030: 36 32 …」
# （2桁の組が8つ以上）。番地は16の倍数なので末尾が0
# （「2024 11 07 12 30 …」のような年と2桁の数の並びに当たらないよう、番地の桁と末尾を絞る。
# 6桁の番地は「202410 …」のような年月にも見えるので、組の数を1行の16に近い12以上にする）
_RE_DUMP_LINE = re.compile(
    r"[ \t]*(?:[0-9A-Fa-f]{6,7}0(?:[ \t]+[0-9A-Fa-f]{2}){8,}|[0-9A-Fa-f]{5}0(?:[ \t]+[0-9A-Fa-f]{2}){12,}"
    r"|[0-9A-Fa-f]{7}0:(?:(?:[ \t]+[0-9A-Fa-f]{4}){4,}|(?:[ \t]+[0-9A-Fa-f]{2}){8,}))(?![0-9A-Fa-f])"
)
# 途中の番地から出したダンプ（`hexdump -s 5`・`xxd -s 7` の「0000005  …」）の行。番地の末尾を問わない代わりに、
# 前か後ろの行も同じ形で番地がちょうど1行分（16進の 0x10・od の既定の8進の 020）ずれているときだけダンプとみなす
_RE_DUMP_LINE_ANY = re.compile(
    r"[ \t]*(?:(?P<a>[0-9A-Fa-f]{7,8})(?:[ \t]+[0-9A-Fa-f]{2}){8,}|(?P<b>[0-9A-Fa-f]{6})(?:[ \t]+[0-9A-Fa-f]{2}){12,}"
    r"|(?P<c>[0-9A-Fa-f]{8}):(?:(?:[ \t]+[0-9A-Fa-f]{4}){4,}|(?:[ \t]+[0-9A-Fa-f]{2}){8,}))(?![0-9A-Fa-f])"
)
_DUMP_LINE_MAX = 200
# URL のパスの中の検出（_in_url_path）。手前の「scheme://」を探す幅と、パスとみなす文字
# （ASCII の英数字と「-._~/%:@+=」だけ。「?」「#」「;」「&」「,」・空白・引用符・日本語の文字などが来たら URL の外とみなす）
_URL_PATH_MAX = 300
_URL_PATH_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~/%:@+=")
# AWS の ARN のアカウント番号の欄の手前（「arn:aws:iam::」「arn:aws-cn:lambda:cn-north-1:」）。
# 区分（aws・aws-cn・aws-us-gov・aws-iso-b など）・サービス・地域（空のこともある）の後ろの「:」で終わる（_in_arn_account）
_RE_ARN_ACCOUNT_BEFORE = re.compile(r"(?<![0-9A-Za-z])arn:aws(?:-[a-z]+)*:[a-z0-9-]{1,64}:[a-z0-9-]{0,32}:\Z")
_ARN_PREFIX_MAX = 120
# Google Cloud のプロジェクト番号の手前（_in_gcp_project_number）: 資源の名前の「projects/」・
# JSON や設定の「project_number」「projectNumber」・Firebase の送信者 ID（中身はプロジェクト番号）の
# 「messagingSenderId」「gcm_defaultSenderId」（Android の values.xml の「name="…">」）のキー。
# 文字列に入れた JSON の「\"」と、XML の後ろの属性（Firebase の道具が作る「translatable="false"」）も許す
_RE_GCP_NUMBER_BEFORE = re.compile(
    r"(?<![0-9A-Za-z_])(?:projects/"
    r"|(?:project_?number|messaging_?sender_?id|gcm_default_?sender_?id)\\?[\"']?"
    r"(?:[ \t]+[A-Za-z:]{1,20}=\"[^\"<>]{0,20}\")*[ \t]*[:=>][ \t]*\\?[\"']?)\Z",
    re.IGNORECASE,
)
# Google Cloud のプロジェクト番号の後ろ: Firebase のアプリ ID の「:android:」「:ios:」「:web:」・
# OAuth のクライアント ID（「-<英数字>.apps.googleusercontent.com」）・サービスアカウントのアドレス
# （「-compute@developer.gserviceaccount.com」「@cloudservices.gserviceaccount.com」）
_RE_GCP_NUMBER_AFTER = re.compile(
    r":(?:android|ios|web):[0-9a-f]"
    r"|[-@](?:[0-9a-z.-]{0,40}@)?[0-9a-z.-]{0,80}\.(?:googleusercontent|gserviceaccount)\.com(?![0-9A-Za-z.-])",
    re.IGNORECASE,
)
_GCP_PREFIX_MAX = 80
# Wavefront OBJ の要素の行（頂点・面・線。「f 1074/12/3 1076/13/3 1075/14/3」）
_RE_OBJ_LINE = re.compile(r"(?:v|vt|vn|vp|f|l|p)(?:[ \t]+-?[0-9.eE/+-]+){2,}")
# IANA の一覧に無いが、社内のメールで使われる TLD（.local の Active Directory など）。
# 予約語の .test・.example・.invalid・.localhost は実在の宛先にならないので入れない
_PRIVATE_TLDS = frozenset({"local", "localdomain", "internal", "lan", "corp", "home", "intranet"})
# 直後に1文字続いたアドレスから、その1文字を外してよい TLD（_email_trim_tail）
# 画像の倍率つきの名前の「@2x」「@3x」の部分（_email_domain_plausible）
_RE_SCALE_LABEL = re.compile(r"[0-9]x")
_TRIM_TLDS = frozenset({"com", "org", "net", "edu", "gov", "mil", "info", "io"})
# 直後に「_＋小文字」が続いても残す汎用の TLD（_email_before_identifier）。アドレス入りのファイル名
# 「taro@example.com_memo.txt」を見落とさないため、人のアドレスでよく使うものは落とさない（国の2文字の TLD は別に残す）
_UNDERSCORE_KEEP_TLDS = _TRIM_TLDS | {
    "biz",
    "name",
    "pro",
    "mobi",
    "asia",
    "tokyo",
    "osaka",
    "nagoya",
    "yokohama",
    "kyoto",
}
# ローカル部の CamelCase（小文字の直後の大文字）。「FilterError4tarfile.TarError」のような型の名前の並び
_RE_CAMEL = re.compile(r"[a-z][A-Z]")


def _email_domain_plausible(value: str) -> bool:
    """メールアドレスの形の値のドメインが、実在しうるものか。

    プログラムの識別子・バイナリの断片がメールの形に当たったもの（実物の検査の生データ走査で 7,107 件）を捨てるため:
    - TLD が IANA の一覧（と社内向けの .local など）に無い: 「z@FlaxRobertaPreLayerNormLayerCollection.setup」「-x@TestX.test」
    - TLD の大文字・小文字が混ざる: 「6x@W.lC」（.lc は実在するが、人が書くアドレスでは「lC」とは書かない）
    - ラベルが3つ以上で、TLD だけが頭文字の大文字・ほかは小文字だけ: Java の注釈「x@org.example.annotation.Data」の形
      （.data・.app・.page のように、注釈の名前が実在の TLD に当たるもの）
      （「taro@gmail.Com」のような2つのラベルは人の書き間違いもありうるので残す。「taro@mail.example.Com」は見落とす）
    - 2つ目のラベルが1文字で、TLD が小文字だけでない: バイナリの断片「x@r.JO」「x@H.Se」（「x@q.com」は残す）
    - 2つ目のラベルが「2x」「3x」: 画像・動画の倍率つきの名前「icon@2x.mov」「logo@3x.zip」（.mov・.zip は実在の TLD。
      実在のドメイン「x@3x.com」も見落とすが、画像の名前のほうがずっと多い）
    以下は 2026-11-07 に株のデータの mypy のキャッシュ（.mypy_cache の *.db）から足したもの:
    - ローカル部に「._」で、ドメインが3段以上: Python の非公開のモジュールの名前「pandas._libs.tslibs@pandas.tseries…abc」
    - TLD が頭文字だけの大文字で、ローカル部が CamelCase: 型の名前の並び「…TarError8builtins.Exception@builtins.Ba」
      （「TaroYamada@gmail.Com」も見落とすが、頭文字の大文字の TLD はもともと人の書き方として少ない）
    """
    local, _, domain = value.rpartition("@")
    head, _, tld = domain.rpartition(".")
    if not (tld.islower() or tld.isupper() or tld.istitle()):
        return False
    if tld.lower() not in TLDS and tld.lower() not in _PRIVATE_TLDS:
        return False
    label = head.rpartition(".")[2]
    if len(label) == 1 and not tld.islower():
        return False
    if _RE_SCALE_LABEL.fullmatch(label):
        return False
    if "._" in local and "." in head:
        return False  # ドメインが3段以上のときだけ（「john._smith@example.com」は残す）
    if tld.istitle() and len(tld) > 1 and _RE_CAMEL.search(local):
        return False
    return not (tld.istitle() and "." in head and head == head.lower())


def email_at_word_plain(value: str) -> str:
    """「taro [at] example [dot] jp」を「taro@example.jp」に戻す（ドメインの確かめと役割のアドレスの判定に使う）。"""

    def sep(m: re.Match) -> str:
        # 「.」か、括弧で囲んだ dot・ドット・どっとなら「.」。ほか（括弧で囲んだ at の仲間）は「@」
        word = m.group().strip(" \t[](){}<>【】〔〕").lower()
        return "." if word == "." or word.startswith(("dot", "ド", "ど")) else "@"

    return _RE_AT_WORD_PLAIN.sub(sep, value)


def _email_at_word_hits(text: str) -> list[Hit]:
    """@ を括弧つきの語に書き換えたアドレスの検出（RE_EMAIL_AT_WORD）。ドメインが実在しうる形のものだけ。"""
    hits = []
    for m in RE_EMAIL_AT_WORD.finditer(text):
        plain = email_at_word_plain(m.group(0))
        if not _email_domain_plausible(plain):
            continue
        conf = Confidence.LOW if ROLE_EMAIL.match(plain) else Confidence.MEDIUM
        hits.append(Hit("email", conf, m.group(0), m.start(), m.end(), EMAIL_AT_WORD_RULE))
    return hits


def _email_kuten_hits(text: str) -> list[Hit]:
    """ドメインの「.」を「。」で打ったアドレスの検出（RE_EMAIL_KUTEN）。「。」を「.」に戻してドメインを確かめたものだけ。"""
    hits = []
    pos = 0
    # finditer でなく search の繰り返しにする: 切り詰めて外した「。語」の続きにある次のアドレス
    # （「taro@gmail。com。hanako@gmail。com」の hanako@…）を、外した所の先から探し直すため
    while m := RE_EMAIL_KUTEN.search(text, pos):
        value = _email_kuten_trim(m.group(0), text[m.end() : m.end() + 2])
        if value is None:
            pos = m.start() + m.group(0).index("@") + 1  # この @ は済み。1つの @ は1回だけ扱う
            continue
        pos = m.start() + len(value)
        plain = value.replace("。", ".")
        conf = Confidence.LOW if ROLE_EMAIL.match(plain) else Confidence.MEDIUM
        hits.append(Hit("email", conf, value, m.start(), m.start() + len(value), EMAIL_KUTEN_RULE))
    return hits


# 句点の前で終わってよいドメインの最後のラベルのうち、まだ続きがある2段目のもの（「example.co。jp」の co）
_KUTEN_SECOND_LEVEL = frozenset("co ne or ac go ed lg gr ad".split())
# 後ろが国の2文字のときだけ続きとみる2段目（「example。com。au」「example。org。uk」）
_KUTEN_SECOND_LEVEL_CC = frozenset("com net org gov edu".split())
# 「。語」の手前だけでアドレスが終わったとみてよい最後のラベル（国の2文字とこれら）。google・softbank・osaka など
# 実在する最上位の語でも、ほかは「i。softbank。jp」「mail。google。com」の途中のラベルとみる
_KUTEN_END_LABELS = frozenset("com net org gov edu mil int info biz".split())


def _email_kuten_trim(value: str, after: str = "") -> str | None:
    """RE_EMAIL_KUTEN の値から、末尾の「。語」のうち文の区切りの後の語を1つずつ外す。「。」が残らなければ None。

    after は本文で値のすぐ後ろに続く字（2字あれば足りる）。

    外す「。語」: 頭文字だけ大文字の語（「。Thanks」「。Today」）・手前のドメインと大文字小文字の揃い方が違う語
    （「example.co.jp。TEL」）・「。」の手前がそれだけで終わったアドレスのもの（「taro@example.com。info」。
    手前の最後のラベルが co・ne などの2段目なら続きとみる）・つないだドメインが実在しうる形にならないもの。
    「。」の残らない値は RE_EMAIL の検出に任せる（「taro@example.co.jp。TEL」は「taro@example.co.jp」のまま）。
    """
    original = value
    while "。" in value:
        i = max(value.rfind("。"), value.rfind("."))
        if value[i] == ".":
            # 最後の区切りが「.」なら外さずに確かめるだけ（「taro@example。co.jp」）
            return value if _email_domain_plausible(value.replace("。", ".")) else None
        head, last = value[:i], value[i + 1 :]
        head_plain = head.replace("。", ".")
        letters = "".join(c for c in head_plain.rpartition("@")[2] if c.isalpha())
        cut = (
            (last[:1].isupper() and not last.isupper())
            or (letters.islower() and not last.islower())
            or (letters.isupper() and not last.isupper())
            or (
                "." in head_plain.rpartition("@")[2]
                and head_plain.rpartition(".")[2].lower() not in _KUTEN_SECOND_LEVEL
                and (
                    len(head_plain.rpartition(".")[2]) == 2
                    or head_plain.rpartition(".")[2].lower() in _KUTEN_END_LABELS
                )
                and not (
                    # 手前も「。」で区切ったもの（「example.com。in the」の英語まで伸ばさない）
                    head[max(head.rfind("。"), head.rfind(".")) :][:1] == "。"
                    and head_plain.rpartition(".")[2].lower() in _KUTEN_SECOND_LEVEL_CC
                    and len(last) == 2
                    and last.isalpha()
                    # 後ろに空白と英字が続くなら英文の語（「example。com。in the office」の in）
                    and not (value == original and re.match(r"\s[A-Za-z]", after))
                )
                and _email_domain_plausible(head_plain)
            )
            or not _email_domain_plausible(value.replace("。", "."))
        )
        if not cut:
            return value
        value = head
    return None


def _address_spaced_hits(text: str, header: str | None, hits: list[Hit]) -> list[Hit]:
    """町名と番地のあいだに空白を置いた住所の検出（RE_ADDRESS_SPACED）を足した検出の並びを返す。
    すでにある検出と重なるもの（住所なら RE_ADDRESS が拾った形、ほかの種類ならその種類の値）は足さない
    （同じ値を二重に数えない）。ただし同じ位置から始まり町名の途中で止まった住所（「麻布十番 1-2-3」の
    「…麻布十番」は「十番」を番地と読んだもの）は、空白の後ろの番地まで取った検出に置き換える。
    氏名は、住所の途中から始まるもの（「港区 山田太郎様 1-2-3」）だけを重なりとみる。住所の頭から始まる氏名
    （「宛先: 東京都千代田区丸」）は見出し語が住所まで取ったもので、_drop_false_shapes が外す。
    足した検出は、ほかの住所と同じく近くの語で施設の所在地・人の手がかり待ちに分ける（_classify_addresses）。
    番地を「の」・ダッシュでつないだ住所（RE_ADDRESS_LINKED）も同じ決まりで足す。
    """
    found = []
    replaced = set()
    starts = None
    matches = [(m, ADDRESS_SPACED_RULE) for m in RE_ADDRESS_SPACED.finditer(text)]
    matches += [(m, ADDRESS_LINKED_RULE) for m in RE_ADDRESS_LINKED.finditer(text)]
    f_starts = None
    for m, rule in matches:
        if rule is ADDRESS_LINKED_RULE and found:
            # 2つの式が同じ所を拾ったら空白つきの式のものだけ（空白つきの検出は始まりの順に並び、互いに重ならない）
            if f_starts is None:
                f_starts = [f.start for f in found]
            j = bisect_left(f_starts, m.end())
            if j and found[j - 1].end > m.start():
                continue
        if starts is None:
            spans = sorted((h.start, h.end) for h in hits if h.pii_type not in ("name", "address"))
            starts = [s for s, _ in spans]
            max_end = list(accumulate((e for _, e in spans), max))
            addrs = sorted((h for h in hits if h.pii_type == "address"), key=lambda h: h.start)
            a_starts = [h.start for h in addrs]
            a_max_end = list(accumulate((h.end for h in addrs), max))
            # 「山田様方 1-2-3」の「様方」は宛名を住所に入れた書き方なので、後ろに「方」が続く氏名は重なりとみない
            name_starts = sorted(h.start for h in hits if h.pii_type == "name" and text[h.end : h.end + 1] != "方")
        s, e = m.start(), m.end()
        # 検出の終わりより前で始まるもののうち、終わりが検出の始まりを越えるものがあれば重なる
        i = bisect_left(starts, e)
        if i and max_end[i - 1] > s:
            continue
        k = bisect_right(name_starts, s)
        if k < len(name_starts) and name_starts[k] < e:
            continue
        # 住所は、手前から始まって検出にかかるものがあれば重なり。検出の中で始まるものは同じ位置から始まり
        # 検出の終わりより手前で終わるものだけ置き換え、ほか（範囲が丸ごと同じ列見出しの値を含む）は重なり
        lo, hi = bisect_left(a_starts, s), bisect_left(a_starts, e)
        if lo and a_max_end[lo - 1] > s:
            continue
        inner = addrs[lo:hi]
        if any(h.start != s or h.end >= e for h in inner):
            continue
        replaced.update(id(h) for h in inner)
        found.append(Hit("address", Confidence.MEDIUM, m.group(0), s, e, rule))
    if not found:
        return hits
    prefix = _header_prefix(header)
    _classify_addresses(found, prefix + text, len(prefix))
    return _dedupe([h for h in hits if id(h) not in replaced] + found)


def _insurance_split_hits(text: str) -> list[Hit]:
    """記号と番号を分けて書いた保険証の検出（RE_INSURANCE_SPLIT）。
    次は拾わない: 記号に数字の無いもの（「記号 なし」）・記号と番号を合わせて英数字4字未満（「図の記号 1 番号 2」）・
    語と記号のあいだに口座の語があるもの（「保険証の写しを添付、振込先 記号 … 番号 …」）・ゆうちょの記号番号の形
    （1で始まり0で終わる5桁の記号＋6〜8桁の番号）。
    """
    hits = []
    for m in RE_INSURANCE_SPLIT.finditer(text):
        g = 2 if m.group(2) is not None else 4
        sym, num = m.group(g), m.group(g + 1)
        if not any(c.isdigit() for c in sym) or len(re.sub(r"[^0-9A-Za-z]", "", sym + num)) < 4:
            continue
        if (
            _RE_INSURANCE_SPLIT_BANK.search(m.group(1))
            or re.fullmatch(r"1[0-9]{3}0", sym)
            and re.fullmatch(r"[0-9]{6,8}", num)
        ):
            continue
        for k, rule in enumerate(INSURANCE_SPLIT_RULES):
            hits.append(Hit("health_insurance", Confidence.MEDIUM, m.group(g + k), m.start(g + k), m.end(g + k), rule))
    return hits


def _email_before_identifier(text: str, h: Hit) -> bool:
    """アドレスの形の直後に「_＋小文字」が続き、識別子の途中で TLD が切れたものか。

    mypy のキャッシュの「click.core@click.shell_completion」「PytestPdbWrapper@151.do_continue」のように、
    式は「_」を TLD に含めないので、識別子の「.shell」「.do」で切れて実在の TLD に当たる。
    アドレス入りのファイル名「taro@example.de_memo.txt」もあるので、人のアドレスでよく使う汎用の TLD
    （_UNDERSCORE_KEEP_TLDS）と国の2文字の TLD は落とさない。ただし国の TLD でも、手前のラベルが数字だけ
    （「…@151.do_continue」の行番号）なら落とす（「x@163.com」の .com は汎用なので残る）。
    """
    after = text[h.end : h.end + 2]
    if not (len(after) == 2 and after[0] == "_" and "a" <= after[1] <= "z"):
        return False
    head, _, tld = h.value.rpartition("@")[2].rpartition(".")
    if tld.lower() in _UNDERSCORE_KEEP_TLDS:
        return False
    return len(tld) != 2 or head.rpartition(".")[2].isdigit()


def _email_trim_tail(h: Hit) -> Hit | None:
    """TLD の直後に英字が空白なしで続いたアドレスなら、続いた分を外した Hit を返す。そうでなければ None。

    - 小文字の TLD の直後に大文字で始まる語: 改行の消えた本文「taro@example.comTEL 03-…」「x@example.co.jpTel」・
      .pyc の中の「x@cam.ac.ukE」（式は英字を続く限り TLD として取るので、外さないと TLD が実在しない形になる）
    - 汎用の TLD の直後に1文字: .pyc の中で次の文字列の型の1バイトが続いた「x@gmail.comz」。国の2文字の TLD は
      拡張子と取り違える（「x@2x.png」の .pn・.jpg の .jp）ので、小文字が続く形は汎用のもの（_TRIM_TLDS）に限る
    """
    tld = h.value.rpartition(".")[2]
    cut = 0
    lower_run = len(tld) - len(tld.lstrip("abcdefghijklmnopqrstuvwxyz"))
    if 2 <= lower_run < len(tld) and tld[:lower_run] in TLDS:
        cut = lower_run  # 小文字の TLD ＋ 大文字で始まる続き
    elif len(tld) >= 3 and (tld[:-1].islower() or tld[:-1].isupper()) and tld[:-1].lower() in _TRIM_TLDS:
        cut = len(tld) - 1
    if not cut:
        return None
    extra = len(tld) - cut
    trimmed = h.value[:-extra]
    if not _email_domain_plausible(trimmed):
        return None
    return Hit(h.pii_type, h.confidence, trimmed, h.start, h.end - extra, h.rule, h.needs_person)


def _decimal_adjacent(text: str, start: int, end: int) -> bool:
    """検出の直前が「数字＋.」か、直後が「.＋数字」か（小数の並びの途中から始まる・小数へ続く）。"""
    before = text[max(0, start - 2) : start]
    after = text[end : end + 2]
    return (len(before) == 2 and before[1] == "." and before[0].isdigit()) or (
        len(after) == 2 and after[0] == "." and after[1].isdigit()
    )


def _after_country_prefix(text: str, start: int) -> bool:
    """検出のすぐ前に大文字の英字ちょうど2文字がつながっているか（「JP」のような国の頭のついたコード）。

    2文字の手前が英数字でないこと（文頭・「-」・日本語の文字など）も要る（「XJP…」「1JP…」は当たらない）。
    大量保有報告の保有者名の口座のコード「…PROP-JP」＋12桁の12桁がマイナンバーの検査数字に合ったもの
    （2026-11-07 株のデータ）。人の番号は国の頭につなげて書かない。「NO」「ID」の直後に12桁を直接つなげた
    本物も落とす（手がかり語なしのもとの確度は 低）。英字1文字や小文字が前後に続くもの
    （「a123456789018bc」「10x123456789018」）は、今までどおり拾う。
    """
    before = text[max(0, start - 3) : start]
    if len(before) < 2 or not (before[-2:].isascii() and before[-2:].isalpha() and before[-2:].isupper()):
        return False
    return len(before) == 2 or not (before[0].isascii() and before[0].isalnum())


def _in_numeric_run(text: str, start: int, end: int, width: int = 30) -> bool:
    """検出と同じ行の前後（各 width 文字）が数字と数の記号だけで、ほかの数の塊が3つ以上・数字が10個以上あるか。

    固定長のレコード（競馬のデータ「3132512031318081   231050710450   1770  2001-18.3」）・数値の列の並びの中の
    番号の形は、人の番号ではなく数値のデータ。前後の行は見ない（番号だけの行が並ぶ一覧を落とさないため）。
    番号が2つ並ぶだけの行（「09012345678 09087654321」）も、塊が足りないので当たらない。
    """
    before = text[max(0, start - width) : start].rsplit("\n", 1)[-1]
    after = text[end : end + width].split("\n", 1)[0]
    digits = 0
    for c in before + after:
        if c.isspace():
            continue
        if c not in _NUMERIC_CHARS:
            return False
        digits += c.isdigit()
    if digits < 10:
        return False
    chunks = [x for x in _RE_NUMBER_CHUNK_SPLIT.split(before + " " + after) if x]
    # 塊がどれも10桁以上の番号なら、番号を並べた一覧（「09012345678 09087654321 …」）とみなして捨てない
    # （窓の端で切れた塊は短く見えるので、両端の塊は数えない）
    inner = chunks[1:-1] if len(chunks) > 2 else chunks
    if all(sum(c.isdigit() for c in x) >= 10 for x in inner):
        return False
    return len(chunks) >= 3


def _beside_long_digit_run(text: str, start: int, end: int, width: int = 40) -> bool:
    """検出のすぐ前か後ろ（同じ行の前後 width 文字。間は空白と英字の欄1つだけ）に、20桁以上の数字の連続があるか。

    連続は20桁が丸ごと窓に入るものだけを見る（空白が20個を超えて離れたもの・窓の途中から始まるものは見ない）。
    使うのは手がかり語の無い12桁（マイナンバー）だけ。電話・カードの形は語があっても同じ規則名で出るので使わない。

    固定長のレコード（JRA-VAN のレース情報「…    180000002400    00039000000160000000980000…」・
    「120000001800A   0012000000048…」）では、0詰めの数値の欄が空白なしにつながって数十〜数百桁の数字の連続になる。
    その隣の12桁は欄の一部で、_in_numeric_run の「塊が3つ以上」に届かない（窓の中が空白と長い塊1つだけ・英字の欄が混じる）。
    電話・カード・マイナンバーの番号はどれも19桁以下なので、20桁以上の連続は番号の一覧ではない。
    間に日本語などがあるもの（「123456789018 様 0012…」）は見ない。
    """
    if _RE_LONG_RUN_AFTER.match(text, end, min(len(text), end + width)):
        return True
    return bool(_RE_LONG_RUN_BEFORE.search(text, max(0, start - width), start))


def _in_url_path(text: str, start: int, end: int) -> bool:
    """検出が URL のパス（「scheme://」の後ろ・「?」より前）の中にあるか。

    次の3つがそろうものだけを見る:
    - 検出の手前 _URL_PATH_MAX 文字の中に「://」がある（それより遠い「://」は見ない）
    - その最後の「://」の直前が ASCII の英字（scheme の終わり）
    - 「://」の後ろから検出の終わりまでが、パスの文字（_URL_PATH_CHARS）だけ
    実物の検査（2026-11-07・.db の生データ）では、手がかり語の無い12桁 55,675 個がすべて
    「https://…/public/<12桁>_<16進>」のような配信の URL のパスの一部だった。
    クエリの値（「?id=123456789018」）・「;jsessionid=」の類は番号が漏れる経路なので残す。
    URL の後ろに空白なしで続く文（「https://a.jp/、123456789018」「…/x,山田,123456789018」）も、
    句読点・カンマで URL の外とみなして残す。日本語を含むパスも同じく外とみなす（見落とすより残す側）。
    検出のすぐ前が「:」「=」のもの（「https://a.jp/x:123456789018」・「?」の無い「…/x=123456789018」）は、
    パスの一部ではなく項目の値として書いた形なので残す（配信の URL の番号は「/」「_」「-」の後ろに来る）。
    パスの中の「token=」「sig=」「ts=」「order:」の後ろの本物でない番号も拾うが、
    形では分けられないので見落とさない側に倒す（パスに入れた AWS の ARN のアカウント番号は _in_arn_account で外す）。
    """
    if start > 0 and text[start - 1] in ":=":
        return False
    i = text.rfind("://", max(0, start - _URL_PATH_MAX), start)
    if i <= 0 or not (text[i - 1].isascii() and text[i - 1].isalpha()):
        return False
    return all(c in _URL_PATH_CHARS for c in text[i + 3 : end])


def _in_arn_account(text: str, start: int, end: int) -> bool:
    """検出が AWS の ARN のアカウント番号の欄（「arn:aws:iam::123456789012:role/x」の12桁・すぐ後ろが「:」）か。

    アカウント番号は必ず12桁で、ARN の4つ目の「:」と5つ目の「:」の間に来る。IAM のポリシー・CloudFormation の
    テンプレート・ログの JSON に多く、検査数字が合うとマイナンバーの形に見える（2026-11-08 に確かめた・
    URL のパスに入れたものは _in_url_path が「:」の後ろとして残していた）。
    すぐ後ろが「:」のものだけを見る（S3 の「arn:aws:s3:::<バケット名>」のようにアカウントの欄が空の ARN の、
    資源の名前の12桁は外さない）。
    """
    if text[end : end + 1] != ":":
        return False
    return bool(_RE_ARN_ACCOUNT_BEFORE.search(text, max(0, start - _ARN_PREFIX_MAX), start))


def _in_gcp_project_number(text: str, start: int, end: int) -> bool:
    """検出（12桁）が Google Cloud のプロジェクト番号の置き場か。

    資源の名前の「projects/123456789012/…」・Firebase のアプリ ID「1:123456789012:android:…」・
    OAuth のクライアント ID「123456789012-abc.apps.googleusercontent.com」・サービスアカウントの
    「service-123456789012@gcp-sa-pubsub.iam.gserviceaccount.com」・「"project_number": "123456789012"」・
    Firebase の送信者 ID「"messagingSenderId": "123456789012"」。
    gcloud の表の出力（「PROJECT_ID  NAME  PROJECT_NUMBER」の次の行）は形で分けられないので扱わない。
    設定のファイル（google-services.json・サービスアカウントの鍵）やログに多く、検査数字が合うと
    マイナンバーの形に見える（2026-11-08 に確かめた）。アプリ ID は頭の「1:」だけでは項目の番号の
    「1:<12桁>」と分けられないので、後ろの「:android:」「:ios:」「:web:」で決める。
    """
    if _RE_GCP_NUMBER_AFTER.match(text, end):
        return True
    return bool(_RE_GCP_NUMBER_BEFORE.search(text, max(0, start - _GCP_PREFIX_MAX), start))


def _across_number_lines(text: str, start: int, end: int) -> bool:
    """検出が改行をまたいでいて、検出の始まる行の1つ前の行か、終わる行の1つ後ろの行が数だけの行か
    （1行に数が1つずつ並ぶ一覧の一部）。

    Perl の unicore の表（「1132↵1133↵1134」）・Excel のシートの XML を文にしたもの（セルの値が1行ずつ）では、
    4桁の行が3つ続くと区切りの改行をはさんで12桁の番号の形になる。1行ずつ書いた番号（前後が数の行でない）は残す。
    """
    if "\n" not in text[start:end]:
        return False
    line_start = text.rfind("\n", 0, start)
    if line_start > 0:
        prev = text[text.rfind("\n", 0, line_start) + 1 : line_start].strip()
        if prev and all(c in _NUMERIC_CHARS for c in prev):
            return True
    line_end = text.find("\n", end)
    if line_end >= 0:
        nxt_end = text.find("\n", line_end + 1)
        nxt = text[line_end + 1 : nxt_end if nxt_end >= 0 else len(text)].strip()
        if nxt and all(c in _NUMERIC_CHARS for c in nxt):
            return True
    return False


def _in_dump_or_mesh_line(text: str, start: int) -> bool:
    """検出の始まる行が、16進のダンプの行か Wavefront OBJ の要素の行か。

    - ダンプ（od・hexdump・xxd の出力をログに貼ったもの）: 右の文字の欄「624K000135004120」に数字が並ぶと、
      左の16進の欄と同じ中身が12桁の番号の形に見える（見本のダンプの貼られたログ1つで 106 件）。
      途中の番地から出したダンプは _dump_line_from_offset で前後の行の番地を見る
    - OBJ の面・頂点の行「f 1074 1076 1075」: 4桁の数が3つ空白で並ぶと、区切りつきの12桁の形になる
    どちらの行も短いので、前後 _DUMP_LINE_MAX 文字の中に行の端が無い行は見ない
    （改行の無い長い本文で、検出ごとに行全体をなめて二乗の遅さにならないため）。
    """
    line_start = text.rfind("\n", max(0, start - _DUMP_LINE_MAX), start) + 1
    if line_start == 0 and start > _DUMP_LINE_MAX:
        return False
    line_end = text.find("\n", start, start + _DUMP_LINE_MAX)
    if line_end < 0:
        if len(text) > start + _DUMP_LINE_MAX:
            return False
        line_end = len(text)
    if _RE_DUMP_LINE.match(text, line_start, line_end):
        return True
    if _dump_line_from_offset(text, line_start, line_end):
        return True
    while line_start < line_end and text[line_start] in " \t":
        line_start += 1
    while line_end > line_start and text[line_end - 1] in " \t\r":
        line_end -= 1
    return bool(_RE_OBJ_LINE.fullmatch(text, line_start, line_end))


def _dump_address(text: str, start: int, end: int) -> str | None:
    """text[start:end] の行が _RE_DUMP_LINE_ANY の形なら番地の文字列を、そうでなければ None を返す。"""
    m = _RE_DUMP_LINE_ANY.match(text, start, end)
    if not m:
        return None
    return m.group("a") or m.group("b") or m.group("c")


def _dump_line_from_offset(text: str, line_start: int, line_end: int) -> bool:
    """途中の番地から出したダンプの行か（番地の末尾が0でない「0000005  61 62 3a …」）。

    _RE_DUMP_LINE は番地の末尾が0の行だけを見るので、`hexdump -s 5`・`xxd -s 7` のように途中から出した
    ダンプでは、右の文字の欄の12桁・16桁を拾っていた。前か後ろの行（どちらも _DUMP_LINE_MAX 文字まで）も
    同じ形で、番地の桁の数が同じで、ちょうど1行分（16進で 0x10。番地がどちらも8進の数字だけなら、od の既定の
    8進の 020 も）ずれているときだけダンプとみなす（1行だけのとき・前後の行の番地が1行分ずれていないときは当たらない）。
    ダンプの行とみなすと、手がかり語の無い番号の形（_BARE_NUMBER_RULES・確度 高 でないもの）を捨てる（末尾が0の行と同じ）。
    """
    addr = _dump_address(text, line_start, line_end)
    if addr is None:
        return False
    neighbors = []
    if line_start > 0:
        prev_start = text.rfind("\n", max(0, line_start - 1 - _DUMP_LINE_MAX), line_start - 1) + 1
        if prev_start > 0 or line_start - 1 <= _DUMP_LINE_MAX:
            neighbors.append((_dump_address(text, prev_start, line_start - 1), 1))
    if line_end < len(text):
        next_end = text.find("\n", line_end + 1, line_end + 1 + _DUMP_LINE_MAX)
        if next_end < 0 and len(text) <= line_end + 1 + _DUMP_LINE_MAX:
            next_end = len(text)
        if next_end >= 0:
            neighbors.append((_dump_address(text, line_end + 1, next_end), -1))
    for other, sign in neighbors:
        if other is None or len(other) != len(addr):
            continue
        if (int(addr, 16) - int(other, 16)) * sign == 0x10:
            return True
        octal = set("01234567")
        if set(addr) <= octal and set(other) <= octal and (int(addr, 8) - int(other, 8)) * sign == 0o20:
            return True
    return False


def _era_date_is_broken(text: str, h: Hit) -> bool:
    """和暦の日付の形（確度 低）が、日付としてありえないか、数値の並びの一部か。

    「532637H 10.3-13.0」（固定長のレコードの英字の後ろの数）・「H 15.3-99」（日が99）を拾わないため。
    """
    nums = _RE_DATE_NUMBERS.findall(h.value)
    if len(nums) >= 3 and nums[1] != "元" and nums[2] != "元":
        if not (1 <= int(nums[1]) <= 12 and 1 <= int(nums[2]) <= 31):
            return True
    prev = text[h.start - 1 : h.start]
    if h.value[:1].isascii() and prev.isascii() and prev.isalnum():
        return True  # 1文字の元号（H・S）の前に英数字が続く
    return text[h.end : h.end + 1] == "." and text[h.end + 1 : h.end + 2].isdigit()


_RE_ONE_LETTER_ERA = re.compile(r"[明大昭平令]\s?(?:[0-9]|元)")
_RE_KANA_KANJI = re.compile(r"[一-龥々ぁ-んァ-ヶー]")
_RE_BIRTH_WORD_END = re.compile(r"(?:生年月日|誕生日|生年|生まれ|出生日?)[はが]?$")
_RE_YEAR_LAST_FULL = re.compile(r"([0-9]{1,2})[/.\-]([0-9]{1,2})[/.\-](?:19|20)[0-9]{2}")


def _birth_date_is_broken(text: str, h: Hit) -> bool:
    """生年月日の語の近くで拾った日付が、語の一部や数の並びの一部か（「最大1.2.3」「192.168.1.2000」）。

    - 1字の元号の略（昭・平…）の直前が漢字・仮名: 「最大」「公平」の字の途中。直前が生年月日の語（「は」「が」を
      挟んでもよい・「生年月日は昭60.4.1」）なら日付とみなす
    - 年が後ろの日付: 直前が数字・区切り（IP アドレスや版の番号の途中）か、月・日がありえない（「39.39.2000」）
    """
    v = h.value
    if _RE_ONE_LETTER_ERA.match(v):
        before = text[max(0, h.start - 5) : h.start]
        if before and _RE_KANA_KANJI.fullmatch(before[-1]) and not _RE_BIRTH_WORD_END.search(before):
            return True
    m = _RE_YEAR_LAST_FULL.fullmatch(v)
    if m:
        prev = text[h.start - 1 : h.start]
        if prev and prev in "0123456789./-":
            return True
        a, b = int(m.group(1)), int(m.group(2))
        if not (1 <= a <= 31 and 1 <= b <= 31 and min(a, b) <= 12):
            return True
    return False


_RE_ADDR_NUM_TAIL = re.compile(rf"{NUM}(?:丁目|番地|番|号|{H}[0-9]+)")


def _aza_tail_not_after_town(value: str) -> bool:
    """住所の番地が字の形（「大字軽井沢9999」）だけで、字の直前が市区町村郡でないか（「千代田区の文字コード1」）。

    見るのは最初の「字」（「大字湯本字上原123」は大字の側を見る）。
    """
    if _RE_ADDR_NUM_TAIL.search(value):
        return False
    i = value.find("字")
    if i <= 0:
        return False
    if value[i - 1] == "大":
        i -= 1
    return i == 0 or value[i - 1] not in "市区町村郡"


# 人を指す語（申込者・契約者など。NAME_TIGHT_PERSON_WORDS）が値のすぐ前にあるか
_RE_PERSON_WORD_BEFORE = re.compile(r"(?:申込者|申請者|契約者|保護者|被保険者|加入者)[ 　:：]?$")
# 人を指す語の後の「鈴木 名義」「佐藤 欄」の空白の後に来る、書類の欄・項目の語
_NOT_GIVEN_AFTER_PERSON_WORD = frozenset(
    "名義 欄 印 情報 本人 契約 一覧 氏名 名前 様式 記入 署名 住所 電話 番号 区分 変更 確認 登録 申請 手続 手続き".split()
)
# 口座の略記「(普)」「(当)」が値のすぐ前の口座の語か（「(当)注文番号 1234567」の「当社」の略と見分ける）
_RE_BANK_WORD_LAST = re.compile(r"(?:口座番号|口座no\.?|口座|普通預金|当座預金|普通|当座|\(普\)|\(当\))", re.I)


def _bank_abbrev_not_next(text: str, h: Hit) -> bool:
    """口座の語が略記の「(普)」「(当)」だけで、略記と7桁の間に語を挟むか（空白だけなら口座とみなす）。"""
    seg = text[max(0, h.start - 16) : h.start]
    words = list(_RE_BANK_WORD_LAST.finditer(seg))
    if not words or not words[-1].group(0).startswith("("):
        return False
    return seg[words[-1].end() :].strip() != ""


# 「よくある姓＋空白＋名」の名の側に来る一般の語（2026-11-07・株のデータの報告の文。証券会社「松井」「野村」の後の語）。
# 1字の名（実・勉・茂・等・計・全）があるので、名にまず使わない語だけを並べる
_NOT_GIVEN_NAMES = frozenset(
    "約 他 各 当選 落選 手数料 銘柄 最低 最高 総合 合計 平均 通常 以上 以下 以外 比較 株価 口座 証券 信託 "
    "資産 指数 銀行 本店 支店 経由 単元 現物 信用 新規".split()
)
_RE_SPACE = re.compile(r"[ 　]")
# 固定幅の表の列の区切り（空白2つ以上・タブ・全角空白。_name_label_in_header_row）と、見る行の長さの上限
_RE_CELL_GAP = re.compile(r"(?: {2,}|[\t　][ \t　]*| [\t　][ \t　]*)")
_HEADER_ROW_MAX = 200
# 見出し行とデータの行の間にはさんでよい空行の数
_HEADER_ROW_BLANKS = 2
# 見出し行の値の数（語の一部の「上位5日除」「1束あたり」の数字は除く。2026-11-19・手元の文書の株の報告と設計の文書）。
# 年・月・歳などの続く数（「2024年4月入社」「3年目」「30歳」「201号室」「1000円」）は帳票の値なので数える
# （「日」は「上位5日除」があるので入れない）
_RE_VALUE_NUMBER = re.compile(r"\d+(?:[年月歳才代円号階]|(?![\d" + NAME_CHARS[1:-1] + r"A-Za-z]))")
# これ以上のセルの見出し行は、次の行のセルが多くても（データの行の左の語が空白2つで割れる）表とみなす
_WIDE_HEADER_CELLS = 5
NAME_IN_HEADER_ROW_NOTE = "（固定幅の表の見出し行の形のため 低）"
# 「氏名の見出し語＋名前」の「=」の形がコードの代入・引数かを見るための値（2026-11-07・株のコードの日本語の変数）。
# 人の名前の後ろにも来る「(」「（」「・」「/」「空白＋英字」は入れない（`氏名="山田太郎（営業部）"`・`氏名=山田太郎(営業部)`）
# 「=」「<」「>」も入れない（`氏名=山田太郎 年齢=40`・`氏名=山田太郎<br>`）。「÷」のほかの演算子は、前後に空白があって
# 数か英字が続くとき（`営業利益 * 2`）だけ（必須の印 `山田太郎 *必須`・連名 `山田太郎 + 花子`・`山田太郎 +81-90-…` は人の名前）
_RE_CODE_AFTER_VALUE = re.compile(r"[ \t]*÷|[ \t]+[×*%+][ \t]+[0-9A-Za-z_]|\[[\"']|\.[A-Za-z_][0-9A-Za-z_]*\(")
_CALL_LOOKBACK = 200
NAME_IN_CALL_NOTE = "（閉じていない括弧の中の「=」の書き方のため 低）"
# 「氏名の見出し語＋名前」の値に来る、人の名前でない一般の語（2026-11-16・手元の文書の「宛先: 窓口」「名前: 本文」）
_NOT_NAMES_AFTER_LABEL = frozenset(
    "窓口 本文 パス 組織 未定 不明 なし 無し 各位 全員 本人 一覧 不要 同上 空欄 事務局 オーナー 管理者 "
    "自分 合言葉 人名".split()  # 人名: ダミー化した写しの記号「人名A」の頭（2026-12-12）
)
# 「ファイルの名前: 設定ファイル」「窓口の宛先 …」「引数の名前: 検索語」: 物の名前・宛先の項目名。
# 「母の名前」「お客さまの名前」「請求書の宛先」のように人の名前が来る項目も多いので、「の」の前が
# 物を指す語のときだけ当てる（人を指す語を並べるときりが無い）。人も指す「送り手」「モデル」は入れない
_RE_THING_LABEL_BEFORE = re.compile(
    r"(?:(?:ファイル|フォルダ|引数|変数|関数|項目|欄|列|設定|商品|製品|サービス|アプリ|ツール|"
    r"ブランチ|プロジェクト|タスク|テーブル|カラム|シート|イベント|キャラクター|ペット)の(?:名前|宛先)"
    # 「窓口の名前」は窓口の担当の人の名前なので、宛先のときだけ
    r"|窓口の宛先)(?:[\"']?\s*[:：=]\s*[\"']?|[ 　]+)$"
)
# 列見出しの語でもあるが、仮名の名（「メイ」「かな」）にもなるもの。値の最初の語がこれでも落とさない
_KANA_NAMES_LIKE_HEADER = frozenset("セイ メイ かな カナ".split())
# 「氏名の見出し語＋名前」の値の語のうち会社・部署宛ての印（会社の語と御中）
_RE_ORG_IN_LABEL_VALUE = re.compile(_RE_ORG_NAME.pattern + "|御中", re.I)
_RE_NON_SPACE_RUN = re.compile(r"\S+")
# 部署・支店の語（「総務部」「新宿支店」）。人の名前の語に数えない。「部」で終わる姓（阿部・服部・長谷部）があるので、
# 3字以上で姓の一覧そのものでない語だけ
_RE_DEPT_WORD = re.compile(r".{2,}(?:部|課|室|係|局|班|支店|支社|営業所|事業所|センター|事務局|部門|グループ|チーム)$")
_RE_SURNAME_WORD = re.compile(rf"(?:{SURNAMES})")
_RE_PLACE_WORD = re.compile(rf"(?:{PREFECTURES})")


def _label_value_word_kind(word: str) -> str:
    """「氏名の見出し語＋名前」の値の語の種類（place・org・dept・person・other）。"""
    if _RE_PLACE_WORD.match(word):
        return "place"
    if _RE_ORG_IN_LABEL_VALUE.search(word):
        return "org"
    if _RE_DEPT_WORD.match(word) and not _RE_SURNAME_WORD.fullmatch(word):
        return "dept"
    return "person" if _RE_KANJI.search(word) else "other"


_RE_NAME_CHAR = re.compile(NAME_CHARS)
NAME_LABEL_CUT_NOTE = "（名前の字数の上限の8字で切れ、後ろに仮名・漢字が続くため 低）"
NAME_LABEL_THING_NOTE = "（ファイル・引数などの物の名前・宛先の項目の後のため 低）"


def _fixed_width_cells(line: str) -> list[str]:
    """固定幅の表の1行を、空白2つ以上・タブ・全角空白の区切りでセルに分ける。"""
    return [c for c in _RE_CELL_GAP.split(line.strip(" \t　\r")) if c]


def _line_bounds(text: str, start: int, end: int) -> tuple[int, int] | None:
    """text[start:end] を含む行の始まりと終わり。行が _HEADER_ROW_MAX 文字を超えるなら None。

    行の端は前後 _HEADER_ROW_MAX 文字の中だけを探す（改行の無い長い本文で、検出ごとに全体をなめないため）。
    """
    line_start = text.rfind("\n", max(0, start - _HEADER_ROW_MAX), start) + 1
    if line_start == 0 and start > _HEADER_ROW_MAX:
        return None
    line_end = text.find("\n", end, end + _HEADER_ROW_MAX)
    if line_end < 0:
        if len(text) > end + _HEADER_ROW_MAX:
            return None
        line_end = len(text)
    if line_end - line_start > _HEADER_ROW_MAX:
        return None
    return line_start, line_end


def _name_label_in_header_row(text: str, h: Hit) -> str:
    """「氏名の見出し語＋名前」が、固定幅の表の見出し行の隣の見出しを名前に読んだものかを返す。

    「名前      年率      超過」「氏名      住所      電話」では、見出し語の後の空白の並びの先の語
    （次の列の見出し）を名前に読んでいた（2026-11-07 の株のデータの報告の文で見つけた形）。見るのは、
    見出し語と値の間が空白2つ以上・タブ・全角空白（表の列の区切り）で、その行が3つ以上のセルに分かれ、
    値の数を含まない（見出し行には値が無い。語の一部の「上位5日除」「1束あたり」の数字は数えない）・
    _HEADER_ROW_MAX 文字までの行だけ。
    - "drop": 値の最初の語そのものが個人情報の見出しの語（header_category が当たる「住所」「電話」）
    - "low": 次の空でない行が同じ数のセルに分かれ、値の列から右のセルに数字があり、最初のセルが見出しの語でない
      （表のデータの行「ベンチ      5.2%    0.0%」）。帳票の「氏名    山田太郎    営業部」の次の行が
      「入社日    2024/01/01    正社員」のように同じ形になることがあるので、落とさずに 低 にする。
      見出し行が _WIDE_HEADER_CELLS 以上のセルなら、次の行のセルが同数以上で、値の列から右の半分以上に
      数字があるときも 低（帳票の行はそこまで広くならない）
    - "": 上のどれでもない。次の行が「電話    03-1234-5678    内線12」のように見出しの語で始まる帳票・
      次の行の無い1行だけの見出しは、今までどおり 中
    """
    sep_start = h.start
    while sep_start > max(0, h.start - _HEADER_ROW_MAX) and text[sep_start - 1] in " \t　":
        sep_start -= 1
    if not _RE_CELL_GAP.fullmatch(text, sep_start, h.start):
        return ""
    bounds = _line_bounds(text, h.start, h.end)
    if bounds is None:
        return ""
    line_start, line_end = bounds
    line = text[line_start:line_end]
    if _RE_VALUE_NUMBER.search(line):
        return ""
    cells = _fixed_width_cells(line)
    if len(cells) < 3:
        return ""
    if header_category(_RE_SPACE.split(h.value, maxsplit=1)[0]) is not None:
        return "drop"
    column = len(_fixed_width_cells(text[line_start : h.start]))
    pos = line_end + 1
    for _ in range(_HEADER_ROW_BLANKS + 1):
        if pos >= len(text):
            return ""
        nxt_bounds = _line_bounds(text, pos, pos)
        if nxt_bounds is None:
            return ""
        nxt = _fixed_width_cells(text[pos : nxt_bounds[1]])
        if nxt:
            if header_category(nxt[0]) is not None:
                return ""
            right = nxt[column:]
            if len(nxt) == len(cells) and any(c.isdigit() for cell in right for c in cell):
                return "low"
            # 広い見出し行の次の行で、セルが同数以上・値の列から右の半分以上に数字がある（データの行の
            # 左の語「H1-2 営業CF÷総資産|素     抜き」が空白で割れてセルが増える株の報告の表）
            if (
                len(cells) >= _WIDE_HEADER_CELLS
                and len(nxt) >= len(cells)
                and 2 * sum(any(c.isdigit() for c in cell) for cell in right) >= len(right)
            ):
                return "low"
            return ""
        pos = nxt_bounds[1] + 1
    return ""


def _name_label_code_shape(text: str, h: Hit) -> str:
    """「氏名の見出し語＋名前」が「=」で区切った形のとき、コードの代入・引数らしさを返す。

    - "drop": 値の後ろが、人の名前の後ろには来ないコードの続き（_RE_CODE_AFTER_VALUE）。「÷」（`名前 = "営業利益÷総資産"`）・
      空白に挟まれて数か英字の続く演算子（`名前 = 営業利益 * 2`）・引用符で始まる添字（`名前 = 有効["holder_name"]`）・
      英字のメソッドの呼び出し（`名前 = 表示.fillna("")`）。引用符で囲んだ値は、引用符の中の「÷」だけを見る
    - "low": 閉じていない「(」の中（前 _CALL_LOOKBACK 字を括弧の深さで遡る。関数の引数 `_成績(日次, 名前="ベンチ")`）。
      ログの `更新(氏名=山田太郎)` もこの形なので、落とさずに確度 低 で残す
    - "": 「=」の形でないか、上のどれでもない（`氏名="鈴木一郎"`・`氏名=山田太郎(営業部)`）
    「:」の形（JSON の `"氏名": "山田 太郎（営業部）"`）は見ない。
    """
    i = h.start
    quote = ""
    if i > 0 and text[i - 1] in "\"'":
        quote = text[i - 1]
        i -= 1
    while i > 0 and text[i - 1] in " \t":
        i -= 1
    if i == 0 or text[i - 1] != "=":
        return ""
    m = _RE_CODE_AFTER_VALUE.match(text, h.end)
    if m and (not quote or m.group(0).lstrip(" \t") == "÷"):
        return "drop"  # 引用符で囲んだ値は、引用符の中の「÷」だけを見る（閉じた後ろの `"山田太郎".strip()` は見ない）
    depth = 0
    for c in reversed(text[max(0, i - 1 - _CALL_LOOKBACK) : i - 1]):
        if c in ")]}":
            depth += 1
        elif c in "([{":
            if depth == 0:
                return "low" if c == "(" else ""
            depth -= 1
    return ""


def _id_key_before(text: str, start: int) -> bool:
    """start のすぐ前が英字の ID の項目のキー（「id=」「"user_id": "」）か。日本語の語につながるキー（「会員ID:」）なら False。"""
    m = RE_ID_KEY_BEFORE.search(text, max(0, start - 40), start)
    if m is None:
        return False
    prev = text[m.start() - 1] if m.start() > 0 else ""
    return not (prev and not prev.isascii() and prev.isalnum())


def _drop_false_shapes(text: str, hits: list[Hit]) -> list[Hit]:
    """実物の検査（2026-10-21・ドライブ全体）で多かった、形だけ当たる誤検出を除く。

    - カード番号: 区切りがあるのに普通の並びでないもの（16進のダンプ「3f 32 30 …」の数字だけの組など）。
      確度 高（カードの語・列の見出し）と、カード番号の語があって Luhn が合わない 低 は残す
    - 電話（確度 低 のもの）: 小数の途中から始まる・小数へ続くもの（SVG の座標「0.07612 -0.4056」など）。
      区切りのある携帯などの確度 中 は、「項目1.090-…」のような箇条書きもあるので落とさない
    - 「様」「殿」: 仕様・同様・宮殿のような語と、様式・殿堂のように後ろへ続く語
    以下は 2026-11-02 に同じ検査の結果を見直して足したもの（競馬のデータ・小数の並び・時刻つきの名前）:
    - 手がかり語の無い番号の形（マイナンバー・カード 中・電話 低）: 数字ばかりの並びの中のもの
    - マイナンバー（手がかり語なし）: 小数の並びの途中（「104.4447.1657.9170.6」）・年月日で始まる12桁
    - 和暦の日付（低）: 月日がありえない・英数字の直後の1文字の元号・小数へ続く
    - メールアドレスの形: TLD が実在しない・大文字小文字の混ざり・Java の注釈の形（_email_domain_plausible）
    2026-11-07: 手がかり語の無い番号の形が改行をまたぎ、前後の行が数だけの行のもの（1行に数が1つずつの一覧）・
    16進のダンプの行と OBJ の要素の行の中のもの。マイナンバー（手がかり語なし）のすぐ隣が20桁以上の数字の連続のもの
    （固定長のレコードの0詰めの欄）・URL のパスの中のもの（_in_url_path。クエリの値は残す）。
    カード番号（確度 高 でないもの）の小数の途中のもの。メールアドレスの形の直後に「_＋小文字」が続くもの
    （識別子の途中で TLD が切れた形・_email_before_identifier）。マイナンバー（手がかり語なし）の直前が
    大文字の英字2文字のもの（国の頭のついたコード「JP」＋12桁・_after_country_prefix）。
    「よくある姓＋空白＋名」の名の側が一般の語のもの（_NOT_GIVEN_NAMES）・「氏名の見出し語＋名前」の値に
    「名前」の語を含むもの（引数の説明の文）・「=」の形でコードの代入の続きのもの（関数の引数の中なら 低 に下げる・
    _name_label_code_shape）
    2026-11-08: 「氏名の見出し語＋名前」が固定幅の表の見出し行の隣の見出しのもの（_name_label_in_header_row）
    2026-11-08: マイナンバー（手がかり語なし）が AWS の ARN のアカウント番号の欄のもの（_in_arn_account）
    Google Cloud のプロジェクト番号の置き場のもの（_in_gcp_project_number）
    2026-11-08: カード番号（手がかりなしの 中）のすぐ前が ID の項目のキーのものは 低 に下げる（RE_ID_KEY_BEFORE）
    2026-11-08: 「英語の氏名の見出し語＋よくある姓の名前」にも、コードの代入・引数の見分け（_name_label_code_shape）をかける
    2026-11-16: 書き方の揺れで足した形の誤検出。生年月日の語の近くの「最大1.2.3」「192.168.1.2000」（_birth_date_is_broken）・
    字の番地の「文字コード1」（_aza_tail_not_after_town）・「(当)注文番号 1234567」（_bank_abbrev_not_next）・
    人を指す語の後の会社・施設・地名と欄の語（「契約者 佐藤工業」「契約者 鈴木 名義」）
    """
    out = []
    # 住所の検出の始まり（昇順）と、そこまでの終わりの最大（「氏名の見出し語＋名前」が住所の中から始まるかを引く）
    addrs = sorted((a.start, a.end, bool(_RE_PLACE_WORD.match(a.value))) for a in hits if a.pii_type == "address")
    addr_starts = [s for s, _, _ in addrs]
    addr_max_ends = list(accumulate((e for _, e, _ in addrs), max))
    addr_prefs = [p for _, _, p in addrs]  # 都道府県から始まる住所か
    for h in hits:
        if h.rule.startswith("列見出し"):
            out.append(h)  # 列の見出しで決めたものは値の形で落とさない
            continue
        if (
            h.rule in _BARE_NUMBER_RULES
            and h.confidence != Confidence.HIGH
            and (
                _in_numeric_run(text, h.start, h.end)
                or _across_number_lines(text, h.start, h.end)
                or _in_dump_or_mesh_line(text, h.start)
            )
        ):
            continue
        if h.pii_type == "my_number" and h.rule.startswith("12桁・検査数字一致（手がかり語なし"):
            if (
                _decimal_adjacent(text, h.start, h.end)
                or _RE_DATE_PREFIX_12.fullmatch(_RE_NON_DIGIT.sub("", h.value))
                or _beside_long_digit_run(text, h.start, h.end)
                or _in_url_path(text, h.start, h.end)
                or _in_arn_account(text, h.start, h.end)
                or _in_gcp_project_number(text, h.start, h.end)
                or _after_country_prefix(text, h.start)
            ):
                continue
        elif h.rule == "和暦の日付（生年月日の可能性）":
            if _era_date_is_broken(text, h):
                continue
        elif h.rule == "生年月日の語＋日付":
            if _birth_date_is_broken(text, h):
                continue
        elif h.pii_type == "address" and h.rule.startswith("都道府県＋市区町村＋番地"):
            if _aza_tail_not_after_town(h.value):
                continue
        elif h.rule == "口座の語＋7桁":
            if _bank_abbrev_not_next(text, h):
                continue
        elif h.rule == "氏名の見出し語＋よくある姓の名前" and _RE_PERSON_WORD_BEFORE.search(
            text[max(0, h.start - 6) : h.start]
        ):
            # 人を指す語の後は、姓で始まる会社・施設・地名（「契約者 佐藤工業」「申請者 山口県」）や
            # 書類の欄の語（「契約者 鈴木 名義」）が来やすい。英語の見出し語と同じ語尾で見分ける
            if _RE_NAME_EN_ORG_TAIL.search(h.value):
                continue
            if _RE_SPACE.split(h.value, maxsplit=1)[-1] in (_NOT_GIVEN_NAMES | _NOT_GIVEN_AFTER_PERSON_WORD):
                continue
            if _RE_NAME_EN_ORG_TAIL_WEAK.search(h.value):
                h = replace(h, confidence=Confidence.LOW, rule=h.rule + NAME_EN_ORG_TAIL_NOTE)
        elif h.pii_type == "email":
            if h.rule in (EMAIL_AT_WORD_RULE, EMAIL_KUTEN_RULE):
                pass  # ドメインは _email_at_word_hits・_email_kuten_hits で @ と . に戻して確かめてある
            elif not _email_domain_plausible(h.value):
                h = _email_trim_tail(h)
                if h is None:
                    continue
                if _email_before_identifier(text, h):
                    continue
            elif _email_before_identifier(text, h):
                continue
        elif h.pii_type == "credit_card":
            if (
                h.confidence != Confidence.HIGH
                and "カード番号の語あり" not in h.rule
                and not h.value.isdigit()
                and not _CARD_GROUPS.fullmatch(h.value)
            ):
                continue
            # 小数の途中のもの（数値の表の「0.1234567890123545」の小数部が Luhn に合う・2026-11-07 株のデータ）
            if h.confidence != Confidence.HIGH and _decimal_adjacent(text, h.start, h.end):
                continue
            # すぐ前が ID の項目のキー（ログの「id=<14桁>」）: 識別番号とみなして 低 にする（手がかりなしの 中 だけ）
            if (
                h.confidence == Confidence.MEDIUM
                and h.rule == "Luhn一致・ブランド番号体系一致"
                and _id_key_before(text, h.start)
            ):
                h = replace(h, confidence=Confidence.LOW, rule=h.rule + ID_KEY_NOTE)
        elif h.pii_type == "phone" and h.confidence == Confidence.LOW:
            before = text[max(0, h.start - 2) : h.start]
            after = text[h.end : h.end + 2]
            decimal_before = len(before) == 2 and before[1] == "." and before[0].isdigit()
            if decimal_before and text[max(0, h.start - 4) : h.start] == "+81.":
                decimal_before = False  # 「+81.90-…」の国番号の区切り（小数ではない）
            if decimal_before or (len(after) == 2 and after[0] == "." and after[1].isdigit()):
                continue
        elif h.rule == "よくある姓＋空白＋名":
            # 名の側が一般の語（「松井 約12,600円」「松井 当選 50」「野村 総合バリュー」の証券会社・指数の名前の後の語）
            if _RE_SPACE.split(h.value, maxsplit=1)[-1] in _NOT_GIVEN_NAMES:
                continue
        elif h.rule == "氏名の見出し語＋名前":
            # 説明の文の「名前: 戦略の名前。」「名前: 表示用の名前。」（引数の説明）。人の名前に「名前」の語は入らない。
            # 値は空白の後の語まで取り込む（「名前: 山田太郎 名前: …」の値は「山田太郎 名前」）ので、最初の語だけを見る
            first = _RE_SPACE.split(h.value, maxsplit=1)[0]
            if "名前" in first:
                continue
            # 値が別の欄の見出しの語（「氏名 住所 電話番号」の項目の並び・「ご担当者：氏名、…」）か、一般の語
            if first in _NOT_NAMES_AFTER_LABEL or (
                first not in _KANA_NAMES_LIKE_HEADER and header_category(first) is not None
            ):
                continue
            # 「宛先: 東京都千代田区丸の内1-2-3 山田太郎」の住所の頭（「東京都千代田区丸」）。値と同じ位置から始まる住所の
            # ある値は名前ではない（住所の始まりの順の一覧を二分探索で引く。名前の検出ごとに住所を全部見ると、長い本文で
            # 二乗に遅い）。値より前から始まって値を覆う住所は、住所の式が「／担当：山田太郎／TEL：03-1234」の区切りを
            # またいで伸びたものなので見ない。都道府県なしの住所は、値がよくある姓で始まるなら名前から当たった住所の式の
            # ほうが誤り（「氏名: 市川太郎港区芝1-2-3」の「市川太郎港区」）なので落とさない（「宛先: 千代田区丸の内1-2-3」は落とす）
            j = bisect_left(addr_starts, h.start)
            k = bisect_right(addr_starts, h.start)
            if k > j and (any(addr_prefs[j:k]) or not _RE_SURNAME_WORD.match(h.value)):
                continue
            # 「氏名: 山田太郎 東京都千代田区丸の内…」で空白の後ろの語まで取り込んだ値は、住所の手前で切る
            start, cut = h.start, h.end
            if k < len(addr_starts) and addr_starts[k] < h.end:
                cut = addr_starts[k]
            if text[h.start : h.end] == h.value:
                words = [m for m in _RE_NON_SPACE_RUN.finditer(text, h.start, cut) if _RE_WORD_CHAR.search(m.group())]
                if not words:
                    continue  # 長音・記号だけの値（「氏名: ーーー」の空欄）
                # 語ごとの印: 都道府県で始まる地名（番地が無く住所として当たらない「東京都千代田区」）・会社の語・御中・
                # 部署の語。どれでもなく漢字を含む語が人の名前の語
                kinds = [_label_value_word_kind(m.group()) for m in words]
                if kinds[0] == "place":
                    # 「宛先: 東京都千代田区 山田太郎」は名前の語から始める。名前の語が無ければ地名だけ
                    if "person" not in kinds:
                        continue
                    words = words[kinds.index("person") :]
                    kinds = kinds[kinds.index("person") :]
                    start = words[0].start()
                if kinds[0] in ("org", "dept") and not _RE_HONORIFIC_IN_VALUE.search(h.value):
                    # 「宛先: 株式会社山田商事 総務部 御中」「担当: 三井住友銀行」の会社・部署宛て。後ろに人の名前の語が
                    # あれば残す（「株式会社サンプル 山田太郎」・敬称つき。列の値と同じ）
                    if "person" not in kinds:
                        continue
                elif kinds[0] == "person":
                    # 人の名前の後ろの所属・部署・地名（「担当: 山田太郎 みずほ銀行」「宛先: 山田太郎 御中」「担当: 阿部 総務部」）は、
                    # その語の手前で切る
                    rest = [m for m, kd in zip(words, kinds) if kd in ("org", "dept", "place")]
                    if rest:
                        cut = rest[0].start()
            label_cut = start > h.start or cut < h.end
            if label_cut:
                while cut > start and text[cut - 1].isspace():
                    cut -= 1
                if cut - start < 2:
                    continue  # 切ると1字（「宛名: 山東京都港区…」）。名前の式は2字から
                first = _RE_SPACE.split(text[start:cut], maxsplit=1)[0]
                # 地名の後ろへ移した最初の語にも、一般の語・見出しの語の判定をかけ直す（「宛先: 東京都 窓口」）
                if start > h.start and (
                    "名前" in first
                    or first in _NOT_NAMES_AFTER_LABEL
                    or (first not in _KANA_NAMES_LIKE_HEADER and header_category(first) is not None)
                ):
                    continue
                label_start = h.start
                h = replace(h, value=text[start:cut], start=start, end=cut)
            else:
                label_start = h.start
            # 以下の見出し行・コードの形・物の名前の判定は、見出し語のすぐ後ろ（地名へ移す前の値の始まり）で見る
            at_label = replace(h, start=label_start)
            # 固定幅の表の見出し行（「名前      年率      超過」の「年率」）
            header_row = _name_label_in_header_row(text, at_label)
            if header_row == "drop":
                continue
            if header_row == "low":
                h = replace(h, confidence=Confidence.LOW, rule=h.rule + NAME_IN_HEADER_ROW_NOTE)
            else:
                # コードの日本語の変数への代入・関数の引数（`名前 = 有効["…"]`・`_成績(…, 名前="ベンチ")`）
                shape = _name_label_code_shape(text, at_label)
                if shape == "drop":
                    continue
                if shape == "low":
                    h = replace(h, confidence=Confidence.LOW, rule=h.rule + NAME_IN_CALL_NOTE)
            if h.confidence == Confidence.MEDIUM:
                if _RE_THING_LABEL_BEFORE.search(text, max(0, label_start - 20), label_start):
                    h = replace(h, confidence=Confidence.LOW, rule=h.rule + NAME_LABEL_THING_NOTE)
                elif first == h.value and not label_cut and _RE_NAME_CHAR.match(text, h.end):
                    # 値の字数の上限（8字）で切れて、後ろに仮名・漢字が続く（「氏名：突然送られてくるメールは…」の文）。
                    # 空白の後の語まで取り込んだ値（「氏名：山田太郎 新宿駅前のマンション」）は、切れたのが後ろの語なので下げない
                    h = replace(h, confidence=Confidence.LOW, rule=h.rule + NAME_LABEL_CUT_NOTE)
        elif h.rule in (NAME_LABEL_EN_RULE, NAME_LABEL_EN_ROMAJI_RULE, NAME_LABEL_ROMAJI_RULE):
            # 姓で始まる地名・会社・部署（「name: 石川県」「name: 山田電機」「name: 山田 営業部」）
            if _RE_NAME_EN_ORG_TAIL.search(h.value):
                continue
            # 空白の無い2字は、姓で始まる語（「関東」「原因」「林業」）と見分けられないので 低
            if len(h.value) == 2:
                h = replace(h, confidence=Confidence.LOW, rule=h.rule + NAME_EN_SHORT_NOTE)
            elif _RE_NAME_EN_ORG_TAIL_WEAK.search(h.value):
                h = replace(h, confidence=Confidence.LOW, rule=h.rule + NAME_EN_ORG_TAIL_NOTE)
            # コードの代入の続き（`name = 山田太郎.strip()`）は落とし、関数の引数（`User(name="山田太郎")`）は 低 にする
            shape = _name_label_code_shape(text, h)
            if shape == "drop":
                continue
            if shape == "low":
                h = replace(h, confidence=Confidence.LOW, rule=h.rule + NAME_IN_CALL_NOTE)
        elif h.rule == "よくある姓＋敬称":
            # 「関係者様」は姓の「関」で始まるだけの語。敬称の前がまるごと除外の語なら名前ではない
            # （「田中部長殿」のように姓が前に付いたものは人なので残す）。空白は姓の直後に入りうる（「関 係者様」）ので詰めて比べる
            # （敬称の前のタブ「関係者\t様」も同じく詰める）
            if HONORIFIC_STOP.fullmatch(_RE_SPACE_RUN.sub("", _RE_HONORIFIC_TAIL.sub("", h.value))):
                continue
        elif h.rule == "漢字の名前＋様・殿":
            nxt = text[h.end : h.end + 1]
            # 敬称の前の空白・タブ（「神 様」「連絡先\t様」）は詰め、ひらがなの「さま」と末尾の「先生」は「様」に直して比べる
            w = _RE_SPACE_RUN.sub("", h.value)
            v = w.replace("さま", "様")
            if v.endswith("先生"):
                v = v[:-2] + "様"
            if (
                v[-2:] in _HONORIFIC_WORDS
                or v.endswith(_HONORIFIC_LONG_WORDS)
                or v[-2] in _HONORIFIC_NOT_NAME_END
                or v[:-1].endswith(_HONORIFIC_NOT_NAME_END_WORDS)
                or (nxt and nxt in _HONORIFIC_NOT_AFTER)
                # 「様々」「多様化」（漢字の「様」でしか書かないので、さま・先生を直す前の値で見る）。
                # 「化」は「西園寺先生化学」のように名前の後ろにも来るので「多様」で終わるときだけ
                or (w.endswith("様") and (nxt == "々" or (nxt == "化" and w.endswith("多様"))))
            ):
                continue
        out.append(h)
    return out


# ハッシュ・識別子（git のオブジェクトや pack の名前・SHA-1/SHA-256/MD5・UUID）。16進の数字だけの並びが偶然
# 12桁の検査数字に合うと、マイナンバー等として拾ってしまう（40桁のランダムな16進の約0.15%）。英字を1つ以上含む
# 32文字以上の16進の並び（頭の 0x は許す）と、UUID の形の中で見つけたものは、種類を問わず捨てる
# （数字だけの長い並びは今までどおり扱う）。利用者が足した規則（userrules）の検出は detect を通らないので対象外。
# 頭に 0x の付いた12文字以上の16進（Python の repr の番地「object at 0x000001958895D6D0」・C の16進の数）も捨てる
# （2026-11-07・デバッグのログ1つで 599 件。0x を書いた時点で16進の数で、番号ではない）
_HASH_LIKE = re.compile(
    r"(?<![0-9A-Za-z])(?:"
    r"(?:0[xX])?"
    r"(?:[0-9A-Fa-f]{32,}|[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})"
    r"|0[xX][0-9A-Fa-f]{12,}"
    r")(?![0-9A-Za-z])"
)
# _HASH_LIKE に当たる最も短い並び（「0x」＋12文字）。これより短い本文は並びを探さない
_HASH_LIKE_MIN = 14
# _HASH_LIKE の並びに入りうる文字（英数字と「-」）。並びはこの文字の続く区間（語）をまたがない
_HASH_WORD_CHARS = frozenset("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-")
_HASH_WORD = re.compile(r"[0-9A-Za-z-]+")


def _drop_inside_hash(text: str, hits: list[Hit]) -> list[Hit]:
    """ハッシュ・UUID の並びの中で見つけた検出を除く（検出があるときだけ呼ばれる）。

    本文全体ではなく、検出を含む語（英数字と「-」の続く区間）の中だけで並びを探す。並びの前後は英数字で
    ないことが条件なので、語の外の並びが検出を覆うことはなく、本文全体を探したときと結果は同じ
    （大きなログで本文全体を探すと、検出が数件でも v1.3.0 より 1.4 倍遅くなっていた・2026-11-08）。
    """
    if len(text) < _HASH_LIKE_MIN:
        return hits  # 16進の並び・UUID の入らない短い本文
    out = []
    word = (-1, -1)  # 前の検出で調べた語の区間と、その中の並び
    spans: list[tuple[int, int]] = []
    n = len(text)
    for h in hits:
        if not _HASH_WORD.fullmatch(text, h.start, h.end):
            out.append(h)  # 英数字と「-」以外を含む検出は、並びの中に収まらない
            continue
        if not (word[0] <= h.start and h.end <= word[1]):
            a, b = h.start, h.end
            while a > 0 and text[a - 1] in _HASH_WORD_CHARS:
                a -= 1
            while b < n and text[b] in _HASH_WORD_CHARS:
                b += 1
            word = (a, b)
            spans = []
            if b - a >= _HASH_LIKE_MIN:  # 最も短い並びより短い語に並びは無い
                spans = [m.span() for m in _HASH_LIKE.finditer(text, a, b) if not m.group().replace("-", "").isdigit()]
        if any(s <= h.start and h.end <= e for s, e in spans):
            continue
        out.append(h)
    return out


# 本人確認書類の写しの判別（書類の名前, 書類の名前の語, 一緒に載る語, 一緒に載る語がいくつ要るか）。
# どの語も空白を除いた大文字の文字列で探す。被保険者証・個人番号カードは、案内の文書・申請書の見本にも
# 「記号」「有効期限」などが1つは並びやすいので、一緒に載る語を2つ求める
ID_DOCUMENT_RULES: tuple[tuple[str, tuple[str, ...], tuple[str, ...], int], ...] = (
    ("運転免許証", ("運転免許証",), ("公安委員会", "免許の条件", "交付"), 1),
    ("個人番号カード", ("個人番号カード",), ("有効期限", "電子証明書", "個人番号", "生年月日"), 2),
    ("在留カード", ("在留カード",), ("在留資格", "在留期間", "就労制限"), 1),
    ("健康保険証", ("被保険者証", "資格確認書"), ("保険者番号", "記号", "番号", "資格取得年月日"), 2),
    ("旅券", ("旅券", "PASSPORT"), ("発行年月日", "有効期間満了日", "DATEOFISSUE"), 1),
)


def detect_id_documents(text: str, from_ocr: bool) -> list[Hit]:
    """OCR で読んだ1項目（画像1枚・PDF の1ページ）の文字から、本人確認書類の写しを見分ける。

    書類の名前の語と、その書類に必ず載る語の組み合わせが揃えば、書類ごとに1件（値は書類の名前）を返す。
    OCR で読んだ文字でなければ（from_ocr=False）何も返さない。普通の文書の文字（申込書の見本・説明文の
    「運転免許証の交付を受けた…」）では写しと区別できないため。
    text は normalize 済みであること。位置は書類の名前の語の位置（見つからなければ 0）。
    """
    if not from_ocr or not text:
        return []
    # OCR は文字のあいだに空白を挟むことがあるので、空白を除いてから探す
    compact = re.sub(r"\s+", "", text).upper()
    hits: list[Hit] = []
    for doc, names, companions, need in ID_DOCUMENT_RULES:
        name = next((n for n in names if n in compact), None)
        if name is None:
            continue
        # 書類の名前の語そのものに含まれる語（「個人番号カード」の「個人番号」）は、名前の語を除いた残りで探す
        rest = compact.replace(name, "\0")
        found: list[str] = []
        # 長い語から探して、見つけた語は消す（「保険者番号」の中の「番号」を別の語として二重に数えない）
        for c in sorted(companions, key=len, reverse=True):
            if c in rest:
                found.append(c)
                rest = rest.replace(c, "\0")
        if len(found) < need:
            continue
        companion = "」「".join(found[:need])
        pos = text.upper().find(name)
        start, end = (pos, pos + len(name)) if pos >= 0 else (0, 0)
        hits.append(
            Hit(
                "id_document",
                Confidence.HIGH,
                doc,
                start,
                end,
                f"OCR の文字に「{name}」と「{companion}」があり、本人確認書類の写しとみなした",
            )
        )
    return hits


# Confidence.rank は呼ぶたびに辞書を作るので、検出の並べ替えでは表を引く
_CONF_RANK = {c: c.rank for c in Confidence}


def _dedupe(hits: list[Hit]) -> list[Hit]:
    """同じ種類で範囲が重なるものは、確からしさの高い1件にまとめる。"""
    hits.sort(key=lambda h: (-_CONF_RANK[h.confidence], h.start))
    if any(h.end <= h.start for h in hits):
        # 長さ 0 以下の範囲があると「開始順に並べて隣だけ見る」が成り立たない。実際には起きないが、念のため総当たりで
        kept: list[Hit] = []
        for h in hits:
            if any(k.pii_type == h.pii_type and h.start < k.end and k.start < h.end for k in kept):
                continue
            kept.append(h)
        kept.sort(key=lambda h: h.start)
        return kept
    # 残す検出は種類ごとに互いに重ならない。開始位置の順に並べた配列で二分探索すれば、重なりうるのは
    # 「開始が h.end より前で一番後ろのもの」だけ（終了も開始の順に増えるため）。総当たり（O(n²)）と結果は同じ
    kept = []
    starts: dict[str, list[int]] = {}
    ends: dict[str, list[int]] = {}
    for h in hits:
        ss = starts.setdefault(h.pii_type, [])
        es = ends.setdefault(h.pii_type, [])
        i = bisect_left(ss, h.end)  # 開始が h.end より前のものの数
        if i and es[i - 1] > h.start:
            continue
        j = bisect_left(ss, h.start)
        ss.insert(j, h.start)
        es.insert(j, h.end)
        kept.append(h)
    kept.sort(key=lambda h: h.start)
    return kept


# ---------------------------------------------------------------- マスク


def _mask_digits_keep_last(value: str, keep: int = 4, sep: str = "") -> str:
    """英数字（と漢字・かな）を、末尾の keep 字だけ残して伏せる。sep の字は区切りとして残す。"""
    total = sum(c.isalnum() and c not in sep for c in value)
    shown = 0
    out = []
    for c in value:
        if c.isalnum() and c not in sep:
            if total - shown <= keep:
                out.append(c)
            else:
                out.append("*")
            shown += 1
        else:
            out.append(c)
    return "".join(out)


def mask_value(pii_type: str, value: str) -> str:
    """レポートに載せる形へマスクする（元の値に戻せない程度に隠す）。"""
    v = strip_selectors(value.strip())[0]  # 見えない異体字セレクタを伏せ字1つに数えない
    if not v:
        return v
    if pii_type == "email":
        at = _RE_AT_WORD_SEP.search(v)  # 「taro(at)example.jp」「taro(@)example.jp」は「t***(at)example.jp」
        if at and at.start() > 0:
            return v[:1] + "***" + v[at.start() :]
        local, _, domain = v.partition("@")
        return (local[:1] + "***@" + domain) if domain else v[:1] + "***"
    if pii_type == "postal_code":
        return re.sub(rf"[0-9{_KANJI_DIGITS}]", "*", v[::-1], count=4)[::-1]  # 「〒一〇〇-〇〇〇一」も下4桁を伏せる
    if pii_type in (
        "my_number",
        "credit_card",
        "bank_account",
        "drivers_license",
        "passport",
        "pension",
        "health_insurance",
        "residence_card",
        "resident_code",
        "employment_insurance",
        "member_id",
        "phone",
    ):
        # 英数字が4字以下の短い値（保険証の記号・番号を分けた形の「03」「1」）は、残すと大半が見えるので全部伏せる
        n = len(re.sub(r"[^0-9A-Za-z]", "", v.translate(_KANJI_TO_DIGIT)))  # 漢数字の電話も桁に数える
        # 電話の長音の「ー」は文字の扱いだが、番号の中では区切り（「〇三ー一二三四ー五六七八」）。ほかの種類（口座の
        # 「ミズホ ギンコー」）では伏せたままにする
        return _mask_digits_keep_last(v, 4 if n > 6 else (2 if n > 4 else 0), "ー" if pii_type == "phone" else "")
    if pii_type == "name":
        return v[:1] + "＊" * max(1, min(len(v) - 1, 6))
    if pii_type == "address":
        # 都道府県と市区町村までは残し、町名・番地は伏せる
        m = re.match(rf"((?:{PREFECTURES})?[^0-9０-９\s]{{0,10}}?[市区町村郡])", v)
        head = m.group(1) if m else v[:3]
        return head + "＊＊＊"
    if pii_type == "birthdate":
        m = re.match(r"(.*?(?:年|[/.\-]))", v)
        head = m.group(1) if m else v[:4]
        return head + re.sub(r"[0-9]", "*", v[len(head) :])
    if pii_type in ("gender", "age"):
        return "＊"
    if pii_type == "id_document":
        return v  # 書類の名前（「運転免許証」など）で、個人の値ではない
    if pii_type == "custom":
        # 利用者の規則に当たった値: 数字を含めば番号として末尾だけ残し、ほかは先頭1文字だけ残す。
        # 短い値は、残す分で値の大半（全部）が見えてしまうので、残さずに全部伏せる
        if any(c.isdigit() for c in v):
            n = sum(c.isalnum() for c in v)
            return _mask_digits_keep_last(v, 0 if n <= 4 else (2 if n <= 8 else 4))
        if len(v) <= 2:
            return "＊" * len(v)
        return v[:1] + "＊" * max(1, min(len(v) - 1, 8))
    return v[:2] + "＊" * max(1, min(len(v) - 2, 8))


RE_CONTEXT_DIGITS = re.compile(r"[0-9]")
RE_CONTEXT_WORD = re.compile(r"[一-龥々ぁ-んァ-ヶーｦ-ﾟA-Za-z]+")
# 文脈に残してよい語（見出し語・敬称・助詞など、個人を特定しない語）。これ以外の文字は伏せる
CONTEXT_KEEP = {
    "様",
    "殿",
    "御中",
    "さん",
    "の",
    "は",
    "が",
    "を",
    "に",
    "へ",
    "と",
    "で",
    "も",
    "や",
    "から",
    "まで",
    "TEL",
    "Tel",
    "tel",
    "FAX",
    "Fax",
    "fax",
    "Mail",
    "mail",
    "E",
    "No",
    "NO",
    "電話",
    "電話番号",
    "携帯",
    "携帯電話",
    "自宅",
    "勤務先",
    "連絡先",
    "住所",
    "現住所",
    "氏名",
    "名前",
    "お名前",
    "フリガナ",
    "ふりがな",
    "カナ",
    "番号",
    "メール",
    "メールアドレス",
    "生年月日",
    "誕生日",
    "年齢",
    "性別",
    "郵便番号",
    "口座",
    "口座番号",
    "普通",
    "当座",
    "預金",
    "銀行",
    "支店",
    "カード",
    "カード番号",
    "有効期限",
    "個人番号",
    "マイナンバー",
    "免許証",
    "免許証番号",
    "旅券",
    "パスポート",
    "年金",
    "基礎年金番号",
    "保険証",
    "被保険者番号",
    "記号",
    "在留カード",
    "住民票コード",
    "雇用保険",
    "社員番号",
    "職員番号",
    "会員番号",
    "顧客番号",
    "学籍番号",
    "患者番号",
    "病名",
    "本籍",
    "担当",
    "担当者",
    "宛先",
    "宛名",
    "契約者",
    "申込者",
    "保護者",
    "年",
    "月",
    "日",
    "丁目",
    "番地",
    "号",
    "都",
    "道",
    "府",
    "県",
    "市",
    "区",
    "町",
    "村",
    "郡",
}


def _mask_window(seg: str) -> str:
    """文脈の窓を伏せる。決まった語（見出し語・敬称など）だけを残し、それ以外の文字と数字はすべて伏せる。

    名前・カナ・町名は辞書で見分けきれないので、「伏せる語」ではなく「残す語」を決める方式にしている。
    """
    if not seg:
        return seg
    out = RE_EMAIL.sub("***@***", seg)

    def keep_or_mask(m: re.Match) -> str:
        # 漢字・かなの続いた並び（「東海林一郎さんの連絡先は」）から、残してよい語（2文字以上）だけを切り出し、
        # それ以外は伏せる。見出し語を含むだけの語を丸ごと残さない
        w = m.group(0)
        if w in CONTEXT_KEEP:
            return w
        parts = []
        pos = 0
        for k in RE_CONTEXT_KEEP_IN_WORD.finditer(w):
            if k.start() > pos:
                parts.append("＊" * min(k.start() - pos, 4))
            parts.append(k.group(0))
            pos = k.end()
        if pos < len(w):
            parts.append("＊" * min(len(w) - pos, 4))
        return "".join(parts)

    out = RE_CONTEXT_WORD.sub(keep_or_mask, out)
    return RE_CONTEXT_DIGITS.sub("*", out)


# 語の中から切り出してよい「残す語」（1文字の語は名前の一部と区別できないので切り出さない）
RE_CONTEXT_KEEP_IN_WORD = re.compile(
    "|".join(sorted((re.escape(w) for w in CONTEXT_KEEP if len(w) >= 2), key=len, reverse=True))
)


def masked_context(text: str, start: int, end: int, masked: str, width: int = 20) -> str:
    """検出箇所の前後の文脈。検出値はマスクに置き換え、窓の中の他の個人情報・数字・見出しの後の値も伏せる。"""
    before = _mask_window(text[max(0, start - width) : start])
    after = _mask_window(text[end : end + width])
    s = f"{before}【{masked}】{after}"
    return re.sub(r"\s+", " ", s).strip()
