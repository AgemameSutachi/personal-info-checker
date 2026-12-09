"""形式不明のバイナリに埋まった、BOM の無い UTF-16BE の日本語を生データ走査で拾う試験。

今までの生データ走査は UTF-16LE しか読まず、ビッグエンディアンの日本語（かな漢字）は何も拾えなかった。
乱れた漢字の並びを拾わないこと（陰性対照）も確かめる。名前・住所・番号は試験のために作ったもの。
"""

import inspect
import random

import pytest

from pii_checker import textdecode
from pii_checker.engine import scan_file
from pii_checker.models import ScanOptions, Status

BODY = "氏名：山田太郎\n住所：東京都千代田区丸の内9-9-9\n電話：03-1234-5678\n"


def _binary_with(payload: bytes, pad: bytes = b"") -> bytes:
    """独自形式のバイナリの見本（頭・数の表・末尾の間に payload を挟む）。"""
    head = b"\x89XDT\x00\x01\x02\x03" + bytes(range(32)) * 8
    table = b"".join(i.to_bytes(4, "little") for i in range(512))
    return head + pad + payload + b"\x00\x00\xfe\xff" + table


@pytest.mark.parametrize("pad", [b"", b"\x01", b"\x00\x07\xff"], ids=["ずれ0", "ずれ1", "ずれ3"])
def test_iter_strings_finds_big_endian_japanese(pad):
    data = _binary_with(BODY.encode("utf-16-be"), pad)
    le_only = set(textdecode.iter_strings(data))
    both = set(textdecode.iter_strings(data, big_endian=True))
    assert not any("山田太郎" in s for s in le_only)  # 今までの読み方では拾えない
    assert any("山田太郎" in s for s in both), both
    assert any("千代田区" in s for s in both), both
    assert le_only <= both


def test_chunked_passes_big_endian():
    data = _binary_with(BODY.encode("utf-16-be"))
    reader = iter([data, b""])
    got = list(textdecode.iter_strings_chunked(lambda n: next(reader), big_endian=True))
    assert any("山田太郎" in s for s in got), got


def test_unknown_binary_reports_big_endian_findings(tmp_path):
    p = tmp_path / "record.xdt"
    p.write_bytes(_binary_with(BODY.encode("utf-16-be")))
    item = scan_file(str(p), ScanOptions(temp_dir=str(tmp_path))).items[0]
    assert item.status == Status.PARTIAL, (item.status, item.method)
    assert "UTF-16LE/BE" in item.method, item.method
    assert {"name", "address"} <= set(item.finding_counts), item.finding_counts


def test_big_endian_skips_noise():
    """ASCII・数の表・乱数のバイナリを BE で読んでも、乱れた漢字の並びは拾わない。"""
    rnd = random.Random(20261119)
    samples = [
        b"The quick brown fox 0123456789 0A0B0C0D0E zzzz" * 50,
        b"".join(i.to_bytes(2, "big") for i in range(0x4E00, 0x5E00)),  # 連番（漢字の並びになる）
        bytes(rnd.getrandbits(8) for _ in range(200_000)),
    ]
    for data in samples:
        le_only = set(textdecode.iter_strings(data))
        extra = set(textdecode.iter_strings(data, big_endian=True)) - le_only
        assert not extra, sorted(extra)[:5]


@pytest.mark.parametrize(
    "text, expected",
    [
        ("氏名：山田太郎", True),
        ("電話：03-1234", True),
        ("堀堀堀堀堀堀", False),  # 同じ字の繰り返し
        ("氏名：渡邊太郎", False),  # 第2水準の字（邊）を含む並びは、これだけでは通らない（_be_runs で近さを見る）
        ("氏名：腕太郎", True),  # 第1水準の最後の字（cp932 0x9872）
        ("氏名：弌太郎", False),  # 第2水準の最初の字（cp932 0x989F）
        ("ABCD", False),  # ASCII だけ（LE の1バイトずらしで拾える）
    ],
)
def test_be_plausible(text, expected):
    assert textdecode._be_plausible(text) is expected


@pytest.mark.parametrize(
    "text, expected",
    [
        ("氏名：渡邊太郎", True),  # 第2水準（邊）
        ("髙橋花子様", True),  # NEC・IBM の拡張（髙）
        ("氏名：山田太郎", True),
        ("堀堀堀堀堀堀", False),  # 同じ字の繰り返しは、第2水準を許しても通らない
        ("氏名：丂田一郎", False),  # cp932 に無い漢字（U+4E02）
    ],
)
def test_be_plausible_with_level2(text, expected):
    assert textdecode._be_plausible(text, level1_only=False) is expected


def _be_strings(body: str) -> set[str]:
    return set(textdecode.iter_strings(_binary_with(body.encode("utf-16-be")), big_endian=True))


def test_level2_name_found_near_plain_japanese():
    """第2水準の字を含む名前も、近くに第1水準だけの並び（住所など）があれば拾う。"""
    got = _be_strings("渡邊太郎様\n住所：東京都千代田区丸の内9-9-9\n")
    assert "渡邊太郎様" in got, got
    got = _be_strings("住所：東京都千代田区丸の内9-9-9\n齋藤花子様\n")  # 後ろにあっても拾う
    assert "齋藤花子様" in got, got


def test_level2_name_alone_skipped():
    """近くに第1水準だけの並びが無い第2水準の並びは、乱れた漢字とみなして拾わない（「園陀縅殿」の類）。"""
    assert "園陀縅殿" not in _be_strings("園陀縅殿")
    assert "渡邊太郎様" not in _be_strings("渡邊太郎様")


@pytest.mark.parametrize("gap, expected", [(textdecode.BE_NEAR_CHARS, True), (textdecode.BE_NEAR_CHARS + 1, False)])
@pytest.mark.parametrize("after", [False, True], ids=["前に住所", "後ろに住所"])
def test_level2_near_boundary(gap, expected, after):
    """前後 BE_NEAR_CHARS 字までが近さの内（間は ASCII でない区切りの字で埋める）。"""
    parts = ["住所：東京都千代田区", "\x01" * gap, "渡邊太郎様"]
    got = _be_strings("".join(parts[::-1] if after else parts))
    assert ("渡邊太郎様" in got) is expected, got


def test_level2_runs_do_not_vouch_for_each_other():
    """第2水準を含む並びどうしでは、互いを近さの根拠にしない。"""
    got = _be_strings("渡邊太郎様\n齋藤花子様\n")
    assert not {"渡邊太郎様", "齋藤花子様"} & got, got


def test_chunk_overlap_covers_near_window():
    """分けて読むときの持ち越し（バイト）が前後の近さ（字）を覆う。縮めると塊の境目の近さが見えなくなる。"""
    overlap = inspect.signature(textdecode.iter_strings_chunked).parameters["overlap"].default
    assert overlap >= textdecode.BE_NEAR_CHARS * 2 * 2, overlap


def test_level2_near_across_chunks():
    """分けて読むときも、前の塊の末尾に近い並びを見て拾う。"""
    data = _binary_with("住所：東京都千代田区\n渡邊太郎様\n".encode("utf-16-be"))
    cut = data.index("渡邊".encode("utf-16-be"))
    pieces = iter([data[:cut], data[cut:], b""])
    got = list(textdecode.iter_strings_chunked(lambda n: next(pieces), big_endian=True))
    assert "渡邊太郎様" in got, got


def test_unknown_binary_reports_level2_name(tmp_path):
    p = tmp_path / "record.xdt"
    p.write_bytes(_binary_with("渡邊太郎様\n住所：東京都千代田区丸の内9-9-9\n".encode("utf-16-be")))
    item = scan_file(str(p), ScanOptions(temp_dir=str(tmp_path))).items[0]
    assert {"name", "address"} <= set(item.finding_counts), item.finding_counts


VARIANT_BODY = "山﨑 太郎様\n\U00020bb7田 花子様\n住所：宮﨑県宮﨑市橘通東9-9-9\n"  # 﨑（U+FA11）・𠮷（U+20BB7）


@pytest.mark.parametrize("enc", ["utf-16-le", "utf-8"])
def test_variant_kanji_runs_not_cut(enc):
    """﨑・𠮷 など 一-鿿 の外の漢字で並びが切れず、氏名・住所が元の字のまま拾える。"""
    got = set(textdecode.iter_strings(_binary_with(VARIANT_BODY.encode(enc))))
    assert "山﨑 太郎様" in got, got
    assert "𠮷田 花子様" in got, got
    assert "住所：宮﨑県宮﨑市橘通東9-9-9" in got, got


def test_variant_kanji_runs_cp932():
    """cp932 の﨑（NEC 選定の IBM 拡張の 0xED95 と、IBM 拡張の 0xFAB1 のどちらも）が並びに入る（𠮷 は cp932 に無い）。"""
    body = "山﨑 太郎様\n住所：宮﨑県宮﨑市橘通東9-9-9\n".encode("cp932")
    assert "﨑".encode("cp932") == b"\xed\x95"
    for raw in (body, body.replace(b"\xed\x95", b"\xfa\xb1")):
        got = set(textdecode.iter_strings(_binary_with(raw)))
        assert "山﨑 太郎様" in got, got


def test_variant_kanji_big_endian():
    """BE の読みでは、cp932 にある﨑は第2水準と同じ扱い（近くに第1水準だけの並びがあれば拾う）。
    cp932 に無い𠮷を含む並びは、乱れた並びと見分けられないので拾わない（限界）。"""
    got = _be_strings("山﨑太郎様\n住所：東京都千代田区丸の内9-9-9\n")
    assert "山﨑太郎様" in got, got
    assert "山﨑太郎様" not in _be_strings("山﨑太郎様")
    assert "\U00020bb7田太郎様" not in _be_strings("\U00020bb7田太郎様\n住所：東京都千代田区丸の内9-9-9\n")


@pytest.mark.parametrize(
    "body,expected",
    [
        (
            "氏名：\U00020bb7田太郎 電話：03-1234-5678 住所：東京都千代田区丸の内9-9-9",
            "田太郎 電話：03-1234-5678 住所：東京都千代田区丸の内9-9-9",
        ),
        ("㟢田太郎 東京都千代田区丸の内9-9-9 電話03-1234-5678", "田太郎 東京都千代田区丸の内9-9-9 電話03-1234-5678"),
        ("山﨑太郎 東京都千代田区丸の内9-9-9", "太郎 東京都千代田区丸の内9-9-9"),
        ("住所：宮﨑県宮﨑市橘通東9-9-9", "市橘通東9-9-9"),
    ],
)
def test_variant_kanji_big_endian_keeps_rest_of_line(body, expected):
    """BE の読みで﨑・𠮷・㟢 を含む並びが通らなくても、その字の後ろの住所・電話は前と同じく拾う。"""
    got = _be_strings(body)
    assert expected in got, got


def test_variant_kanji_big_endian_not_counted_twice(tmp_path):
    """BE で﨑を含む並びが近さで通ったら、﨑で切った部分は出さない（同じ住所を二重に数えない）。"""
    body = "山田花子様\n山﨑太郎 東京都千代田区丸の内9-9-9\n"
    got = _be_strings(body)
    assert "山﨑太郎 東京都千代田区丸の内9-9-9" in got, got
    assert "太郎 東京都千代田区丸の内9-9-9" not in got, got
    p = tmp_path / "record.xdt"
    p.write_bytes(_binary_with(body.encode("utf-16-be")))
    item = scan_file(str(p), ScanOptions(temp_dir=str(tmp_path))).items[0]
    assert item.finding_counts.get("address") == 1, item.finding_counts


IVS_BODY = "山崎" + chr(0xE0100) + " 太郎様\n住所：葛" + chr(0xE0100) + "飾区立石9-9-9\n"  # 異体字セレクタ（IVS）


@pytest.mark.parametrize("enc", ["utf-16-le", "utf-8"])
def test_ivs_runs_not_cut(enc, tmp_path):
    """字の後ろの異体字セレクタで並びが切れず、氏名・住所が元の字のまま拾える。"""
    got = set(textdecode.iter_strings(_binary_with(IVS_BODY.encode(enc))))
    assert IVS_BODY.splitlines()[0] in got, got
    assert IVS_BODY.splitlines()[1] in got, got
    p = tmp_path / "record.xdt"
    p.write_bytes(_binary_with(IVS_BODY.encode(enc)))
    item = scan_file(str(p), ScanOptions(temp_dir=str(tmp_path))).items[0]
    assert item.finding_counts.get("name") == 1, item.finding_counts
    assert item.finding_counts.get("address") == 1, item.finding_counts


def test_unknown_binary_reports_variant_kanji(tmp_path):
    p = tmp_path / "record.xdt"
    p.write_bytes(_binary_with(VARIANT_BODY.encode("utf-16-le")))
    item = scan_file(str(p), ScanOptions(temp_dir=str(tmp_path))).items[0]
    assert item.finding_counts.get("name", 0) >= 2, item.finding_counts
    assert "address" in item.finding_counts, item.finding_counts
