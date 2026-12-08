"""写真の情報（EXIF）の検査の試験: 撮影者・説明などの文字を検査し、撮影場所（GPS）は補足に残す。"""

from __future__ import annotations

import io

from PIL import Image

from pii_checker.engine import scan_file
from pii_checker.formats import misc
from pii_checker.models import ScanOptions


def _exif(gps: bool = True, **text) -> Image.Exif:
    exif = Image.Exif()
    if "artist" in text:
        exif[0x013B] = text["artist"]
    if "description" in text:
        exif[0x010E] = text["description"]
    if "xp_author" in text:
        exif[0x9C9D] = text["xp_author"].encode("utf-16-le") + b"\x00\x00"
    if "comment" in text:
        exif.get_ifd(0x8769)[0x9286] = b"UNICODE\x00" + text["comment"].encode("utf-16-le")
    if gps:
        g = exif.get_ifd(0x8825)
        g[1], g[2], g[3], g[4] = "N", (35.0, 40.0, 50.0), "E", (139.0, 46.0, 1.0)
    return exif


def _jpeg(exif: Image.Exif, size=(64, 64)) -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", size, "white").save(buf, "JPEG", exif=exif.tobytes())
    return buf.getvalue()


def test_exif_text_is_scanned_and_gps_is_noted(tmp_path):
    """撮影者・Windows の作成者・ユーザーコメントの文字を検査する。小さな画像・OCR を切っても読む。座標は載せない。"""
    p = tmp_path / "photo.jpg"
    p.write_bytes(
        _jpeg(
            _exif(
                artist="Taro Yamada",
                xp_author="氏名 山田太郎",
                comment="連絡先 電話 090-1234-5678",
                description="顧客 taro.yamada@example.jp",
            )
        )
    )
    res = scan_file(str(p), ScanOptions(temp_dir=str(tmp_path), ocr=False))
    item = res.items[0]
    found = dict(item.finding_counts)
    assert found.get("phone") and found.get("email") and found.get("name"), found
    locations = {f.location for f in item.findings}
    assert {"EXIF ユーザーコメント", "EXIF 説明", "EXIF 作成者"} <= locations, locations
    assert any("EXIF" in n and "4 項目" in n for n in item.notes), item.notes
    assert misc.GPS_NOTE in item.notes
    text = " ".join(item.notes) + " ".join(f.masked_value + f.context for f in item.findings)
    assert "139" not in text and "35.6" not in text  # 座標そのものは明細・補足に載せない


def test_gps_alone_is_not_a_finding(tmp_path):
    """撮影場所だけの写真は検出に数えない（携帯電話の写真のほとんどに入っているため）。補足には残す。"""
    p = tmp_path / "IMG_0001.jpg"
    p.write_bytes(_jpeg(_exif()))
    item = scan_file(str(p), ScanOptions(temp_dir=str(tmp_path), ocr=False)).items[0]
    assert dict(item.finding_counts) == {}
    assert misc.GPS_NOTE in item.notes
    p2 = tmp_path / "no_gps.jpg"
    p2.write_bytes(_jpeg(_exif(gps=False)))
    item = scan_file(str(p2), ScanOptions(temp_dir=str(tmp_path), ocr=False)).items[0]
    assert misc.GPS_NOTE not in item.notes and not any("EXIF" in n for n in item.notes)


def test_heic_exif_is_found_without_opening_image(tmp_path):
    """HEIC は箱の作りをたどらず、EXIF の印を探して読む（画像を開けない PC・OCR を切ったときも読む）。"""
    tiff = _exif(xp_author="氏名 山田太郎").tobytes()  # 先頭が "Exif\0\0" の TIFF
    assert tiff.startswith(b"Exif\x00\x00")
    data = b"\x00\x00\x00\x18ftypheic" + b"\x00" * 200 + b"\x00\x00\x00\x06" + tiff + b"\x00" * 100
    p = tmp_path / "IMG_0002.HEIC"
    p.write_bytes(data)
    item = scan_file(str(p), ScanOptions(temp_dir=str(tmp_path), ocr=False)).items[0]
    assert "OCR を無効" in item.reason  # 画像の文字は読んでいない
    assert dict(item.finding_counts).get("name"), item.finding_counts
    assert misc.GPS_NOTE in item.notes
    assert misc.exif_from_raw(b"\x00\x00\x00\x18ftypheic" + b"\x00" * 64) is None
    p2 = tmp_path / "IMG_0003.HEIC"  # XMP（iPhone の編集・Lightroom が書く）も同じく印で探す
    p2.write_bytes(b"\x00\x00\x00\x18ftypheic" + b"\x00" * 200 + _xmp_packet() + b"\x00" * 100)
    item = scan_file(str(p2), ScanOptions(temp_dir=str(tmp_path), ocr=False)).items[0]
    assert dict(item.finding_counts).get("phone"), item.finding_counts
    assert any("XMP" in n for n in item.notes), item.notes


def test_broken_exif_does_not_stop_scan(tmp_path):
    """壊れた EXIF の塊・おかしな型の値でも落ちない。"""
    broken = misc.exif_from_raw(b"Exif\x00\x00MM\x00*" + b"\xff" * 30)  # 落ちない（読めた分だけ返すか None）
    misc.scan_exif(broken, type("I", (), {"notes": []})(), type("C", (), {"add_text": lambda *a, **k: None})())
    exif = Image.Exif()
    exif[0x013B] = 12345  # 文字でない値
    exif[0x9C9C] = (0x41, 0x00, 0x42, 0x00)  # XP の値が数の並びで来る
    item = type("I", (), {"notes": []})()

    class Col:
        def __init__(self):
            self.texts = []

        def add_text(self, text, location, **kw):
            self.texts.append((location, text))

    col = Col()
    misc.scan_exif(exif, item, col)
    assert col.texts == [("EXIF コメント", "AB")]
    misc.scan_exif(None, item, col)  # EXIF の無い画像


def test_japanese_exif_text_is_decoded():
    """日本語の撮影者（UTF-8・Shift_JIS）を読み直す（PIL は ASCII の型の値を latin-1 で返すため化けていた）。"""
    assert misc._exif_text(0x013B, "山田太郎".encode("utf-8").decode("latin-1")) == "山田太郎"
    assert misc._exif_text(0x013B, "山田太郎".encode("cp932").decode("latin-1")) == "山田太郎"
    assert misc._exif_text(0x013B, "Café Tokyo") == "Café Tokyo"  # 本物の latin-1 はそのまま
    assert misc._exif_text(0x9286, b"ASCII\x00\x00\x00" + "山田".encode("cp932")) == "山田"
    assert misc._exif_text(0x9286, b"JIS\x00\x00\x00\x00\x00" + "山田".encode("cp932")) == "山田"
    assert misc._exif_text(0x9286, b"\x00" * 8 + "山田".encode("utf-8")) == "山田"


def test_japanese_artist_in_jpeg_is_found(tmp_path):
    """撮影者に UTF-8 で書いた「氏名 山田太郎」を、JPEG に入れて読んでも拾う。小さな画像の説明も EXIF を読んだと書く。"""
    exif = Image.Exif()
    exif[0x013B] = "氏名 山田太郎".encode(
        "utf-8"
    )  # PIL は str の日本語を「?」にして書くので、道具と同じくバイト列で書く
    p = tmp_path / "small.jpg"
    p.write_bytes(_jpeg(exif, size=(16, 16)))
    item = scan_file(str(p), ScanOptions(temp_dir=str(tmp_path))).items[0]
    assert dict(item.finding_counts).get("name"), (item.finding_counts, item.method)
    assert item.method.startswith("写真の情報（EXIF）") and "検査不要" in item.method


_XMP = """<?xpacket begin="﻿" id="W5M0MpCehiHzreSzNTczkc9d"?>
<x:xmpmeta xmlns:x="adobe:ns:meta/">
 <rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">
  <rdf:Description rdf:about=""
    xmlns:dc="http://purl.org/dc/elements/1.1/"
    xmlns:photoshop="http://ns.adobe.com/photoshop/1.0/"
    xmlns:xmp="http://ns.adobe.com/xap/1.0/"
    xmlns:Iptc4xmpCore="http://iptc.org/std/Iptc4xmpCore/1.0/xmlns/"
    xmlns:Iptc4xmpExt="http://iptc.org/std/Iptc4xmpExt/2008-02-29/"
    photoshop:AuthorsPosition="営業部 主任"
    xmp:CreatorTool="Example 1.0">
   <dc:creator><rdf:Seq><rdf:li>{creator}</rdf:li></rdf:Seq></dc:creator>
   <Iptc4xmpCore:CreatorContactInfo
     Iptc4xmpCore:CiAdrExtadr="東京都千代田区丸の内9-9-9"
     Iptc4xmpCore:CiEmailWork="taro.yamada@example.jp">
    <Iptc4xmpCore:CiTelWork>090-1234-5678</Iptc4xmpCore:CiTelWork>
   </Iptc4xmpCore:CreatorContactInfo>
   <Iptc4xmpExt:PersonInImage><rdf:Bag><rdf:li>&undefined; 佐藤花子</rdf:li></rdf:Bag></Iptc4xmpExt:PersonInImage>
  </rdf:Description>
 </rdf:RDF>
</x:xmpmeta>
<?xpacket end="w"?>"""


def _xmp_packet(creator: str = "氏名 山田太郎") -> bytes:
    return _XMP.replace("{creator}", creator).encode("utf-8")


def _jpeg_with_xmp(packet: bytes, exif: Image.Exif | None = None, size=(64, 64)) -> bytes:
    """JPEG の先頭（SOI の直後）に XMP の APP1 を入れる（Adobe の道具と同じ形）。"""
    data = _jpeg(exif or Image.Exif(), size)
    body = b"http://ns.adobe.com/xap/1.0/\x00" + packet
    app1 = b"\xff\xe1" + (len(body) + 2).to_bytes(2, "big") + body
    return data[:2] + app1 + data[2:]


def test_xmp_text_is_scanned(tmp_path):
    """XMP の作成者・作成者の連絡先（属性で書く形・要素で書く形）・写っている人を検査する。道具の名前などは読まない。"""
    p = tmp_path / "edited.jpg"
    p.write_bytes(_jpeg_with_xmp(_xmp_packet(), size=(16, 16)))
    item = scan_file(str(p), ScanOptions(temp_dir=str(tmp_path))).items[0]
    found = dict(item.finding_counts)
    assert found.get("phone") and found.get("email") and found.get("name"), found
    locations = {f.location for f in item.findings}
    assert {"XMP 作成者", "XMP 作成者の連絡先"} <= locations, locations
    assert any("XMP" in n and "4 項目" in n for n in item.notes), item.notes
    assert item.method.startswith("写真の情報（XMP）") and "検査不要" in item.method
    fields = dict(misc.xmp_fields(_xmp_packet()))
    assert fields["作成者の連絡先"].splitlines() == [
        "住所：東京都千代田区丸の内9-9-9",
        "メール：taro.yamada@example.jp",
        "電話：090-1234-5678",
    ]
    assert "佐藤花子" in fields["写っている人"]  # 定義の無い実体の参照があっても読める（展開はしない）
    assert "Example" not in " ".join(fields.values())


def test_xmp_and_exif_with_same_value_are_counted_once(tmp_path):
    """EXIF と XMP の両方に同じ撮影者を書く道具が多い。同じ値は EXIF の1件だけと数える。"""
    exif = Image.Exif()
    exif[0x9C9D] = "氏名 山田太郎".encode("utf-16-le") + b"\x00\x00"
    p = tmp_path / "both.jpg"
    p.write_bytes(_jpeg_with_xmp(_xmp_packet("氏名 山田太郎"), exif, size=(16, 16)))
    item = scan_file(str(p), ScanOptions(temp_dir=str(tmp_path))).items[0]
    names = [f.location for f in item.findings if f.pii_type == "name"]
    assert names == ["EXIF 作成者", "XMP 写っている人"], (names, item.finding_counts)  # 山田太郎は EXIF の1件だけ
    assert item.method.startswith("写真の情報（EXIF・XMP）"), item.method


def test_xmp_in_png_and_broken_packets(tmp_path):
    """PNG（iTXt）の XMP も読む。壊れた塊・閉じていない塊・XMP でない XML で落ちない。"""
    from PIL.PngImagePlugin import PngInfo

    info = PngInfo()
    info.add_itxt("XML:com.adobe.xmp", _xmp_packet().decode("utf-8"))
    buf = io.BytesIO()
    Image.new("RGB", (64, 64), "white").save(buf, "PNG", pnginfo=info)
    p = tmp_path / "edited.png"
    p.write_bytes(buf.getvalue())
    item = scan_file(str(p), ScanOptions(temp_dir=str(tmp_path), ocr=False)).items[0]
    assert dict(item.finding_counts).get("phone"), item.finding_counts
    assert misc.xmp_fields(b"<x:xmpmeta><<<>>") == []
    assert misc._xmp_packets(b"..<x:xmpmeta xmlns:x='adobe:ns:meta/'>") == []  # 閉じていない
    assert misc.xmp_fields(b"<x:xmpmeta xmlns:x='adobe:ns:meta/'><a>090-1234-5678</a></x:xmpmeta>") == []


_FACES = """<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">
 <rdf:Description rdf:about="" xmlns:dc="http://purl.org/dc/elements/1.1/"
   xmlns:MP="http://ns.microsoft.com/photo/1.2/" xmlns:MPRI="http://ns.microsoft.com/photo/1.2/t/RegionInfo#"
   xmlns:MPReg="http://ns.microsoft.com/photo/1.2/t/Region#"
   xmlns:mwg-rs="http://www.metadataworkinggroup.com/schemas/regions/">
  <dc:creator><rdf:Seq><rdf:li>Canon Inc.</rdf:li></rdf:Seq></dc:creator>
  <dc:rights><rdf:Alt><rdf:li xml:lang="x-default">株式会社サンプル</rdf:li></rdf:Alt></dc:rights>
  <MP:RegionInfo rdf:parseType="Resource"><MPRI:Regions><rdf:Bag>
   <rdf:li MPReg:PersonDisplayName="山田太郎" MPReg:Rectangle="0.1, 0.1, 0.2, 0.2"/>
  </rdf:Bag></MPRI:Regions></MP:RegionInfo>
  <mwg-rs:Regions rdf:parseType="Resource"><mwg-rs:RegionList><rdf:Bag>
   <rdf:li><rdf:Description mwg-rs:Name="佐藤花子" mwg-rs:Type="Face"/></rdf:li>
   <rdf:li><rdf:Description mwg-rs:Name="ポチ" mwg-rs:Type="Pet"/></rdf:li>
   <rdf:li rdf:parseType="Resource"><mwg-rs:Name>タマ</mwg-rs:Name><mwg-rs:Type>Pet</mwg-rs:Type></rdf:li>
  </rdf:Bag></mwg-rs:RegionList></mwg-rs:Regions>
 </rdf:Description></rdf:RDF></x:xmpmeta>""".encode("utf-8")


def test_xmp_face_tags_are_names_but_creators_are_not(tmp_path):
    """顔のタグ（Windows のフォト・Lightroom）の姓名だけの値は名前として拾う。動物の領域は読まない。
    作成者・著作権の会社名は名前にしない（氏名の列とみなすと会社名まで名前になる）。"""
    fields = misc.xmp_fields(_FACES)
    assert ("写っている人", "山田太郎") in fields and ("写っている人", "佐藤花子") in fields, fields
    assert not any(v in ("ポチ", "タマ") for _, v in fields), fields
    p = tmp_path / "faces.jpg"
    p.write_bytes(_jpeg_with_xmp(_FACES, size=(16, 16)))
    item = scan_file(str(p), ScanOptions(temp_dir=str(tmp_path))).items[0]
    names = sorted(f.location for f in item.findings if f.pii_type == "name")
    assert names == ["XMP 写っている人", "XMP 写っている人"], (names, item.finding_counts)
    assert any("（作成者・著作権・写っている人）" in n for n in item.notes), item.notes


def test_xmp_face_tag_placeholders_are_not_names():
    """顔のタグの定型（Unknown・Person 1・不明）・文のような値は氏名の列とみなさない。顔でない領域（Focus）は読まない。"""
    for v in (
        "Unknown",
        "Person 1",
        "face 2",
        "人物1",
        "不明",
        "匿名",
        "運動会で撮った写真です。",
        "家族旅行の集合写真の右から二番目",
    ):
        assert not misc._person_name_like(v), v
    for v in ("山田太郎", "山田 太郎", "Taro Yamada"):
        assert misc._person_name_like(v), v
    focus = _FACES.replace(
        b'mwg-rs:Name="\xe4\xbd\x90\xe8\x97\xa4\xe8\x8a\xb1\xe5\xad\x90" mwg-rs:Type="Face"',
        b'mwg-rs:Name="X" mwg-rs:Type="Focus"',
    )
    assert ("写っている人", "X") not in misc.xmp_fields(focus)


def test_xmp_in_other_containers(tmp_path):
    """圧縮した PNG の iTXt（PIL が解いたもの）・TIFF（700 番）・WebP の XMP も読む。"""
    from PIL.PngImagePlugin import PngInfo

    packet = _xmp_packet()
    info = PngInfo()
    info.add_itxt("XML:com.adobe.xmp", packet.decode("utf-8"), zip=True)
    buf = io.BytesIO()
    Image.new("RGB", (16, 16), "white").save(buf, "PNG", pnginfo=info)
    assert b"<x:xmpmeta" not in buf.getvalue()  # バイト列のままでは探せない
    (tmp_path / "zipped.png").write_bytes(buf.getvalue())
    buf = io.BytesIO()
    Image.new("RGB", (16, 16), "white").save(buf, "TIFF", tiffinfo={700: packet})
    (tmp_path / "photo.tif").write_bytes(buf.getvalue())
    buf = io.BytesIO()
    Image.new("RGB", (16, 16), "white").save(buf, "WEBP", xmp=packet)
    (tmp_path / "photo.webp").write_bytes(buf.getvalue())
    for name in ("zipped.png", "photo.tif", "photo.webp"):
        item = scan_file(str(tmp_path / name), ScanOptions(temp_dir=str(tmp_path))).items[0]
        assert dict(item.finding_counts).get("phone"), (name, item.finding_counts, item.reason)


def _jpeg_with_extended_xmp(main: bytes, extended: bytes, pieces: int, guid: bytes = b"0" * 32) -> bytes:
    """本体の XMP の後ろに、Extended XMP を pieces 個の APP1 に分けて入れた JPEG（区切りは後ろから入れて順を崩す）。"""
    data = _jpeg_with_xmp(main, size=(16, 16))
    step = -(-len(extended) // pieces)
    segs = []
    for off in range(0, len(extended), step):
        body = (
            misc._XMP_EXT_SIG
            + guid
            + len(extended).to_bytes(4, "big")
            + off.to_bytes(4, "big")
            + extended[off : off + step]
        )
        segs.append(b"\xff\xe1" + (len(body) + 2).to_bytes(2, "big") + body)
    at = data.index(b"\xff\xe1", 2)
    at += 2 + int.from_bytes(data[at + 2 : at + 4], "big")  # 本体の XMP の APP1 の後ろ
    return data[:at] + b"".join(reversed(segs)) + data[at:]


def test_extended_xmp_in_jpeg_is_reassembled(tmp_path):
    """JPEG の Extended XMP（64KB を超えて APP1 に分けたもの）を組み直して読む。区切りの順が崩れていても読む。"""
    main = (
        b'<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
        b'<rdf:Description xmlns:xmpNote="http://ns.adobe.com/xmp/note/" xmpNote:HasExtendedXMP="'
        + b"0" * 32
        + b'"/></rdf:RDF></x:xmpmeta>'
    )
    extended = _xmp_packet().replace(b"<?xpacket end", b"<!-- " + b"x" * 70000 + b" --><?xpacket end")
    extended = extended[extended.index(b"<x:xmpmeta") : extended.index(b"</x:xmpmeta>") + len(b"</x:xmpmeta>")]
    data = _jpeg_with_extended_xmp(main, extended, pieces=3)
    assert len(misc._xmp_packets(data)) >= 1
    assert not misc.xmp_fields(misc._xmp_packets(misc._jpeg_extended_xmp(data)[0])[0])  # 本体には項目が無い
    p = tmp_path / "extended.jpg"
    p.write_bytes(data)
    item = scan_file(str(p), ScanOptions(temp_dir=str(tmp_path))).items[0]
    found = dict(item.finding_counts)
    assert found.get("phone") and found.get("email") and found.get("name"), (found, item.notes)
    assert "XMP 作成者の連絡先" in {f.location for f in item.findings}


def test_extended_xmp_limits_and_non_jpeg():
    """JPEG でないもの・区切りの無いものはそのまま。全体の長さが上限を超える区切りは読まない（区切りは埋める）。"""
    plain = _jpeg_with_xmp(_xmp_packet(), size=(16, 16))
    assert misc._jpeg_extended_xmp(plain) == (plain, [])
    assert misc._jpeg_extended_xmp(b"PNG" + misc._XMP_EXT_SIG) == (b"PNG" + misc._XMP_EXT_SIG, [])
    seg_body = misc._XMP_EXT_SIG + b"1" * 32 + (misc._XMP_MAX + 1).to_bytes(4, "big") + bytes(4) + b"<x:xmpmeta>"
    big = plain[:2] + b"\xff\xe1" + (len(seg_body) + 2).to_bytes(2, "big") + seg_body + plain[2:]
    cleaned, packets = misc._jpeg_extended_xmp(big)
    assert packets == [] and len(cleaned) == len(big) and misc._XMP_EXT_SIG not in cleaned


def test_xmp_packets_skip_oversized_and_dedupe():
    """大きすぎる塊は飛ばして後ろの塊を読む。属性と要素に同じ値を書いても1項目と数える。"""
    big = b"<x:xmpmeta>" + b" " * (misc._XMP_MAX + 1) + b"</x:xmpmeta>"
    packet = _xmp_packet()
    inner = packet[packet.index(b"<x:xmpmeta") : packet.index(b"</x:xmpmeta>") + len(b"</x:xmpmeta>")]
    assert misc._xmp_packets(big + packet) == [inner]
    twice = (
        b'<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
        b'<rdf:Description xmlns:photoshop="http://ns.adobe.com/photoshop/1.0/" photoshop:Credit="ABC">'
        b"<photoshop:Credit>ABC</photoshop:Credit></rdf:Description></rdf:RDF></x:xmpmeta>"
    )
    assert misc.xmp_fields(twice) == [("クレジット", "ABC")]


def test_utf16_and_utf32_xmp_is_read(tmp_path):
    """UTF-16・UTF-32（両方のバイト順）で書いた XMP も読む（JPEG の APP1・TIFF の 700 番・HEIC の印探し）。
    UTF-8 に直して返し、並びはファイルの中の位置の順・上限の数まで。消す対処のあとには残らない。"""
    from pii_checker import remedy_photo

    text = _xmp_packet().decode("utf-8")
    inner = _xmp_packet()
    inner = inner[inner.index(b"<x:xmpmeta") : inner.index(b"</x:xmpmeta>") + len(b"</x:xmpmeta>")]
    for enc in ("utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"):
        packet = text.encode(enc)
        assert b"<x:xmpmeta" not in packet  # UTF-8 の印では探せない
        assert misc._xmp_packets(b"\x01" + packet) == [inner], enc  # 奇数の位置でも探せる
        jpeg = _jpeg_with_xmp(packet, size=(16, 16))
        p = tmp_path / f"{enc}.jpg"
        p.write_bytes(jpeg)
        item = scan_file(str(p), ScanOptions(temp_dir=str(tmp_path))).items[0]
        found = dict(item.finding_counts)
        assert found.get("phone") and found.get("email") and found.get("name"), (enc, found)
        assert "XMP 作成者の連絡先" in {f.location for f in item.findings}, enc
        stripped, _ = remedy_photo.strip_jpeg(jpeg)
        assert misc._xmp_packets(stripped) == [], enc
    packet = text.encode("utf-16-le")
    buf = io.BytesIO()
    Image.new("RGB", (16, 16), "white").save(buf, "TIFF", tiffinfo={700: packet})
    (tmp_path / "utf16.tif").write_bytes(buf.getvalue())
    heic = b"\x00\x00\x00\x18ftypheic" + b"\x00" * 200 + text.encode("utf-16-be") + b"\x00" * 100
    (tmp_path / "utf16.heic").write_bytes(heic)
    for name in ("utf16.tif", "utf16.heic"):
        item = scan_file(str(tmp_path / name), ScanOptions(temp_dir=str(tmp_path), ocr=False)).items[0]
        assert dict(item.finding_counts).get("phone"), (name, item.finding_counts, item.reason)
    # 書き方の違う塊が混じっても、ファイルの中の位置の順に上限の数まで返す
    a = b'<x:xmpmeta xmlns:x="adobe:ns:meta/" a="1"/></x:xmpmeta>'
    b = '<x:xmpmeta xmlns:x="adobe:ns:meta/" b="2"/></x:xmpmeta>'
    mixed = b.encode("utf-16-le") + a + b.replace("2", "3").encode("utf-32-be")
    assert misc._xmp_packets(mixed) == [b.encode("utf-8"), a, b.replace("2", "3").encode("utf-8")]
    assert misc._xmp_packets(mixed, limit=1) == [b.encode("utf-8")]
    big = "<x:xmpmeta>" + " " * misc._XMP_MAX + "</x:xmpmeta>"
    assert misc._xmp_packets(big.encode("utf-16-le")) == []  # 大きすぎる塊は読まない


def test_small_big_endian_xmp_is_not_read_shifted():
    """1バイトずれた読み（BE の文を LE として読む）は、かな・漢字もほとんど読める字になるので、それだけでは見分けられない。
    xpacket の包みの有る無しどちらでも、名前1つの小さな塊を正しい向きで読む（ずれた読みは名前の直前の「>」を食う）。"""
    names = ["佐藤花子", "さとう はなこ", "鈴木一郎", "高橋", "ﾔﾏﾀﾞﾀﾛｳ", "Иван Петров"]
    names += [s + g for s in ("佐藤", "田中", "伊藤", "渡辺", "山本") for g in ("花子", "健太", "美咲", "翔太")]
    # ASCII の字のすぐ後ろに日本語が続く値は、ずれた読みでも XML が崩れないので、BOM のある包みでだけ見分けられる
    after_ascii = ["Mr.山田", "No.1 佐藤花子", "a山"]
    for name in names + after_ascii:
        bare = (
            '<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
            '<rdf:Description xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:creator><rdf:Seq><rdf:li>'
            f"{name}</rdf:li></rdf:Seq></dc:creator></rdf:Description></rdf:RDF></x:xmpmeta>"
        )
        wrapped = '<?xpacket begin="﻿" id="W5M0MpCehiHzreSzNTczkc9d"?>' + bare + '<?xpacket end="w"?>'
        exiftool = "<?xpacket begin='﻿' id='W5M0MpCehiHzreSzNTczkc9d'?>\n" + bare + "<?xpacket end='w'?>"
        for text in (wrapped, exiftool) if name in after_ascii else (bare, wrapped, exiftool):
            for enc in ("utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"):
                packets = misc._xmp_packets(b"\x00\x00" + text.encode(enc) + b"\x00\x00")
                assert [misc.xmp_fields(p) for p in packets] == [[("作成者", name)]], (name, enc, text[:9])


def test_gps_photos_are_counted_in_summary(tmp_path):
    """撮影場所のある写真の枚数を集計と判定の文に出す（検出には数えないので、判定は「検出なし」のまま）。"""
    from pii_checker import runner, verdict
    from pii_checker.models import GPS_NOTE_MARK
    from pii_checker.store import Store

    assert misc.GPS_NOTE.startswith(GPS_NOTE_MARK)
    folder = tmp_path / "photos"
    folder.mkdir()
    (folder / "a.jpg").write_bytes(_jpeg(_exif()))
    (folder / "b.jpg").write_bytes(_jpeg(_exif()))
    (folder / "c.jpg").write_bytes(_jpeg(_exif(gps=False)))
    store = Store(str(tmp_path / "jobs.sqlite3"))
    job = store.create_job([str(folder)], ScanOptions(temp_dir=str(tmp_path), ocr=False))
    r = runner.JobRunner(store, job, workers=1)
    r.start()
    r.wait(180)
    summary = store.summary(job)
    assert summary["gps_photos"] == 2
    v = verdict.decide(summary, store.job(job)["state"])
    assert any("撮影場所（GPS）が記録された写真 2 件" in line for line in v.detail), v.detail
    assert summary["files_with_findings"] == 0
    from pii_checker import report

    rows = dict(report.overview_rows(store.job(job), summary))
    assert rows["撮影場所（GPS）が記録された写真（検出には数えない）"] == 2
    # 0 枚なら判定の文には出さない（集計の行は 0 で出る）。判定の段階は GPS の有無で変えない
    v0 = verdict.decide({**summary, "gps_photos": 0}, store.job(job)["state"])
    assert not any("撮影場所" in line for line in v0.detail), v0.detail
    assert v.level == v0.level and v.level != "found", (v.level, v0.level)


def _ext_seg(guid: bytes, total: int, offset: int, chunk: bytes) -> bytes:
    """Extended XMP の区切り1つ（APP1）を作る。"""
    body = misc._XMP_EXT_SIG + guid + total.to_bytes(4, "big") + offset.to_bytes(4, "big") + chunk
    return b"\xff\xe1" + (len(body) + 2).to_bytes(2, "big") + body


def _with_segs(segs: list[bytes]) -> bytes:
    """XMP の無い小さな JPEG の頭（SOI の直後）に区切りを入れる。"""
    plain = _jpeg_with_xmp(_xmp_packet(), size=(16, 16))
    return plain[:2] + b"".join(segs) + plain[2:]


def _fragment(text: bytes) -> bytes:
    """欠けた塊の読める部分を包んだ形（_xmp_fragments が返すもの）。"""
    return misc._XMP_FRAGMENT_HEAD + text + misc._XMP_FRAGMENT_TAIL


def test_extended_xmp_guid_limit_and_bad_offsets():
    """GUID は5つ目からも上限の数まで読む。全体の長さをはみ出す位置の区切り・40バイト以下の短い区切りは中身を読まず埋める。"""
    guids = [f"{i:032d}".encode() for i in range(misc._XMP_EXT_MAX_GUIDS + 1)]
    data = _with_segs([_ext_seg(g, 4, 0, b"ab" + g[-2:]) for g in guids])
    cleaned, packets = misc._jpeg_extended_xmp(data)
    assert misc._XMP_EXT_MAX_GUIDS > 4
    assert packets == [b"ab" + g[-2:] for g in guids[: misc._XMP_EXT_MAX_GUIDS]]
    assert misc._XMP_EXT_SIG not in cleaned and len(cleaned) == len(data)
    # 位置が全体の長さをはみ出す区切りは捨て、残った部分だけを読む
    data = _with_segs([_ext_seg(b"a" * 32, 6, 0, b"abc"), _ext_seg(b"a" * 32, 6, 4, b"xyz")])
    assert misc._jpeg_extended_xmp(data)[1] == [b"abc   ", _fragment(b"abc")]
    # 頭（GUID・長さ・位置）だけで中身の無い区切りは読まないが埋める
    short = misc._XMP_EXT_SIG + b"b" * 32 + bytes(8)
    data = _with_segs([b"\xff\xe1" + (len(short) + 2).to_bytes(2, "big") + short])
    cleaned, packets = misc._jpeg_extended_xmp(data)
    assert packets == [] and misc._XMP_EXT_SIG not in cleaned


def test_extended_xmp_known_guid_after_limit_is_read():
    """GUID の数が上限に届いた後でも、既に読んだ GUID の続きの区切りは組み直しに加える（上限を超えた新しい GUID は読まない）。"""
    guids = [bytes([65 + i]) * 32 for i in range(misc._XMP_EXT_MAX_GUIDS)]
    segs = [_ext_seg(g, 4, 0, b"ab") for g in guids]
    segs.append(_ext_seg(b"z" * 32, 4, 0, b"zzzz"))
    segs += [_ext_seg(g, 4, 2, b"cd") for g in guids]
    assert misc._jpeg_extended_xmp(_with_segs(segs))[1] == [b"abcd"] * misc._XMP_EXT_MAX_GUIDS


def test_extended_xmp_after_image_data_and_truncation():
    """画像のデータ（SOS）・終わり（EOI）より後ろの区切りも、区切りの印を探して読む（埋める）。
    途中で切れたファイル・一部の区切りが欠けた塊でも落ちず、欠けた塊は続いた部分ごとに読む。"""
    plain = _jpeg_with_xmp(_xmp_packet(), size=(16, 16))
    sos = plain.index(b"\xff\xda")
    sos_end = sos + 2 + int.from_bytes(plain[sos + 2 : sos + 4], "big")
    after = plain[:sos_end] + _ext_seg(b"c" * 32, 3, 0, b"abc") + plain[sos_end:]
    cleaned, packets = misc._jpeg_extended_xmp(after)
    assert packets == [b"abc"] and misc._XMP_EXT_SIG not in cleaned and len(cleaned) == len(after)
    # EOI の後ろ（決まりに反して後ろに足した続き・MPO の2枚目）。前の区切りと同じ GUID なら1つに組み直す
    after_eoi = _with_segs([_ext_seg(b"c" * 32, 6, 0, b"abc")]) + _ext_seg(b"c" * 32, 6, 3, b"def")
    assert misc._jpeg_extended_xmp(after_eoi)[1] == [b"abcdef"]
    # 印の前が区切りの頭（0xFFE1）でないもの・長さがファイルの終わりを越えるものは読まず、そのまま
    loose = plain + b"\x00\x00\x00\x00" + misc._XMP_EXT_SIG + b"c" * 32 + bytes(8) + b"abc"
    assert misc._jpeg_extended_xmp(loose) == (loose, [])
    seg = _ext_seg(b"d" * 32, 3, 0, b"abc")
    for cut in (plain[:2] + seg[:-2], plain + seg[:-2]):
        assert misc._jpeg_extended_xmp(cut) == (cut, [])
    # 2つに分けた片方だけ: 欠けた所を空白で埋めた全体と、読める側の部分を包んだものを読む
    half = _with_segs([_ext_seg(b"e" * 32, 8, 4, b"wxyz")])
    assert misc._jpeg_extended_xmp(half)[1] == [b"    wxyz", _fragment(b"wxyz")]
    # 部分の境目で切れた文字（UTF-8 の途中）は捨てる。続いた区切りは1つの部分にまとめる
    kana = "あい".encode()
    split = _with_segs(
        [_ext_seg(b"f" * 32, 20, 0, kana[:4]), _ext_seg(b"f" * 32, 20, 4, kana[4:]), _ext_seg(b"f" * 32, 20, 10, b"z")]
    )
    assert misc._jpeg_extended_xmp(split)[1][1:] == [_fragment(kana), _fragment(b"z")]
    # 部分の数は上限まで
    many = _with_segs([_ext_seg(b"g" * 32, 400, i * 2, b"q") for i in range(misc._XMP_EXT_MAX_RUNS + 5)])
    assert len(misc._jpeg_extended_xmp(many)[1]) == 1 + misc._XMP_EXT_MAX_RUNS
    # 包んでも _XMP_MAX に収まる長さまでにする（4MB ちょうどの塊の頭の1バイトだけが欠けても読む）
    body = b"<photoshop:Credit>a</photoshop:Credit>".ljust(misc._XMP_MAX - 1)
    step = 65000
    big = _with_segs([_ext_seg(b"h" * 32, misc._XMP_MAX, 1 + o, body[o : o + step]) for o in range(0, len(body), step)])
    _, packets = misc._jpeg_extended_xmp(big)
    assert len(packets) == 2 and len(packets[1]) <= misc._XMP_MAX
    assert ("クレジット", "a") in misc.xmp_fields(misc._xmp_packets(packets[1])[0])
    # 切る所が日本語の字の途中に来ても、部分の頭の値は読む
    room = misc._XMP_MAX - len(misc._XMP_FRAGMENT_HEAD) - len(misc._XMP_FRAGMENT_TAIL)
    for shift in range(3):
        head = "<photoshop:Credit>山田</photoshop:Credit>".encode()
        body = (head + b" " * (room - len(head) - shift) + "あ".encode() * 4).ljust(misc._XMP_MAX - 10)
        segs = [_ext_seg(b"j" * 32, misc._XMP_MAX, 10 + o, body[o : o + step]) for o in range(0, len(body), step)]
        packets = misc._jpeg_extended_xmp(_with_segs(segs))[1]
        assert ("クレジット", "山田") in misc.xmp_fields(misc._xmp_packets(packets[1])[0]), shift


def _long_xmp() -> bytes:
    """長い編集の記録の間に個人情報を3か所に散らした、Adobe の道具の形の Extended XMP。"""
    hist = "".join(
        f'<rdf:li stEvt:action="saved" stEvt:instanceID="xmp.iid:{i:032x}" stEvt:when="2020-01-01T00:00:00"/>'
        for i in range(300)
    )
    return (
        '<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
        '<rdf:Description rdf:about="" xmlns:dc="http://purl.org/dc/elements/1.1/"'
        ' xmlns:photoshop="http://ns.adobe.com/photoshop/1.0/" xmlns:xmpMM="http://ns.adobe.com/xap/1.0/mm/"'
        ' xmlns:stEvt="http://ns.adobe.com/xap/1.0/sType/ResourceEvent#">'
        "<dc:creator><rdf:Seq><rdf:li>先頭 花子</rdf:li></rdf:Seq></dc:creator>"
        f"<xmpMM:History><rdf:Seq>{hist}</rdf:Seq></xmpMM:History>"
        "<photoshop:Credit>真ん中 太郎</photoshop:Credit>"
        f"<xmpMM:History><rdf:Seq>{hist}</rdf:Seq></xmpMM:History>"
        '<rdf:Description photoshop:Headline="末尾 次郎"/>'
        "</rdf:Description></rdf:RDF></x:xmpmeta>"
    ).encode()


def _read_extended(data: bytes) -> list[tuple[str, str]]:
    """scan_xmp と同じ順で、Extended XMP の組み直しから読める項目を返す。"""
    fields = []
    for packet in misc._jpeg_extended_xmp(data)[1]:
        for p in misc._xmp_packets(packet):
            fields += [f for f in misc.xmp_fields(p) if f not in fields]
    return fields


def test_extended_xmp_fragment_survives_any_cut():
    """頭の区切りが欠けた塊は、切れた位置がどこでも（開きの無い閉じ札・札の名前の途中・属性の途中から始まっても）、
    後ろの項目を読む。宣言のある頭が欠けても、決まった接頭辞の項目は読む。"""
    x = _long_xmp()
    credit = x.index(b"<photoshop:Credit>")
    guid = b"C" * 32
    for cut in range(credit - 200, credit + 1, 7):
        data = _with_segs([_ext_seg(guid, len(x), cut, x[cut:])])
        fields = _read_extended(data)
        assert ("クレジット", "真ん中 太郎") in fields and ("見出し", "末尾 次郎") in fields, (cut, fields)
    # 閉じ札がいくつ並んでも（頭の札が全部欠けても）包みが閉じない
    for text in (
        b"x</rdf:li></rdf:Seq></dc:subject><photoshop:Credit>\xe5\xb1\xb1\xe7\x94\xb0</photoshop:Credit>",
        b"oshop:Credit>a</photoshop:Credit></rdf:Seq></xmpMM:History></rdf:Description></rdf:RDF>"
        b'<rdf:RDF><rdf:Description photoshop:Credit="\xe5\xb1\xb1\xe7\x94\xb0"/>',
    ):
        fields = [f for p in misc._xmp_packets(_fragment(text)) for f in misc.xmp_fields(p)]
        assert ("クレジット", "山田") in fields, (text, fields)


def test_extended_xmp_missing_middle_keeps_the_rest():
    """真ん中の区切りが欠けても、残った区切りの項目は全部読む（欠けた区切りの中の項目だけを落とす）。"""
    x = _long_xmp()
    step = 8000
    chunks = [(o, x[o : o + step]) for o in range(0, len(x), step)]
    guid = b"M" * 32
    want = {("作成者", "先頭 花子"), ("クレジット", "真ん中 太郎"), ("見出し", "末尾 次郎")}
    for missing in range(len(chunks)):
        data = _with_segs([_ext_seg(guid, len(x), o, c) for i, (o, c) in enumerate(chunks) if i != missing])
        lost = {f for f in want if f[1].encode() in chunks[missing][1]}
        assert set(_read_extended(data)) >= want - lost, (missing, _read_extended(data))
    # UTF-16 で書いた続き（決まりは UTF-8 だけ）は部分ごとには読めないので、欠けた所を空白で埋めた全体から読む
    x16 = x.decode("utf-8").encode("utf-16-le")
    chunks = [(o, x16[o : o + step]) for o in range(0, len(x16), step)]
    data = _with_segs([_ext_seg(guid, len(x16), o, c) for i, (o, c) in enumerate(chunks) if i != len(chunks) // 2])
    assert {("作成者", "先頭 花子"), ("見出し", "末尾 次郎")} <= set(_read_extended(data))


def test_extended_xmp_budget_and_oversized_guid():
    """全体の長さが上限を超える GUID は数に入れず、後ろの GUID を読む。長さの合計が予算を超える GUID は読まない。"""
    over = _ext_seg(b"o" * 32, misc._XMP_MAX + 1, 0, b"x")
    ok = _ext_seg(b"k" * 32, 2, 0, b"ok")
    assert misc._jpeg_extended_xmp(_with_segs([over] * 20 + [ok]))[1] == [b"ok"]
    full = [
        _ext_seg(bytes([65 + i]) * 32, misc._XMP_MAX, 0, b"x") for i in range(misc._XMP_EXT_BUDGET // misc._XMP_MAX)
    ]
    packets = misc._jpeg_extended_xmp(_with_segs(full + [ok]))[1]
    assert len(packets) == 2 * len(full) and b"ok" not in packets  # 欠けた GUID は全体と部分の2つずつ


def test_extended_xmp_missing_head_after_eoi_is_read(tmp_path):
    """画像のデータの後ろに置いた Extended XMP の、頭（名前空間の宣言）が欠けた塊からも、残った項目を検査する。"""
    extended = _xmp_packet()
    extended = extended[extended.index(b"<x:xmpmeta") : extended.index(b"</x:xmpmeta>") + len(b"</x:xmpmeta>")]
    cut = extended.index(b"<Iptc4xmpCore:CreatorContactInfo") if b"<Iptc4xmpCore:CreatorContactInfo" in extended else 0
    assert cut > 0, extended[:200]
    plain = _jpeg_with_xmp(b'<x:xmpmeta xmlns:x="adobe:ns:meta/"/>', size=(16, 16))
    guid = b"9" * 32
    data = plain + _ext_seg(guid, len(extended), cut, extended[cut:])  # 頭から cut までの区切りが欠けている
    p = tmp_path / "ext_after_eoi.jpg"
    p.write_bytes(data)
    item = scan_file(str(p), ScanOptions(temp_dir=str(tmp_path), ocr=False)).items[0]
    found = dict(item.finding_counts)
    assert found.get("phone") and found.get("email"), (found, item.notes)
    assert "XMP 作成者の連絡先" in {f.location for f in item.findings}
