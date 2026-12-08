"""mbox（Thunderbird のメールの置き場・データの書き出しのメールの束）を1通ずつ読む試験。

eml として丸ごと解くと1通目しか読めず、1通目に添付があれば2通目から後ろを丸ごと見落としていた。
"""

from __future__ import annotations

import email.message
import email.utils
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from pii_checker import sniff  # noqa: E402
from pii_checker.engine import scan_file  # noqa: E402
from pii_checker.formats import misc  # noqa: E402
from pii_checker.models import ScanOptions, Status  # noqa: E402


def _scan(tmp_path, name: str, data: bytes):
    p = tmp_path / name
    p.write_bytes(data)
    return scan_file(str(p), ScanOptions(temp_dir=str(tmp_path))).items


def _types(item) -> set[str]:
    return {f.pii_type for f in item.findings}


def _mail(subject: str, body: str, date: str, attachment: bytes | None = None, name: str = "list.csv") -> bytes:
    msg = email.message.EmailMessage()
    msg["From"] = "sender@example.com"
    msg["To"] = "to@example.com"
    msg["Subject"] = subject
    msg["Date"] = date
    msg["Message-ID"] = f"<{subject}@example.com>"
    msg.set_content(body)
    if attachment is not None:
        msg.add_attachment(attachment, maintype="text", subtype="csv", filename=name)
    return msg.as_bytes()


def _mbox(*mails: bytes, sender: str = "-", newline: bytes = b"\n") -> bytes:
    out = b""
    for m in mails:
        body = m.replace(b"\r\n", b"\n")
        # mboxrd の書き方: 本文の「From 」で始まる行は「>From 」にする
        body = b"\n".join(b">" + ln if ln.lstrip(b">").startswith(b"From ") else ln for ln in body.split(b"\n"))
        out += f"From {sender} Mon Dec  9 10:00:00 2026\n".encode() + body.rstrip(b"\n") + b"\n\n"
    return out.replace(b"\n", newline)


ATTACH = "氏名,電話\n山田太郎,090-1234-5678\n".encode("utf-8")


def _local(date: str) -> str:
    """Date の見出しを、場所に出す形（この PC の時刻帯の日時）にする。CI は UTC で動くため。"""
    return email.utils.parsedate_to_datetime(date).astimezone().strftime("%Y-%m-%d %H:%M")


T1 = _local("Mon, 09 Dec 2026 10:00:00 +0900")
T2 = _local("Tue, 10 Dec 2026 11:30:00 +0900")
T3 = _local("Wed, 11 Dec 2026 12:00:00 +0900")


def test_second_mail_after_attachment_is_read(tmp_path):
    """1通目が添付つきでも、2通目の本文・3通目の添付まで読み、場所に何通目かと日時を付ける。"""
    data = _mbox(
        _mail("one", "こんにちは", "Mon, 09 Dec 2026 10:00:00 +0900", ATTACH),
        _mail("two", "連絡先は 03-1234-5678 です", "Tue, 10 Dec 2026 11:30:00 +0900"),
        _mail("three", "添付を送ります", "Wed, 11 Dec 2026 12:00:00 +0900", ATTACH, "meibo.csv"),
    )
    items = _scan(tmp_path, "Inbox", data)
    top = items[0]
    assert top.status == Status.SCANNED, (top.status, top.reason)
    assert "phone" in _types(top), top.findings
    locs = [f.location for f in top.findings if f.pii_type == "phone"]
    assert any(loc.startswith(f"2通目（{T2}）の本文 ") for loc in locs), locs
    assert "3 通" in top.method, top.method
    inner = {i.path.rsplit("!", 1)[-1]: i for i in items[1:]}
    assert f"1通目（{T1}）/list.csv" in inner, list(inner)
    assert f"3通目（{T3}）/meibo.csv" in inner, list(inner)
    assert "phone" in _types(inner[f"3通目（{T3}）/meibo.csv"])


def test_eml_parser_alone_loses_second_mail():
    """陰性対照: 前の読み方（eml として丸ごと）では2通目の本文が見えない。"""
    data = _mbox(
        _mail("one", "こんにちは", "Mon, 09 Dec 2026 10:00:00 +0900", ATTACH),
        _mail("two", "SECOND_BODY", "Tue, 10 Dec 2026 11:30:00 +0900"),
    )
    import email.policy

    msg = email.message_from_bytes(data, policy=email.policy.default)
    bodies = [p.get_payload(decode=True) or b"" for p in msg.walk() if not p.is_multipart()]
    assert not any(b"SECOND_BODY" in b for b in bodies)


def test_sniff_mbox_and_single_mail(tmp_path):
    """先頭が区切りの行で見出しが続けば mbox。区切りの無いメールは今までどおり eml。"""
    from pii_checker.engine import Blob

    mbox = _mbox(_mail("one", "x", "Mon, 09 Dec 2026 10:00:00 +0900"))
    eml = _mail("one", "x", "Mon, 09 Dec 2026 10:00:00 +0900")
    assert sniff.sniff(Blob(display="Inbox", data=mbox)) == "mbox"
    assert sniff.sniff(Blob(display="a.eml", data=eml, name_hint="a.eml")) == "eml"
    # Google のデータの書き出しの区切り（送り主が番号＠xxx・タイムゾーンつき）
    assert misc.RE_MBOX_FROM.match(b"From 1234567890123456789@xxx Mon Dec 09 10:00:00 +0000 2026\n")
    assert misc.RE_MBOX_FROM.match(b"From MAILER-DAEMON Fri Jul  8 12:08:34 2011\r\n")
    assert not misc.RE_MBOX_FROM.match(b"From the desk of Yamada\n")
    assert not misc.RE_MBOX_FROM.match(b"From Tokyo Mon Dec 9 we start\n")
    # Gmail の書き出し: 長い見出しが先に続き、From:・Subject: は先頭 2KB より後ろ
    gmail = b"From 1234567890123456789@xxx Mon Dec 09 10:00:00 +0000 2026\nX-GM-THRID: 1\nX-Gmail-Labels: x\n"
    gmail += b"".join(b"ARC-Seal: i=1; a=rsa-sha256; " + b"A" * 70 + b"\n\t" + b"B" * 70 + b"\n" for _ in range(20))
    gmail += _mail("g", "x", "Mon, 09 Dec 2026 10:00:00 +0900")
    assert sniff.sniff(Blob(display="All mail Including Spam and Trash.mbox", data=gmail)) == "mbox"
    assert sniff.sniff(Blob(display="Inbox", data=b"\xef\xbb\xbf" + gmail)) == "mbox"


def test_single_mail_mbox_keeps_eml_locations(tmp_path):
    """1通だけの mbox は「1通目の」を付けない（eml と同じ場所の見せ方）。"""
    data = _mbox(_mail("one", "連絡先は 03-1234-5678 です", "Mon, 09 Dec 2026 10:00:00 +0900"))
    top = _scan(tmp_path, "Sent", data)[0]
    locs = [f.location for f in top.findings if f.pii_type == "phone"]
    assert locs and all(loc.startswith("本文 ") for loc in locs), locs
    assert not any("通を1通ずつ" in n for n in top.notes), top.notes


def test_from_line_in_body_is_not_a_separator(tmp_path):
    """本文の「>From 」は戻して読み、空の行の後ろでない「From 」の行では分けない。"""
    body = "前置き\n>From here on\n連絡先は 03-1234-5678 です"
    data = _mbox(_mail("one", body, "Mon, 09 Dec 2026 10:00:00 +0900"), _mail("two", "x", "Tue, 10 Dec 2026"))
    top = _scan(tmp_path, "Inbox", data)[0]
    assert "2 通" in top.method, top.method
    locs = [f.location for f in top.findings if f.pii_type == "phone"]
    assert locs and all(loc.startswith("1通目") for loc in locs), locs


def test_crlf_mbox(tmp_path):
    """CRLF で書いた mbox も分けて読む。"""
    data = _mbox(
        _mail("one", "x", "Mon, 09 Dec 2026 10:00:00 +0900"),
        _mail("two", "連絡先は 03-1234-5678 です", "Tue, 10 Dec 2026 11:30:00 +0900"),
        newline=b"\r\n",
    )
    top = _scan(tmp_path, "Inbox.mbox", data)[0]
    assert "2 通" in top.method, top.method
    locs = [f.location for f in top.findings if f.pii_type == "phone"]
    assert any(loc.startswith("2通目") for loc in locs), locs


def test_oversized_mail_is_skipped_as_partial(tmp_path, monkeypatch):
    """1通が上限を超えたら、そのメールだけ読み流して簡易検査にし、ほかのメールは検査する。"""
    monkeypatch.setattr(misc, "MBOX_MESSAGE_MAX", 4096)
    data = _mbox(
        _mail("big", "あ" * 5000, "Mon, 09 Dec 2026 10:00:00 +0900"),
        _mail("two", "連絡先は 03-1234-5678 です", "Tue, 10 Dec 2026 11:30:00 +0900"),
    )
    top = _scan(tmp_path, "Inbox", data)[0]
    assert top.status == Status.PARTIAL, (top.status, top.reason)
    assert "読み流した" in top.reason and "1 通" in top.reason, top.reason
    assert "phone" in _types(top), top.findings
    assert "2 通" in top.method, top.method


def test_separator_without_blank_line_after_multipart(tmp_path):
    """区切りの行の前に空の行が無くても分ける（1通目が添付つきでも2通目を捨てない）。"""
    m1 = _mail("one", "こんにちは", "Mon, 09 Dec 2026 10:00:00 +0900", ATTACH).replace(b"\r\n", b"\n").rstrip(b"\n")
    m2 = _mail("two", "連絡先は 03-1234-5678 です", "Tue, 10 Dec 2026 11:30:00 +0900").replace(b"\r\n", b"\n")
    data = b"From - Mon Dec  9 10:00:00 2026\n" + m1 + b"\nFrom - Tue Dec 10 11:30:00 2026\n" + m2
    top = _scan(tmp_path, "Inbox", data)[0]
    assert "2 通" in top.method, top.method
    locs = [f.location for f in top.findings if f.pii_type == "phone"]
    assert any(loc.startswith("2通目") for loc in locs), locs


def test_broken_header_mail_does_not_stop_the_rest(tmp_path, monkeypatch):
    """1通が解けなくても、その1通は文字として拾い、ほかのメールは続けて検査して簡易検査にする。"""
    original = misc._scan_mail

    def scan_mail(ctx, msg, display, col, depth, label=""):
        if msg["Subject"] == "broken":
            raise IndexError("list index out of range")
        return original(ctx, msg, display, col, depth, label)

    monkeypatch.setattr(misc, "_scan_mail", scan_mail)
    data = _mbox(
        _mail("broken", "壊れた側 090-1111-2222", "Mon, 09 Dec 2026 10:00:00 +0900"),
        _mail("two", "連絡先は 03-1234-5678 です", "Tue, 10 Dec 2026 11:30:00 +0900"),
    )
    top = _scan(tmp_path, "Inbox", data)[0]
    assert top.status == Status.PARTIAL, (top.status, top.reason)
    assert f"見出しの壊れたメール 1 通（1通目（{T1}））" in top.reason, top.reason
    locs = [f.location for f in top.findings if f.pii_type == "phone"]
    assert any(loc.startswith(f"1通目（{T1}）の生の文 ") for loc in locs), locs
    assert any(loc.startswith("2通目") for loc in locs), locs


def test_leading_blank_lines_and_skipped_second(tmp_path, monkeypatch):
    """先頭の空の行はメールに数えない。2通目を読み流しても1通目の場所に「1通目」を付け、読み流した通を名指す。"""
    monkeypatch.setattr(misc, "MBOX_MESSAGE_MAX", 4096)
    data = b"\n\n" + _mbox(
        _mail("one", "連絡先は 03-1234-5678 です", "Mon, 09 Dec 2026 10:00:00 +0900"),
        _mail("big", "あ" * 5000, "Tue, 10 Dec 2026 11:30:00 +0900"),
    )
    top = _scan(tmp_path, "Inbox", data)[0]
    assert "2 通" in top.method, top.method
    locs = [f.location for f in top.findings if f.pii_type == "phone"]
    assert locs and all(loc.startswith(f"1通目（{T1}）") for loc in locs), locs
    assert f"2通目（{T2}）" in top.reason, top.reason


def test_broken_header_mail_is_reread_with_attachments(tmp_path):
    """新しい見出しの解析が落ちる1通は旧い読み方で読み直し、添付の中身まで検査する（簡易検査にしない）。"""
    m1 = _mail("one", "x", "Mon, 09 Dec 2026 10:00:00 +0900", ATTACH).replace(b"\r\n", b"\n")
    m1 = m1.replace(b"To: to@example.com\n", b"To: =?utf-8?q?=E5=B1?= <\n")
    data = _mbox(m1, _mail("two", "x", "Tue, 10 Dec 2026 11:30:00 +0900"))
    items = _scan(tmp_path, "Inbox", data)
    top = items[0]
    assert top.status == Status.SCANNED, (top.status, top.reason)
    inner = [i for i in items[1:] if i.path.endswith("list.csv")]
    assert inner and "phone" in _types(inner[0]), [(i.path, i.findings) for i in items]
    # 1通だけの eml でも同じく読み直す
    eml = _scan(tmp_path, "a.eml", m1)
    assert eml[0].status == Status.SCANNED, (eml[0].status, eml[0].reason)
    assert any(i.path.endswith("list.csv") and "phone" in _types(i) for i in eml[1:])


def test_other_headers_are_checked(tmp_path):
    """決まった7つの外の見出し（Delivered-To・名前の欄のメモ）の値も検査し、配送・署名の見出しは読まない。"""
    m = _mail("one", "x", "Mon, 09 Dec 2026 10:00:00 +0900").replace(b"\r\n", b"\n")
    m = b"Delivered-To: yamada.taro@example.co.jp\nTel: 03-1234-5678\nDKIM-Signature: v=1; b=0312345678\n" + m
    data = _mbox(m, _mail("two", "x", "Tue, 10 Dec 2026 11:30:00 +0900"))
    top = _scan(tmp_path, "Inbox", data)[0]
    locs = {f.location for f in top.findings}
    assert any(loc.endswith("ヘッダー Delivered-To") for loc in locs), locs
    assert any(loc.endswith("ヘッダー Tel") for loc in locs), locs
    assert not any("DKIM" in loc for loc in locs), locs


def test_rfc2822_style_separator_and_url_second_line():
    """「曜日, 日 月 年 時刻」の区切りも通す。2行目が URL のテキストは mbox にしない。"""
    from pii_checker.engine import Blob

    assert misc.RE_MBOX_FROM.match(b"From user@example.com Mon, 9 Dec 2026 10:00:00 +0900\n")
    assert misc.RE_MBOX_FROM.match(b"From user Mon Dec  9 10:00:00 2026 remote from host\n")
    text = b"From - Mon Dec 09 10:00:00 2026\nhttp://example.com/a\n" + b"x\n" * 50
    assert sniff.sniff(Blob(display="memo", data=text)) != "mbox"


def test_reread_does_not_double_count_and_body_wrote_line():
    """読み直しても前の見出しを二重に数えない。本文の「From 名前 日付 wrote:」は区切りにしない。"""
    import email.policy

    from pii_checker.engine import Collector
    from pii_checker.models import ItemResult

    m1 = _mail("one", "x", "Mon, 09 Dec 2026 10:00:00 +0900").replace(b"\r\n", b"\n")
    m1 = m1.replace(b"To: to@example.com\n", b"To: =?utf-8?q?=E5=B1?= <\n")
    item = ItemResult(path="a.eml", kind="", status=Status.PENDING)
    col = Collector(item, 20)
    try:
        misc._scan_mail(None, email.message_from_bytes(m1, policy=email.policy.default), "a", col, 0)
    except IndexError:
        pass
    else:
        raise AssertionError("新しい読み方で落ちる見出しのはず")
    assert not item.findings  # 落ちる前の From を残さない
    assert not misc.RE_MBOX_FROM.match(b"From Yamada Mon, 9 Dec 2026 10:00 wrote:\n")
