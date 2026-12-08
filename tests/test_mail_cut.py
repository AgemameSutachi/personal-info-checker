"""途中で切れたメール（eml・mbox の1通）を見分けて簡易検査にする試験。

前は、閉じの境界が無い・添付の base64 が途中で終わるメールでも、読めた部分だけで「検査済み」になっていた。
"""

from __future__ import annotations

import email.message
import email.policy
import email.utils
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from pii_checker.engine import scan_file  # noqa: E402
from pii_checker.models import ScanOptions, Status  # noqa: E402

ATTACH = ("氏名,電話\n" + "山田太郎,090-1234-5678\n" * 200).encode("utf-8")


def _scan(tmp_path, name: str, data: bytes):
    p = tmp_path / name
    p.write_bytes(data)
    return scan_file(str(p), ScanOptions(temp_dir=str(tmp_path))).items


def _mail(body: str, date: str = "Mon, 09 Dec 2026 10:00:00 +0900", attachment: bool = True) -> bytes:
    msg = email.message.EmailMessage()
    msg["From"] = "sender@example.com"
    msg["To"] = "to@example.com"
    msg["Subject"] = "s"
    msg["Date"] = date
    msg.set_content(body)
    if attachment:
        # base64 で書かせるため、文字の添付ではなく application にする
        msg.add_attachment(ATTACH, maintype="application", subtype="octet-stream", filename="list.csv")
    return msg.as_bytes()


def _cut_in_base64(data: bytes) -> bytes:
    """添付の base64 の1行目の途中（50文字目・4文字の区切りに揃わない所）で切る。"""
    body = data.index(b"\n\n", data.index(b"Content-Transfer-Encoding: base64")) + 2
    return data[: body + 50]


def _types(item) -> set[str]:
    return {f.pii_type for f in item.findings}


def test_complete_mail_is_scanned(tmp_path):
    """陰性対照: 切れていないメールは今までどおり検査済み。"""
    top = _scan(tmp_path, "a.eml", _mail("連絡先は 03-1234-5678 です"))[0]
    assert top.status == Status.SCANNED, (top.status, top.reason)


def test_cut_in_base64_is_partial(tmp_path):
    """添付の base64 の途中で切れたら、閉じの境界と base64 の両方を理由にして簡易検査にし、本文の検出は残す。"""
    data = _cut_in_base64(_mail("連絡先は 03-1234-5678 です"))
    top = _scan(tmp_path, "a.eml", data)[0]
    assert top.status == Status.PARTIAL, (top.status, top.reason)
    assert "途中で切れている" in top.reason, top.reason
    assert "閉じの境界が無い" in top.reason and "base64 が途中で終わっている" in top.reason, top.reason
    assert "phone" in _types(top), top.findings


def test_cut_before_close_boundary_is_partial(tmp_path):
    """添付は読み切れても、閉じの境界が無ければ（後ろの部品が無いかもしれないので）簡易検査にする。"""
    data = _mail("x")
    data = data[: data.rindex(b"\n--") + 1]  # 閉じの境界の行（--境界--）を落とす
    top = _scan(tmp_path, "a.eml", data)[0]
    assert top.status == Status.PARTIAL, (top.status, top.reason)
    assert "閉じの境界が無い" in top.reason and "base64" not in top.reason, top.reason


def test_single_part_base64_cut_is_partial(tmp_path):
    """部品の区切りの無い1部品のメールでも、base64 が途中で終われば簡易検査にする。"""
    msg = email.message.EmailMessage()
    msg["From"] = "sender@example.com"
    msg.set_content(ATTACH, maintype="application", subtype="octet-stream")
    data = _cut_in_base64(msg.as_bytes())
    top = _scan(tmp_path, "a.eml", data)[0]
    assert top.status == Status.PARTIAL, (top.status, top.reason)
    assert "base64 が途中で終わっている" in top.reason and "閉じの境界" not in top.reason, top.reason


def test_mbox_names_the_cut_mail(tmp_path):
    """mbox の最後の1通が切れていたら、その1通を名指して簡易検査にし、前のメールの検出は残す。"""
    m1 = _mail("連絡先は 03-1234-5678 です", attachment=False).replace(b"\r\n", b"\n")
    m2 = _cut_in_base64(_mail("x", "Tue, 10 Dec 2026 11:30:00 +0900").replace(b"\r\n", b"\n"))
    data = b"From - Mon Dec  9 10:00:00 2026\n" + m1 + b"\nFrom - Tue Dec 10 11:30:00 2026\n" + m2
    top = _scan(tmp_path, "Inbox", data)[0]
    when = email.utils.parsedate_to_datetime("Tue, 10 Dec 2026 11:30:00 +0900").astimezone()
    assert top.status == Status.PARTIAL, (top.status, top.reason)
    assert f"最後のメール（2通目（{when:%Y-%m-%d %H:%M}））が途中で切れている" in top.reason, top.reason
    assert top.reason.endswith("（ほかのメールは検査した）"), top.reason
    assert "phone" in _types(top), top.findings


def test_single_mail_mbox_cut(tmp_path):
    """1通だけの mbox が切れていたら、「ほかのメール」と書かずに簡易検査にする。"""
    m = _cut_in_base64(_mail("x").replace(b"\r\n", b"\n"))
    top = _scan(tmp_path, "Sent", b"From - Mon Dec  9 10:00:00 2026\n" + m)[0]
    assert top.status == Status.PARTIAL, (top.status, top.reason)
    assert top.reason.startswith("メールが途中で切れている"), top.reason
    assert "ほかのメール" not in top.reason, top.reason


def test_mbox_middle_mail_without_close_boundary_is_a_note(tmp_path):
    """最後でない1通の閉じの境界の欠けは、書き手の癖のことが多いので簡易検査にせず注記にする。"""
    m1 = _mail("連絡先は 03-1234-5678 です").replace(b"\r\n", b"\n")
    m1 = m1[: m1.rindex(b"\n--") + 1]
    m2 = _mail("x", "Tue, 10 Dec 2026 11:30:00 +0900", attachment=False).replace(b"\r\n", b"\n")
    data = b"From - Mon Dec  9 10:00:00 2026\n" + m1 + b"\nFrom - Tue Dec 10 11:30:00 2026\n" + m2
    top = _scan(tmp_path, "Inbox", data)[0]
    assert top.status == Status.SCANNED, (top.status, top.reason)
    assert any(n.startswith("形の崩れたメール 1 通（1通目") for n in top.notes), top.notes


def test_unpadded_base64_in_complete_multipart_is_scanned(tmp_path):
    """閉じの境界が揃った multipart の中の「=」の欠けた base64 は、切れ目ではないので検査済みのまま。"""
    data = _mail("x")
    body = data.index(b"\n\n", data.index(b"Content-Transfer-Encoding: base64")) + 2
    end = data.index(b"\n--", body)
    data = data[:body] + b"MDkwLTEyMzQtNTY3OA" + data[end:]  # 「090-1234-5678」の「==」を省いた形
    top = _scan(tmp_path, "a.eml", data)[0]
    assert top.status == Status.SCANNED, (top.status, top.reason)


def test_cut_forwarded_mail_does_not_mark_the_outer_mail(tmp_path):
    """転送メール（message/rfc822）の中の切れ目は、最後まで読めた外のメールの印にしない。"""
    inner = _mail("x")
    inner = inner[: inner.rindex(b"\n--") + 1]
    outer = email.message.EmailMessage()
    outer["From"] = "sender@example.com"
    outer.set_content("転送します")
    outer.add_attachment(email.message_from_bytes(inner, policy=email.policy.default))
    data = outer.as_bytes()
    assert b"Content-Type: message/rfc822" in data
    top = _scan(tmp_path, "a.eml", data)[0]
    assert top.status == Status.SCANNED, (top.status, top.reason)
