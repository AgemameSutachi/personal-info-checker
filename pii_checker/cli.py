"""コマンドラインの入口。

python -m pii_checker scan <フォルダ>... [-o レポート.xlsx]   … 検査してレポートを出す
python -m pii_checker serve [--port 8765]                      … Web 版（ブラウザで操作）
python -m pii_checker app                                      … アプリ版（窓で操作）
python -m pii_checker report <ジョブID> -o レポート.xlsx       … 保存済みジョブのレポート
python -m pii_checker jobs                                     … ジョブ一覧
"""

from __future__ import annotations

import argparse
import getpass
import os
import shutil
import sys
import time

from . import __version__
from .models import PasswordBook, ScanOptions
from .remote import ConnectError, Connection, ftp_check, smb_connect, smb_disconnect
from .safeio import NetworkLost
from .runner import DEFAULT_TIMEOUT, JobRunner
from .safeio import output_inside_roots
from .store import Store, StoreOpenError, default_db_path


def default_output_dir() -> str:
    """レポートの既定の出力先（ドキュメント）。今いるフォルダが検査先の中でも、そこへは書かない。"""
    if os.name == "nt":
        import ctypes

        buf = ctypes.create_unicode_buffer(260)
        if ctypes.windll.shell32.SHGetFolderPathW(None, 5, None, 0, buf) == 0 and buf.value:  # 5 = ドキュメント
            return buf.value
    return os.path.join(os.path.expanduser("~"), "Documents")


STATE_JA = {
    "running": "実行中",
    "done": "完了",
    "cancelled": "中止",
    "interrupted": "中断",
    "error": "エラー",
    "created": "準備中",
}
EPILOG = r"""使用例:
  PiiChecker-cmd scan \\nas01\総務 -o 結果.xlsx          NAS の共有フォルダを検査して Excel にまとめる
  PiiChecker-cmd scan D:\共有 --password-file pw.txt     分かっているパスワードを全部の暗号化ファイルに試す
  PiiChecker-cmd scan --resume <ジョブID>                中断した検査の続き
  PiiChecker-cmd scan D:\共有 --allow-file 許可.txt --rules-file 規則.txt
                                                        拾わない値・自分で足す規則を使う
  PiiChecker-cmd scan \\nas01\総務 --no-ask --exit-by-verdict
                                                        定期検査（判定を終了コード 0/1/4 で返す）
  PiiChecker-cmd serve                                  ブラウザで操作する（Web 版）
  PiiChecker-cmd app                                    窓で操作する（アプリ版。引数なしでも起動）
（開発環境では PiiChecker-cmd の代わりに python -m pii_checker）
"""


STALL_SECONDS = 60  # 済んだ数がこれだけ進まなければ、検査中の一番大きなファイルを添える
LOG_INTERVAL = 60.0  # 出力が端末でない（ログのファイル・パイプ）とき、1行を足す間隔
BIG_HINT_BYTES = 100 * 1024**2  # 添え書きで「大きなファイル」と呼ぶ大きさ


def _progress_line(s: dict, phase: str) -> str:
    """Store.progress の値を1行にする。"""
    st = s["item_status"]
    return (
        f"[{phase}] {s['files_done']:,}/{s['files_total']:,} ファイル"
        f"  検出あり {s['files_with_findings']:,}  要パスワード {st.get('needs_password', 0):,}"
        f"  検査不能 {st.get('uncheckable', 0):,}  簡易 {st.get('partial', 0):,}"
    )


def _size_text(n: int) -> str:
    for unit, scale in (("GB", 1024**3), ("MB", 1024**2), ("KB", 1024)):
        if n >= scale:
            return f"{n / scale:.1f} {unit}"
    return f"{n} B"


def _short_name(path: str, limit: int = 40) -> str:
    """ファイル名だけを、長ければ前後を残して縮める（端末の1行に収めるため）。"""
    if limit <= 0:
        return ""
    name = os.path.basename(path.rstrip("/\\")) or path
    if len(name) <= limit:
        return name
    if limit < 3:
        return name[:limit]
    head = (limit - 1) // 2
    tail = limit - 1 - head
    return name[:head] + "…" + name[len(name) - tail :]


def _char_width(ch: str) -> int:
    return 1 if ord(ch) < 0x1100 else 2


def _display_width(text: str) -> int:
    """端末での幅のおおよそ（全角は2）。書き換える行の消し残しを埋めるのに使う。"""
    return sum(_char_width(ch) for ch in text)


def _fit(text: str, columns: int) -> str:
    """端末の幅に収まるよう後ろを切る（折り返すと、行頭へ戻る書き換えが効かず毎秒新しい行が増える）。"""
    out, width = [], 0
    for ch in text:
        width += _char_width(ch)
        if width > columns:
            break
        out.append(ch)
    return "".join(out)


class _ProgressPrinter:
    """検査中の進み具合の表示。

    端末なら毎秒同じ行を書き換え、ログのファイル・パイプなら LOG_INTERVAL 秒ごとに1行を足す（毎秒の書き換えを
    ファイルへ流すと、改行の無い1行が何 MB にもなって読めない・F ドライブ全体の検査で 2.9MB）。
    済んだ数が STALL_SECONDS 秒進まないときは、検査中の一番大きなファイルを添える（数 GB の zip 1つを読む間は
    数が何十分も進まず、止まったように見えるため）。
    """

    def __init__(self, store: Store, runner: JobRunner, out=None):
        self.store, self.runner = store, runner
        self.out = out or sys.stdout
        try:
            self.tty = bool(self.out.isatty())
        except (AttributeError, ValueError):
            self.tty = False
        self.last_done: int | None = None
        self.moved_at = time.monotonic()
        self.hint: tuple[str, int] | None = None  # 検査中の一番大きなファイル（パス・大きさ）
        self.hint_at = 0.0
        self.logged_at: float | None = None
        self.width = 0  # 端末で直前に書いた行の幅

    def _stall_hint(self) -> tuple[str, int] | None:
        for _ in range(3):
            try:
                paths = list(self.runner.current)
                break
            except RuntimeError:  # 検査のスレッドが書き換えている最中
                continue
        else:
            return None
        try:
            return self.store.biggest_of(self.runner.job_id, paths)
        except Exception:  # 表示のための読み取り。失敗しても検査は止めない
            return None

    def _hint_text(self, name_limit: int = 40) -> str:
        if not self.hint:
            return ""
        # 小さなファイルで止まっている（遅いネットワークなど）ときは「大きな」と言わない
        label = "大きなファイルを検査中" if self.hint[1] >= BIG_HINT_BYTES else "検査中"
        return f"  {label}: {_short_name(self.hint[0], name_limit)}（{_size_text(self.hint[1])}）"

    def _columns(self) -> int:
        return max(20, shutil.get_terminal_size((120, 24)).columns - 1)

    def _terminal_line(self, s: dict, phase: str) -> str:
        """端末の1行。添え書きは残りの幅に合わせて名前を縮め、それでも入らなければ件数の側を短くする。"""
        line = _progress_line(s, phase)
        if not self.hint:
            return line
        columns = self._columns()
        for main in (line, f"[{phase}] {s['files_done']:,}/{s['files_total']:,} ファイル"):
            room = columns - _display_width(main + self._hint_text(0))
            if room >= 12:  # 名前の幅（全角は2）。これより狭いと名前が読めない
                return main + self._hint_text(room // 2)
        return line

    def _rewrite(self, line: str, end: str = "") -> None:
        """端末の同じ行を書き換える。前の行より短ければ空白で消し残しを埋める。"""
        columns = self._columns()
        line = _fit(line, columns)
        width = _display_width(line)
        pad = min(max(0, self.width - width), columns - width)
        self.out.write("\r" + line + " " * pad + end)
        self.width = width

    def tick(self) -> None:
        now = time.monotonic()
        # 1行表示に要る分だけ（summary は件数に比例して重い）。検査中は集計の重さに合わせて間引く
        s = self.store.progress_cached(self.runner.job_id)
        if s["files_done"] != self.last_done:
            self.last_done, self.moved_at, self.hint = s["files_done"], now, None
        elif now - self.moved_at >= STALL_SECONDS and now - self.hint_at >= 30:
            self.hint_at = now
            self.hint = self._stall_hint()
        phase = self.runner.phase
        if self.tty:
            self._rewrite(self._terminal_line(s, phase))
        elif self.logged_at is None or now - self.logged_at >= LOG_INTERVAL:
            self.logged_at = now
            self.out.write(_progress_line(s, phase) + self._hint_text() + "\n")
        self.out.flush()

    def final(self) -> None:
        phase = "中断" if self.runner.error else "完了"
        line = _progress_line(self.store.progress(self.runner.job_id), phase)
        if self.tty:
            # 最後の行は切らない（以後は書き換えないので、折り返しても全部読めるほうがよい）
            self.out.write("\r" + line + " " * max(0, self.width - _display_width(line)) + "\n")
        else:
            self.out.write(line + "\n")
        self.out.flush()


def _run_until_done(store: Store, runner: JobRunner) -> None:
    printer = _ProgressPrinter(store, runner)
    runner.start()
    try:
        while runner.running:
            printer.tick()
            runner.wait(1.0)
    except KeyboardInterrupt:
        print("\n中止します（ここまでの結果は保存済み。同じジョブを再開できます）…")
        runner.cancel()
        runner.wait()
    printer.final()
    # 前の検査の残りの片付けは裏で走る。コマンドはこの後すぐ終わるので、終わるまで待つ（待たないと、短い検査を
    # 繰り返したときに毎回途中で止まって片付かない・評価の指摘）
    runner.wait_cleanup()
    if runner.error:
        # 自分から止めた理由（NAS への接続が切れた・ドライブの満杯等）。再開の仕方は最後に出す
        print(f"検査を止めました: {runner.error}")


def _interactive() -> bool:
    """人がコンソールで打てる状態か。Windows では標準入力が NUL でも isatty() が真になるので、コンソールかを確かめる。"""
    if not sys.stdin or not sys.stdin.isatty():
        return False
    if os.name != "nt":
        return True
    try:
        import ctypes
        import msvcrt

        mode = ctypes.c_uint32()
        handle = msvcrt.get_osfhandle(sys.stdin.fileno())
        return bool(ctypes.windll.kernel32.GetConsoleMode(handle, ctypes.byref(mode)))
    except Exception:
        return False


def _connection_password(conn, args) -> str:
    """接続方式のパスワードを受け取る（ファイル → コンソールで聞く の順）。保存しない。"""
    if args.conn_password_file:
        with open(args.conn_password_file, encoding="utf-8") as f:
            return f.readline().rstrip("\r\n")
    if not conn.user:
        return ""  # SMB は今の Windows のアカウント、FTP は匿名
    if not _interactive():
        raise ConnectError(
            "接続のパスワードを聞けません（無人実行）。--conn-password-file にパスワードを1行で書いたファイルを指定してください"
        )
    return getpass.getpass(f"{conn.label()} の {conn.user} のパスワード: ")


def _open_connection(conn, password: str) -> bool:
    """接続方式の接続を確かめる（SMB はつなぐ）。新しく SMB をつないだら True（最後に切る）。"""
    if conn.is_ftp:
        print(ftp_check(conn, password))
        return False
    created = smb_connect(conn, password)
    print(f"接続しました（{conn.label()}）")
    return created


def _read_user_text(path: str, what: str) -> str:
    """許可リスト・規則のファイル（UTF-8。メモ帳の BOM 付きも可）を読む。読めなければ UserTextError。"""
    try:
        with open(path, encoding="utf-8-sig") as f:
            return f.read()
    except FileNotFoundError:
        raise UserTextError(f"{what}のファイルが見つかりません: {path}") from None
    except UnicodeDecodeError:
        raise UserTextError(
            f"{what}のファイル（{path}）を UTF-8 として読めません。メモ帳の「名前を付けて保存」で文字コードを"
            "「UTF-8」にして保存し直してください"
        ) from None
    except OSError as e:
        raise UserTextError(f"{what}のファイル（{path}）を読めません: {e}") from None


class UserTextError(Exception):
    """許可リスト・規則のファイルを読めない・書き方が誤っている（文面はそのまま人に見せる）。"""


def _user_rules(args) -> tuple[list[str], list[dict]]:
    """--allow-file・--rules-file を読み、書き方を確かめる（検査を始める前に断る）。"""
    from .userrules import RuleError, parse_allow_list, parse_rules

    allow: list[str] = []
    rules: list[dict] = []
    try:
        if args.allow_file:
            allow = parse_allow_list(_read_user_text(args.allow_file, "拾わない値（許可リスト）"))
        if args.rules_file:
            rules = [r.to_dict() for r in parse_rules(_read_user_text(args.rules_file, "自分で足す規則"))]
    except RuleError as e:
        raise UserTextError(str(e)) from None
    return allow, rules


def cmd_scan(args) -> int:
    conn = None
    conn_password = ""
    smb_created = False
    if args.resume and (args.allow_file or args.rules_file):
        print(
            "--resume と --allow-file・--rules-file は一緒に使えません"
            "（再開は、始めたときの拾わない値・自分で足す規則をそのまま使います。変えるときは新しく検査してください）",
            file=sys.stderr,
        )
        return 2
    try:
        args.user_allow, args.user_rules = _user_rules(args)
    except UserTextError as e:
        print(str(e), file=sys.stderr)
        return 2
    if args.connect and args.resume:
        print(
            "--resume と --connect は一緒に使えません（再開は保存してある接続先を使います）",
            file=sys.stderr,
        )
        return 2
    stray = [f"--{n.replace('_', '-')}" for n in ("host", "share", "path", "user", "port") if getattr(args, n)]
    if stray and not args.connect:
        print(
            f"{'・'.join(stray)} は --connect と一緒に使ってください（接続方式の指定です）",
            file=sys.stderr,
        )
        return 2
    if args.connect:
        if args.roots:
            print(
                "フォルダの指定と --connect は一緒に使えません（どちらか一方にしてください）",
                file=sys.stderr,
            )
            return 2
        try:
            conn = Connection.from_dict(
                {
                    "kind": args.connect.replace("-", "_"),
                    "host": args.host or "",
                    "share": args.share or "",
                    "path": args.path or "",
                    "user": args.user or "",
                    "port": args.port,
                    "encoding": args.encoding,
                    "verify_cert": args.verify_cert,
                }
            )
            if not conn.host:
                raise ConnectError("--host でサーバーの名前か IP アドレスを指定してください")
            if conn.kind == "smb" and not conn.share:
                raise ConnectError(r"--share で共有名を指定してください（例: \\nas01\総務 なら --share 総務）")
            conn.validate()
            conn_password = _connection_password(conn, args)
            smb_created = _open_connection(conn, conn_password)
        except (
            ConnectError,
            NetworkLost,
        ) as e:  # 応答が無い等も1行の文で（Traceback にしない）
            print(str(e), file=sys.stderr)
            return 2
        args.roots = [conn.root()]
    store = None
    if args.resume:
        # 接続方式で始めたジョブの再開: 保存してある接続先へ、パスワードをもう一度受け取ってつなぐ（パスワードは保存していない）
        store = _open_store(args.db)
        job = store.job(args.resume)
        saved = job["options"].get("connection") if job else None
        if saved:
            try:
                conn = Connection.from_dict(saved)
                conn_password = _connection_password(conn, args)
                smb_created = _open_connection(conn, conn_password)
            except (
                ConnectError,
                NetworkLost,
            ) as e:  # 応答が無い等も1行の文で（Traceback にしない）
                print(str(e), file=sys.stderr)
                return 2
    try:
        return _cmd_scan(args, conn, conn_password, store)
    finally:
        if smb_created:
            smb_disconnect(conn)


def _cmd_scan(args, conn, conn_password: str, store=None) -> int:
    on_ftp = conn is not None and conn.is_ftp
    if not args.resume and not on_ftp:
        # 保存先を開くとフォルダと DB ができるので、検査先の中かどうかは開く前に確かめる（開いてから断ると検査先に残る）
        msg = output_inside_roots(
            os.path.abspath(args.db or default_db_path()),
            [os.path.abspath(r) for r in args.roots],
            "検査結果の保存先（--db で変えられる）",
        )
        if msg:
            print(msg, file=sys.stderr)
            return 2
        # 新しいジョブは、指定した場所に届くかを先に確かめる（Web 版と同じ）。届かないまま始めると、打ち間違いでも
        # 「NAS への接続が切れたため中断」と出て、再開を繰り返させてしまう（不具合の修正）
        from .engine import long_path

        missing = [r for r in args.roots if not os.path.exists(long_path(os.path.abspath(r)))]
        for r in missing:
            print(
                f"指定した場所に届きません: {r}（名前の間違い・NAS につながっていない・アクセス権が無い のどれか）。"
                "パスと接続を確かめてから、もう一度実行してください",
                file=sys.stderr,
            )
        if missing:
            return 2
    store = store or _open_store(args.db)
    opts = ScanOptions(
        ocr=args.ocr and not args.no_ocr,
        deep_image_sweep=args.deep_image_sweep,
        reuse=not args.no_reuse,
        temp_dir=args.temp_dir,
        sevenzip=args.sevenzip,
        connection=conn.public() if conn else None,
        allow_values=getattr(args, "user_allow", None) or [],
        custom_rules=getattr(args, "user_rules", None) or [],
    )
    roots = list(args.roots) if on_ftp else [os.path.abspath(r) for r in args.roots]
    if args.resume and store.job(args.resume):
        roots = store.job(args.resume)["roots"]
    out = args.output or os.path.join(default_output_dir(), f"個人情報チェッカー_{{job}}.xlsx")
    import tempfile

    if args.temp_dir and not os.path.isdir(args.temp_dir):
        print(
            f"展開に使う一時フォルダ（{args.temp_dir}）が見つかりません。ある場所を指定してください",
            file=sys.stderr,
        )
        return 2
    for path, what in (
        (out, "レポートの出力先"),
        (
            args.temp_dir or tempfile.gettempdir(),
            "展開に使う一時フォルダ（--temp-dir で変えられる）",
        ),
        (store.path, "検査結果の保存先（--db で変えられる）"),
    ):
        msg = None if on_ftp else output_inside_roots(path, roots, what)  # FTP の先に手元の出力は入りえない
        if msg:
            print(msg, file=sys.stderr)
            return 2
    book = PasswordBook(connection_password=conn_password)
    if args.password_file:
        with open(args.password_file, encoding="utf-8") as f:
            book.common = [ln.rstrip("\r\n") for ln in f if ln.strip()]
    if args.resume:
        job_id = args.resume
        if not store.job(job_id):
            print(f"ジョブ {job_id} が見つかりません", file=sys.stderr)
            return 2
    else:
        job_id = store.create_job(
            roots,
            opts,
            name=conn.short_name() if conn else store.default_job_name(roots),
        )
    print(f"ジョブ {job_id} を開始します（結果の保存先: {store.path}）")
    job_opts = store.job(job_id)["options"]
    if job_opts.get("allow_values") or job_opts.get("custom_rules"):
        from .userrules import rule_names

        names = rule_names(job_opts.get("custom_rules"))
        print(
            f"拾わない値（許可リスト）{len(job_opts.get('allow_values') or [])} 件・自分で足す規則 {len(names)} 件"
            + (f"（{'、'.join(names)}）" if names else "")
            + " を使います"
        )
    runner = JobRunner(store, job_id, workers=args.workers, timeout=args.timeout, passwords=book)
    if args.resume and book.common:
        # 再開時に受け取ったパスワードは、パスワードが必要だったファイルにも試す
        locked = store.files_with_status(job_id, ["needs_password"])
        if locked:
            store.mark_pending(job_id, locked)
            print(f"パスワードが必要だった {len(locked)} 件に、受け取ったパスワード {len(book.common)} 個を試します")
    else:
        locked = []
    _run_until_done(store, runner)
    if locked:
        still = set(store.files_with_status(job_id, ["needs_password"])) & set(locked)
        if still:
            print(
                f"受け取ったパスワードでは {len(still)} 件が開きませんでした（{len(locked) - len(still)} 件は開きました）"
            )
        else:
            print(f"{len(locked)} 件すべて開きました")

    # 要パスワードが残っていれば、まとめて聞いて全部に当てる（1ファイルずつは聞かない）
    while not args.no_ask and _interactive():
        locked = store.files_with_status(job_id, ["needs_password"])
        if not locked:
            break
        print(f"\nパスワードが必要なファイルが {len(locked)} 件あります:")
        for p in locked[:10]:
            print("  -", p)
        if len(locked) > 10:
            print(f"  …ほか {len(locked) - 10} 件")
        pw = getpass.getpass("パスワードを入力すると全件に試します（空で終了）: ")
        if not pw:
            break
        n = runner.add_password(pw)
        print(f"{n} 件を再検査します")
        _run_until_done(store, runner)

    out = out.replace("{job}", job_id)
    from .report import write_csv, write_xlsx

    write_xlsx(store, job_id, out)
    print(f"レポート: {out}")
    if args.csv:
        for p in write_csv(store, job_id, os.path.dirname(os.path.abspath(out))):
            print(f"CSV: {p}")
    from .verdict import decide

    v = decide(store.summary(job_id), store.job(job_id)["state"], target="cli")
    print(f"\n総合判定: {v.title}")
    for line in v.detail:
        print("  " + line)
    if v.next_step:
        print(f"\n次にすること: {v.next_step}")
    from .jobdiff import cli_line, compute

    print(f"\n{cli_line(compute(store, job_id))}")
    if store.files_with_status(job_id, ["needs_password"]):
        print(f"  パスワードが分かれば: PiiChecker-cmd scan --resume {job_id} --password-file パスワード一覧.txt")
    if store.pending_files(job_id) or store.job(job_id)["state"] in (
        "interrupted",
        "cancelled",
    ):
        print(f"  中断した続きを調べるには: PiiChecker-cmd scan --resume {job_id}")
    if store.job(job_id)["state"] in ("interrupted", "cancelled", "error"):
        # 無人で回すとき（タスクスケジューラ等）に、最後まで終わらなかったことを終了コードで分かるようにする
        return EXIT_INTERRUPTED
    if getattr(args, "exit_by_verdict", False):
        code = exit_code_for(v.level)
        print(f"\n終了コード {code}（{EXIT_MEANINGS[code]}。--exit-by-verdict）")
        return code
    return 0


# 検査を最後まで終えられなかった（NAS への接続が切れた・ドライブの満杯・中止）。続きは --resume で再開できる
EXIT_INTERRUPTED = 3
# --exit-by-verdict を付けたとき、最後まで検査できた場合の終了コード（2 と 3 はこれより優先）
EXIT_FOUND = 1  # 個人情報の可能性あり
EXIT_UNSURE = 4  # 要確認（確度の低い候補のみ）・言い切れない（調べられなかったものがある・ファイルが見つからない）
EXIT_MEANINGS = {
    0: "検出なし",
    EXIT_FOUND: "個人情報の可能性あり",
    EXIT_UNSURE: "要確認・言い切れない",
}


def exit_code_for(level: str) -> int:
    """総合判定の段階（verdict.Verdict.level）から、--exit-by-verdict の終了コードを決める。"""
    if level in ("clean", "clean_partial"):
        return 0
    if level == "found":
        return EXIT_FOUND
    return EXIT_UNSURE


def cmd_report(args) -> int:
    store = Store(args.db)
    from .report import write_csv, write_xlsx

    job = store.job(args.job)
    if not job:
        print(f"ジョブ {args.job} が見つかりません", file=sys.stderr)
        return 2
    out = args.output or os.path.join(default_output_dir(), f"個人情報チェッカー_{args.job}.xlsx")
    msg = output_inside_roots(out, job["roots"], "レポートの出力先")
    if msg:
        print(msg, file=sys.stderr)
        return 2
    write_xlsx(store, args.job, out)
    print(f"レポート: {out}")
    if args.csv:
        for p in write_csv(store, args.job, os.path.dirname(os.path.abspath(out))):
            print(f"CSV: {p}")
    return 0


def cmd_dummy(args) -> int:
    """ダミー化した写しを作る（元のファイルは変えない）。終了コード: 0=全部済んだ・1=一部で作れない・検出が残った・2=指定の誤り。"""
    from . import dummy_copy as dc
    from .remedy_write import DUMMY_MODES, RemedyError

    if args.list_types:
        print("選べる種類（--types にカンマ区切りで。既定は全部）:")
        for name in dc.type_choices().values():
            print(f"  {name}")
        print("\nダミーの作り方（--style）:")
        for k, label in DUMMY_MODES.items():
            print(f"  {k:<6} {label}{'（既定）' if k == dc.DEFAULT_MODE else ''}")
        return 0
    if not args.files:
        print(
            "ダミー化するファイルを指定してください（例: dummy 顧客一覧.xlsx --types 氏名,電話番号）", file=sys.stderr
        )
        return 2
    try:
        types = dc.parse_types(args.types)
        ranks = dc.parse_ranks(args.ranks)
    except RemedyError as e:
        print(e, file=sys.stderr)
        return 2
    missing = [p for p in args.files if not os.path.isfile(p)]
    if missing:
        print("見つからない・ファイルでないものがあります: " + "、".join(missing[:5]), file=sys.stderr)
        return 2
    if args.out_dir and not os.path.isdir(args.out_dir):
        print(f"出力先のフォルダ（{args.out_dir}）が見つかりません", file=sys.stderr)
        return 2
    book = PasswordBook()
    if args.password_file:
        try:
            with open(args.password_file, encoding="utf-8") as f:
                book.common = [ln.rstrip("\r\n") for ln in f if ln.strip()]
        except (OSError, UnicodeDecodeError) as e:
            print(f"パスワードの一覧（{args.password_file}）を読めませんでした（{type(e).__name__}）", file=sys.stderr)
            return 2
    if args.temp_dir and not os.path.isdir(args.temp_dir):
        print(f"展開に使う一時フォルダ（{args.temp_dir}）が見つかりません", file=sys.stderr)
        return 2
    options = ScanOptions(ocr=bool(args.ocr), temp_dir=args.temp_dir or None)

    def progress(i: int, n: int, path: str) -> None:
        print(f"[{i}/{n}] {os.path.basename(path)} を読んでいます…", file=sys.stderr, flush=True)

    try:
        out = dc.make_dummy_copies(
            args.files,
            types=types,
            ranks=ranks,
            mode=args.style,
            out_dir=args.out_dir,
            save_map=args.save_map is not None,
            map_path=args.save_map or None,
            options=options,
            book=book,
            timeout=args.timeout,
            progress=progress,
        )
    except RemedyError as e:
        print(e, file=sys.stderr)
        return 2
    code = 0
    for r in out["results"]:
        print(dc.describe_result(r))
        if r.get("error") or (r.get("remaining") or {}).get("selected"):
            code = 1
    if out["map_path"]:
        print(f"\n対応表（元の値が入っています。AI などへ渡さないでください）: {out['map_path']}")
    if out.get("map_error"):
        print(f"\n対応表を残せませんでした: {out['map_error']}", file=sys.stderr)
        code = 1
    return code


def _open_store(path: str | None) -> Store:
    """結果の保存先を開き、壊れていたときの知らせと、止まったまま「実行中」のジョブの直しを済ませる。"""
    store = Store(path)
    if store.recovered:
        print(store.recovered, file=sys.stderr)
    store.reconcile_running()
    return store


def cmd_jobs(args) -> int:
    store = _open_store(args.db)
    for j in store.jobs():
        print(
            f"{j['id']}  {STATE_JA.get(j['state'], j['state']):<4} {time.strftime('%Y-%m-%d %H:%M', time.localtime(j['created']))}  {j['name']}"
        )
    return 0


def cmd_serve(args) -> int:
    from .web.server import run_server

    run_server(
        host=args.host,
        port=args.port,
        db=args.db,
        token=args.token,
        open_browser=not args.no_browser,
    )
    return 0


def cmd_app(args) -> int:
    from .desktop import run_app

    run_app(db=args.db, roots=getattr(args, "paths", None) or [])
    return 0


def ensure_std_streams() -> None:
    """標準出力・標準エラーが無いとき（窓の exe・pythonw）は捨て先へ向け、表示のための書き込みで落ちないようにする。

    日本語を表せない文字コード（日本語以外の Windows でパイプやファイルへ出すときの cp1252 など）でも、
    出せない文字を「?」にして書き続ける（そのままだと --version や --help の表示だけで落ちる）。
    """
    for name in ("stdout", "stderr"):
        stream = getattr(sys, name)
        if stream is None:
            setattr(sys, name, open(os.devnull, "w", encoding="utf-8"))
        elif hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(errors="replace")
            except (OSError, ValueError):
                pass


def _alert(message: str) -> None:
    """コンソールの無いアプリ版で、知らせたいことを窓で出す（Windows 以外や窓を出せないときは何もしない）。"""
    try:
        import ctypes

        ctypes.windll.user32.MessageBoxW(None, message, "個人情報チェッカー", 0x10)
    except Exception:
        pass


COMMANDS = ("scan", "report", "jobs", "serve", "dummy")


class _VersionAction(argparse.Action):
    """--version: 1 行目に版、2 行目に検出のエンジン。検出器は使うときまで読み込まない（他の指定の起動を遅くしない）。"""

    def __init__(self, option_strings, dest=argparse.SUPPRESS, default=argparse.SUPPRESS, help=None):
        super().__init__(option_strings=option_strings, dest=dest, default=default, nargs=0, help=help)

    def __call__(self, parser, namespace, values, option_string=None):
        from . import detectors

        engine = detectors.rust_status()
        print(f"個人情報チェッカー {__version__}\n検出エンジン: {engine}")
        parser.exit()


def app_main(argv: list[str]) -> int:
    """アプリ版（PiiChecker.exe）の入口。引数があっても窓を開き、コマンドの処理へは入らない。

    エクスプローラーでフォルダやファイルを exe へドラッグして離す・「送る」から開くと、そのパスが引数で渡るので、
    それを検査の対象に入れた状態で窓を開く。受け付けるのは保存先の指定（--db）とパスだけ。
    """
    ensure_std_streams()
    ap = argparse.ArgumentParser(prog="PiiChecker", add_help=False)
    ap.add_argument("--db")
    ap.add_argument("paths", nargs="*")
    args, _unknown = ap.parse_known_args(argv)
    # ドライブの直下を落とすと "D:\" の末尾の \" が引用符の逃がしと読まれ、D:" で届くので戻す
    paths = [p[:-1] + "\\" if len(p) == 3 and p.endswith(':"') else p for p in args.paths]
    if paths and paths[0] == "app":
        paths = paths[1:]
    command = next((p for p in paths if p in COMMANDS), None)
    if command or _unknown:
        _alert(
            f"「{command or _unknown[0]}」はコマンド版の指定です。PiiChecker.exe は画面で使う版なので、コマンドでは使えません。\n\n"
            "コマンドで使うときは、PiiChecker.exe と同じ場所にある cmd フォルダの PiiChecker-cmd.exe を使ってください。"
        )
        return 2
    try:
        return cmd_app(argparse.Namespace(db=args.db, paths=paths))
    except StoreOpenError as e:
        _alert(str(e))
        return 2


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="PiiChecker-cmd",
        description="フォルダ内の個人情報らしきものを探してレポートにする",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument(
        "--version",
        action=_VersionAction,
        help="版と、検出に使っているエンジン（Rust 拡張か Python か）を表示して終わる",
    )
    ap.add_argument(
        "--db",
        help="検査結果を保存するファイル（既定: %%LOCALAPPDATA%%/PiiChecker/jobs.sqlite3）",
    )
    sub = ap.add_subparsers(dest="cmd")

    s = sub.add_parser("scan", help="フォルダを検査してレポートを出す")
    s.add_argument(
        "roots",
        nargs="*",
        help="検査するフォルダまたはファイル（\\\\NAS\\共有 の形も可）",
    )
    s.add_argument(
        "-o",
        "--output",
        help="レポート（.xlsx）の出力先（既定はドキュメント。検査するフォルダの中は指定できない）",
    )
    s.add_argument("--csv", action="store_true", help="CSV も出す")
    s.add_argument(
        "--workers",
        type=int,
        help="同時に検査するファイル数（既定: CPU数-1、最大12。空きメモリが少なければ減らす）",
    )
    s.add_argument(
        "--timeout",
        type=int,
        default=DEFAULT_TIMEOUT,
        help="1ファイルあたりの時間制限（秒。既定 1800 = 30分）",
    )
    s.add_argument("--password-file", help="試すパスワードの一覧（UTF-8・1行1つ）")
    s.add_argument("--no-ask", action="store_true", help="最後にパスワードを聞かない")
    s.add_argument(
        "--no-reuse",
        action="store_true",
        help="前回から変わっていないファイルも全部読み直す（既定は前回の結果を使い回して速くする）",
    )
    s.add_argument(
        "--ocr",
        action="store_true",
        help="画像・画像PDFの文字を OCR で読む（遅い。既定は読まず、その分は検査不能になる）",
    )
    s.add_argument(
        "--no-ocr",
        action="store_true",
        help="OCR をしない（既定。前の版の打ち方のために残している。--ocr より優先）",
    )
    s.add_argument(
        "--deep-image-sweep",
        action="store_true",
        help="ディスクイメージの空き領域（削除されたファイル）も調べる（時間がかかる）",
    )
    s.add_argument("--temp-dir", help="展開に使う一時フォルダ（空きの多いドライブを指定）")
    s.add_argument("--sevenzip", help="7z.exe の場所")
    s.add_argument("--resume", metavar="ジョブID", help="中断したジョブを続きから再開する")
    s.add_argument(
        "--exit-by-verdict",
        action="store_true",
        help="最後まで検査できたときの終了コードを総合判定で変える（0=検出なし、1=個人情報の可能性あり、"
        "4=要確認・言い切れない。2=指定の誤り・3=途中で止めた は付けなくても同じ）",
    )
    s.add_argument(
        "--allow-file",
        metavar="ファイル",
        help="拾わない値（許可リスト）の一覧（UTF-8・1行に1つ。自社の代表番号・所在地・見本の氏名など）",
    )
    s.add_argument(
        "--rules-file",
        metavar="ファイル",
        help="自分で足す規則の一覧（UTF-8・1行に1つ「名前 | 探す語か正規表現 | 確度」。例: 社員番号 | EMP-\\d{6} | 中）",
    )
    c = s.add_argument_group(
        "接続方式で指定する（フォルダの代わりに。パスワードは聞いて使うだけで保存しない）",
        "例: scan --connect smb --host nas01 --share 総務 --path 2024年度 --user taro / "
        "scan --connect ftps --host 192.168.0.5 --path 共有 --user taro",
    )
    c.add_argument(
        "--connect",
        choices=["smb", "ftp", "ftps", "ftps-implicit"],
        help="接続方式（smb = Windows 共有・Samba、ftps = 明示的 TLS、ftps-implicit = 暗黙的 TLS）",
    )
    c.add_argument("--host", help="サーバーの名前か IP アドレス")
    c.add_argument("--share", help="SMB の共有名")
    c.add_argument(
        "--path", help="共有・FTP の中のフォルダ（例 総務/2024年度。既定は SMB は共有の一番上、FTP はログインした場所）"
    )
    c.add_argument(
        "--user",
        help="ユーザー名（空なら SMB は今の Windows のアカウント、FTP は匿名）",
    )
    c.add_argument("--port", type=int, help="ポート（FTP のみ。既定 21・暗黙的 TLS は 990）")
    c.add_argument(
        "--encoding",
        choices=["auto", "utf-8", "cp932"],
        default="auto",
        help="FTP のファイル名の文字コード",
    )
    c.add_argument(
        "--verify-cert",
        action="store_true",
        help="FTPS でサーバーの証明書を確かめる（自己署名なら付けない）",
    )
    c.add_argument(
        "--conn-password-file",
        help="接続のパスワードを1行で書いたファイル（無人実行用。無ければコンソールで聞く）",
    )
    s.set_defaults(func=cmd_scan)

    r = sub.add_parser("report", help="保存済みジョブのレポートを出す")
    r.add_argument("job")
    r.add_argument("-o", "--output", help="レポート（.xlsx）の出力先（既定はドキュメント）")
    r.add_argument("--csv", action="store_true")
    r.set_defaults(func=cmd_report)

    d = sub.add_parser(
        "dummy",
        help="個人情報をダミーに置き換えた写しを作る（AI などへ渡す前に。元のファイルは変えない）",
        description="ファイルの中の個人情報だけを「人名A」「電話番号B」のようなダミーに置き換え、同じ形式の別のファイル"
        "「元の名前（ダミー化）.拡張子」を作る。元のファイルは変えない。",
        epilog="例: dummy 顧客一覧.xlsx 議事録.docx --types 氏名,電話番号\n"
        "対応: csv・tsv・txt・xlsx・xlsm・docx・pptx・PDF・SQLite・SQL のダンプ・Access・Oracle のダンプ",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    d.add_argument(
        "files", nargs="*", help="ダミー化するファイル（複数可。同じ値はファイルをまたいで同じダミーにそろえる）"
    )
    d.add_argument(
        "--types",
        metavar="種類",
        help="置き換える種類（例: 氏名,電話番号。既定は全部）。選べる名前は --list-types で出る",
    )
    d.add_argument("--ranks", metavar="確度", help="置き換える確度（例: 高,中。既定は全部＝高・中・低）")
    d.add_argument(
        "--style",
        choices=["label", "same", "shape", "fixed"],
        default="label",
        help="ダミーの作り方（既定 label＝「人名A」の形。same＝「氏名_3f9a1c2b」の形・shape＝形を保つ・fixed＝＊＊＊）",
    )
    d.add_argument("--out-dir", metavar="フォルダ", help="写しを置くフォルダ（既定は元のファイルと同じフォルダ）")
    d.add_argument(
        "--save-map",
        nargs="?",
        const="",
        metavar="CSVの置き場",
        help="元の値とダミーの対応表を CSV に残す（既定は残さない。置き場を省くと最初の元のファイルと同じフォルダ、"
        "フォルダを渡すとその中）。対応表には元の値が入るので、AI などへ渡さないこと",
    )
    d.add_argument(
        "--password-file", metavar="ファイル", help="暗号化されたファイルのパスワードの一覧（UTF-8・1行1つ）"
    )
    d.add_argument("--ocr", action="store_true", help="スキャンした PDF の文字を OCR で読む（遅い）")
    d.add_argument("--temp-dir", metavar="フォルダ", help="展開に使う一時フォルダ")
    d.add_argument(
        "--timeout", type=int, default=DEFAULT_TIMEOUT, metavar="秒", help="1ファイルあたりの時間制限（秒。既定 1800）"
    )
    d.add_argument("--list-types", action="store_true", help="選べる種類とダミーの作り方を出して終わる")
    d.set_defaults(func=cmd_dummy)

    j = sub.add_parser("jobs", help="ジョブの一覧")
    j.set_defaults(func=cmd_jobs)

    w = sub.add_parser("serve", help="Web 版を起動する（ブラウザで操作）")
    w.add_argument("--host", default="127.0.0.1", help="待ち受けるアドレス（既定は自分の PC だけ）")
    w.add_argument("--port", type=int, default=8765)
    w.add_argument(
        "--token",
        help="他の PC から使うときの合言葉（127.0.0.1・localhost・::1 以外で待ち受けるときは必須）",
    )
    w.add_argument("--no-browser", action="store_true", help="起動時にブラウザを開かない")
    w.set_defaults(func=cmd_serve)

    a = sub.add_parser("app", help="アプリ版を起動する（窓で操作）")
    a.add_argument("paths", nargs="*", help="検査の対象に入れておくフォルダ・ファイル")
    a.set_defaults(func=cmd_app)
    return ap


def main(argv: list[str] | None = None) -> int:
    ensure_std_streams()
    ap = build_parser()
    if argv is None:
        argv = sys.argv[1:]
    args = ap.parse_args(argv)
    if not getattr(args, "cmd", None):
        # サブコマンドが無ければアプリ版。全体の指定（--db 等）はサブコマンドより前に置く決まりなので、後ろに app を足す
        # （「PiiChecker.exe --db D:\x\jobs.sqlite3」で保存先を変えて窓を開けるように）
        args = ap.parse_args(argv + ["app"])
    if args.cmd == "scan" and not args.roots and not args.resume and not args.connect:
        if any(getattr(args, n, None) for n in ("host", "share", "path", "user", "port")):
            ap.error(
                "--host などの接続方式の指定は --connect と一緒に使ってください（例: --connect smb --host nas01 --share 総務）"
            )
        ap.error("検査するフォルダを指定してください（例: python -m pii_checker scan \\\\nas\\share）")
    try:
        return args.func(args)
    except StoreOpenError as e:
        print(e, file=sys.stderr)
        if args.cmd == "app":
            # 窓で開くときは、上の表示が見えないこともあるので窓でも知らせる
            _alert(str(e))
        return 2
