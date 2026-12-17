#!/usr/bin/env python3
"""IMAP 메일함 전체를 .eml 로 내려받는 읽기 전용 백업 스크립트.

- 모든 폴더를 SELECT readonly 로 연다.
- 본문은 BODY.PEEK[] 로 받아 읽음 표시(\\Seen)를 바꾸지 않는다.
- 삭제/이동/복사/플래그 변경 명령은 코드 수준에서 차단한다.
- 비밀번호는 실행 시 getpass 로 입력받는다.
- 이미 받은 메일은 (UIDVALIDITY, UID) 기준으로 건너뛰어 이어받기가 된다.

사용 예:
  python3 imap_backup.py --host imap.example.com --port 993 --security ssl \
      --user me@example.com --out ~/Documents/groupware_backup/mail
"""

import argparse
import base64
import email
import email.policy
import getpass
import imaplib
import json
import os
import re
import socket
import ssl
import sys
import time

# ---------------------------------------------------------------------------
# 헬퍼: 판별/변환 로직
# ---------------------------------------------------------------------------

def decode_imap_utf7(name):
    """IMAP modified UTF-7(RFC 3501 5.1.3) 폴더명을 일반 문자열로 바꾼다."""
    if isinstance(name, bytes):
        name = name.decode("ascii", errors="replace")
    out = []
    i = 0
    while i < len(name):
        ch = name[i]
        if ch != "&":
            out.append(ch)
            i += 1
            continue
        end = name.find("-", i)
        if end == -1:  # 잘못된 형식: 원문 유지
            out.append(name[i:])
            break
        chunk = name[i + 1:end]
        if chunk == "":
            out.append("&")
        else:
            b64 = chunk.replace(",", "/")
            b64 += "=" * (-len(b64) % 4)
            try:
                out.append(base64.b64decode(b64).decode("utf-16-be"))
            except Exception:
                out.append(name[i:end + 1])
        i = end + 1
    return "".join(out)


_INVALID_CHARS = re.compile(r'[<>:"/\\|?*\x00-\x1f\x7f]')
_WINDOWS_RESERVED = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{n}" for n in range(1, 10)),
    *(f"LPT{n}" for n in range(1, 10)),
}


def safe_name(text, fallback="_"):
    """파일/폴더 이름 한 조각을 안전하게 만든다. 공백은 언더바로 바꾼다."""
    text = _INVALID_CHARS.sub("_", text)
    text = re.sub(r"\s+", "_", text.strip())
    text = text.rstrip(". ")
    if not text or text in {".", ".."}:
        text = fallback
    if text.upper().split(".")[0] in _WINDOWS_RESERVED:
        text = "_" + text
    return text[:120]


def folder_to_relpath(decoded_name, delimiter):
    """IMAP 폴더 계층(예: 'INBOX/거래처 A')을 로컬 상대 경로로 바꾼다."""
    parts = decoded_name.split(delimiter) if delimiter else [decoded_name]
    return os.path.join(*[safe_name(p) for p in parts if p != ""] or ["_"])


_LIST_RE = re.compile(
    rb'^\((?P<flags>[^)]*)\)\s+(?P<delim>"(?:[^"\\]|\\.)*"|NIL)\s+(?P<name>.*)$',
    re.IGNORECASE,
)


def _unquote(raw):
    raw = raw.strip()
    if raw.startswith(b'"') and raw.endswith(b'"') and len(raw) >= 2:
        raw = re.sub(rb"\\(.)", rb"\1", raw[1:-1])
    return raw


def parse_list_response(item):
    """imaplib LIST 응답 한 줄을 (flags, delimiter, raw_name) 으로 파싱한다.

    raw_name 은 서버가 쓰는 인코딩된 이름(SELECT 할 때 그대로 사용).
    """
    literal = None
    if isinstance(item, tuple):  # 폴더명이 literal 로 온 경우
        head, literal = item
    else:
        head = item
    m = _LIST_RE.match(head.strip())
    if not m:
        raise ValueError(f"LIST 응답을 해석하지 못함: {item!r}")
    flags = m.group("flags").decode("ascii", "replace").split()
    delim_raw = m.group("delim")
    delim = None if delim_raw.upper() == b"NIL" else _unquote(delim_raw).decode()
    name = literal if literal is not None else _unquote(m.group("name"))
    return flags, delim, name.decode("ascii", "replace") if isinstance(name, bytes) else name


def quote_mailbox(raw_name):
    escaped = raw_name.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def is_selectable(flags):
    lowered = {f.lower() for f in flags}
    return "\\noselect" not in lowered and "\\nonexistent" not in lowered


def has_attachment(raw_bytes):
    """메일 원문에 첨부파일 파트가 있는지 판별한다."""
    msg = email.message_from_bytes(raw_bytes, policy=email.policy.default)
    for part in msg.walk():
        if part.is_multipart():
            continue
        disp = part.get_content_disposition()
        if disp == "attachment":
            return True
        if part.get_filename() and part.get_content_maintype() not in ("text", "multipart"):
            return True
    return False


def eml_filename(uidvalidity, uid):
    return f"{uidvalidity}_{uid}.eml"


def parse_eml_filename(fname):
    m = re.fullmatch(r"(\d+)_(\d+)\.eml", fname)
    return (int(m.group(1)), int(m.group(2))) if m else None


def extract_body(fetch_data):
    """UID FETCH 응답에서 원문 바이트를 꺼낸다."""
    for part in fetch_data:
        if isinstance(part, tuple) and b"BODY[]" in part[0].upper():
            return part[1]
    return None


def require(value, name):
    if value is None or (isinstance(value, str) and not value.strip()):
        raise ValueError(f"필수 설정값이 없습니다: {name}")
    return value


# ---------------------------------------------------------------------------
# 읽기 전용 IMAP 연결
# ---------------------------------------------------------------------------

class ReadOnlyGuard:
    """imaplib 연결을 감싸서 허용한 읽기 명령만 통과시킨다."""

    _ALLOWED_UID = {"SEARCH", "FETCH"}

    def __init__(self, conn):
        self._c = conn

    def login(self, user, password):
        return self._c.login(user, password)

    def capability(self):
        return self._c.capability()

    def list(self):
        return self._c.list()

    def select(self, mailbox):
        return self._c.select(mailbox, readonly=True)

    def response(self, code):
        return self._c.response(code)

    def close_readonly(self):
        # readonly 로 연 폴더에서 CLOSE 는 expunge 를 하지 않지만,
        # 안전하게 UNSELECT/CLOSE 를 보내지 않고 다음 SELECT 로 넘어간다.
        pass

    def logout(self):
        try:
            return self._c.logout()
        except Exception:
            pass

    def uid(self, command, *args):
        cmd = command.upper()
        if cmd not in self._ALLOWED_UID:
            raise PermissionError(f"읽기 전용 모드: UID {cmd} 차단")
        if cmd == "FETCH":
            spec = " ".join(str(a) for a in args[1:]).upper()
            if "BODY[" in spec.replace("BODY.PEEK[", ""):
                raise PermissionError("BODY[] 는 읽음 표시를 바꾸므로 BODY.PEEK[] 만 허용")
        return self._c.uid(command, *args)

    def __getattr__(self, item):
        raise PermissionError(f"읽기 전용 모드: '{item}' 사용 차단")


def connect(host, port, security, timeout):
    if security == "ssl":
        ctx = ssl.create_default_context()
        conn = imaplib.IMAP4_SSL(host, port, ssl_context=ctx, timeout=timeout)
    elif security == "starttls":
        conn = imaplib.IMAP4(host, port, timeout=timeout)
        conn.starttls(ssl_context=ssl.create_default_context())
    elif security == "plain":
        conn = imaplib.IMAP4(host, port, timeout=timeout)
    else:
        raise ValueError(f"알 수 없는 보안 방식: {security}")
    return ReadOnlyGuard(conn)


class StopBackup(Exception):
    """IMAP 사용 불가 등, 더 진행하지 않고 멈춰야 하는 상황."""


def open_session(args, password):
    try:
        conn = connect(args.host, args.port, args.security, args.timeout)
    except (ConnectionRefusedError, socket.timeout, TimeoutError, OSError) as e:
        raise StopBackup(
            f"IMAP 서버({args.host}:{args.port})에 연결할 수 없습니다: {e}\n"
            "IMAP 이 꺼져 있거나 차단되어 있을 수 있습니다. 여기서 멈춥니다."
        ) from e
    try:
        conn.login(args.user, password)
    except imaplib.IMAP4.error as e:
        conn.logout()
        raise StopBackup(
            f"로그인 거부: {e}\n"
            "비밀번호 오류이거나 IMAP 사용이 관리자에 의해 막혀 있을 수 있습니다. 여기서 멈춥니다."
        ) from e
    return conn


# ---------------------------------------------------------------------------
# 백업 본체
# ---------------------------------------------------------------------------

def list_folders(conn):
    typ, data = conn.list()
    if typ != "OK":
        raise StopBackup(f"폴더 목록 조회 실패: {typ} {data}")
    folders = []
    for item in data:
        if item is None:
            continue
        flags, delim, raw = parse_list_response(item)
        folders.append({"flags": flags, "delim": delim, "raw": raw,
                        "name": decode_imap_utf7(raw)})
    return folders


def backup_folder(conn, folder, out_root, report_failures):
    rel = folder_to_relpath(folder["name"], folder["delim"])
    local_dir = os.path.join(out_root, rel)
    os.makedirs(local_dir, exist_ok=True)

    typ, data = conn.select(quote_mailbox(folder["raw"]))
    if typ != "OK":
        raise RuntimeError(f"SELECT 실패: {data}")
    _, uv = conn.response("UIDVALIDITY")
    uidvalidity = int(uv[0]) if uv and uv[0] else 0

    typ, data = conn.uid("SEARCH", None, "ALL")
    if typ != "OK":
        raise RuntimeError(f"UID SEARCH 실패: {data}")
    server_uids = [int(x) for x in (data[0] or b"").split()]

    have = set()
    for f in os.listdir(local_dir):
        parsed = parse_eml_filename(f)
        if parsed and parsed[0] == uidvalidity:
            have.add(parsed[1])

    todo = [u for u in server_uids if u not in have]
    print(f"  [{folder['name']}] 서버 {len(server_uids)}통, 기존 {len(server_uids) - len(todo)}통, "
          f"새로 받을 메일 {len(todo)}통", flush=True)

    for n, uid in enumerate(todo, 1):
        try:
            typ, fdata = conn.uid("FETCH", str(uid), "(BODY.PEEK[])")
            raw = extract_body(fdata) if typ == "OK" else None
            if raw is None:
                raise RuntimeError(f"본문 없음 ({typ})")
            final = os.path.join(local_dir, eml_filename(uidvalidity, uid))
            tmp = final + ".part"
            with open(tmp, "wb") as fh:
                fh.write(raw)
            os.replace(tmp, final)  # 완전히 받은 파일만 남긴다
        except (imaplib.IMAP4.abort, ConnectionError, socket.timeout):
            raise  # 연결 끊김: 상위에서 재접속 후 이어받기
        except Exception as e:
            report_failures.append({"folder": folder["name"], "uid": uid, "error": str(e)})
        if n % 50 == 0:
            print(f"    ... {n}/{len(todo)}", flush=True)

    # 로컬 집계
    server_set = set(server_uids)
    local_files = [f for f in os.listdir(local_dir)
                   if (p := parse_eml_filename(f)) and p[0] == uidvalidity and p[1] in server_set]
    with_att = 0
    for f in local_files:
        try:
            with open(os.path.join(local_dir, f), "rb") as fh:
                if has_attachment(fh.read()):
                    with_att += 1
        except Exception:
            pass
    return {
        "folder": folder["name"],
        "local_dir": rel,
        "server_count": len(server_uids),
        "local_count": len(local_files),
        "with_attachments": with_att,
    }


def run(args):
    require(args.host, "--host")
    require(args.port, "--port")
    require(args.user, "--user")
    require(args.security, "--security")
    require(args.out, "--out")

    out_root = os.path.expanduser(args.out)
    os.makedirs(out_root, exist_ok=True)
    password = getpass.getpass(f"{args.user} 비밀번호: ")
    if not password:
        raise ValueError("비밀번호가 비어 있습니다.")

    conn = open_session(args, password)
    folders = list_folders(conn)
    print(f"폴더 {len(folders)}개 발견:")
    for f in folders:
        print(f"  - {f['name']}  {' '.join(f['flags'])}")

    results, failures = [], []
    for folder in folders:
        if not is_selectable(folder["flags"]):
            continue
        for attempt in range(1, args.retries + 2):
            try:
                results.append(backup_folder(conn, folder, out_root, failures))
                break
            except (imaplib.IMAP4.abort, ConnectionError, socket.timeout, OSError) as e:
                print(f"  연결 끊김({e}). 재접속 {attempt}/{args.retries} ...", flush=True)
                conn.logout()
                if attempt > args.retries:
                    failures.append({"folder": folder["name"], "uid": None,
                                     "error": f"연결 반복 실패: {e}"})
                    break
                time.sleep(min(30, 2 ** attempt))
                conn = open_session(args, password)
            except Exception as e:
                failures.append({"folder": folder["name"], "uid": None, "error": str(e)})
                break
    conn.logout()

    report = {"finished_at": time.strftime("%Y-%m-%d %H:%M:%S"),
              "folders": results, "failures": failures}
    with open(os.path.join(out_root, "backup_report.json"), "w", encoding="utf-8") as fh:
        json.dump(report, fh, ensure_ascii=False, indent=2)

    print("\n=== 결과 ===")
    print(f"{'폴더':<30} {'서버':>6} {'로컬':>6} {'첨부있음':>8}")
    for r in results:
        print(f"{r['folder']:<30} {r['server_count']:>6} {r['local_count']:>6} {r['with_attachments']:>8}")
    print(f"\n실패 {len(failures)}건" + (" (backup_report.json 참고)" if failures else ""))
    return 0 if not failures else 2


def build_parser():
    p = argparse.ArgumentParser(description="IMAP 메일함 읽기 전용 백업")
    p.add_argument("--host", required=True, help="IMAP 서버 주소 (환경설정에서 확인)")
    p.add_argument("--port", required=True, type=int, help="IMAP 포트 (예: 993)")
    p.add_argument("--security", required=True, choices=["ssl", "starttls", "plain"],
                   help="접속 보안 방식")
    p.add_argument("--user", required=True, help="IMAP 로그인 아이디")
    p.add_argument("--out", required=True, help="저장 폴더 (예: ~/Documents/groupware_backup/mail)")
    p.add_argument("--timeout", type=int, default=60, help="소켓 타임아웃(초)")
    p.add_argument("--retries", type=int, default=3, help="연결 끊김 시 재접속 횟수")
    return p


def main():
    args = build_parser().parse_args()
    try:
        sys.exit(run(args))
    except StopBackup as e:
        print(f"\n[중단] {e}", file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        print("\n중단됨. 다시 실행하면 받은 메일은 건너뛰고 이어받습니다.", file=sys.stderr)
        sys.exit(130)


if __name__ == "__main__":
    main()
