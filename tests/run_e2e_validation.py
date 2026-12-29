# -*- coding: utf-8 -*-
"""
《软件安全》课程大作业 - MSVC x64 全链路三端端到端实机验证脚本
覆盖：
  1. P0 文件管理（目录浏览、分片下载 SHA-256、上传覆盖）与进程控制（ps / pstart / pkill 存活与退出核验）
  2. 拓展 2 对抗对照：
     - Agent V2 + GuardHook V1 (deny) -> 验证 V2 绕过 V1 高层 Hook
     - Agent V2 + GuardHook V2 (deny) -> 验证 V2 在 ntdll/DXGI 层重新拦截（文件原哈希 & 进程仍存活）
     - Agent V2 + GuardHook V2 (allow) -> 验证 V2 放行后文件替换、进程退出、有效 JPEG 截屏
  3. 异常边界：Guard 退出不可用 Fail-Closed + 紧随心跳不串包
所有实验均在 127.0.0.1 隔离回环端口运行，结束后清理全部子进程并保存原始日志至 build/validation/e2e-20261228/。
"""

import hashlib
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BIN_DIR = ROOT / "bin" / "x64"
OUT_DIR = ROOT / "build" / "validation" / "e2e-20261228"


def sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest().upper()


def is_pid_alive(pid: int) -> bool:
    r = subprocess.run(
        ["tasklist", "/FI", f"PID eq {pid}", "/NH"],
        capture_output=True,
        text=True,
        encoding="gbk",
        errors="ignore",
    )
    return str(pid) in r.stdout


def kill_proc_quiet(proc):
    if proc is None:
        return
    try:
        proc.terminate()
        proc.wait(timeout=3)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def run_controller(port: int, commands: list[str], cwd: Path, timeout: int = 30) -> str:
    stdin_text = "\n".join(commands + ["disconnect"]) + "\n"
    r = subprocess.run(
        [str(BIN_DIR / "Controller.exe"), "--ip", "127.0.0.1", "--port", str(port)],
        input=stdin_text,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        cwd=str(cwd),
        timeout=timeout,
    )
    return r.stdout + ("\n[STDERR]\n" + r.stderr if r.stderr else "")


def spawn_dummy_target() -> subprocess.Popen:
    return subprocess.Popen(
        ["cmd.exe", "/c", "ping -n 60 127.0.0.1 >nul"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )


def prepare_case_dir(name: str) -> tuple[Path, Path, Path, Path]:
    cdir = OUT_DIR / name
    if cdir.exists():
        shutil.rmtree(cdir)
    cdir.mkdir(parents=True)
    exp_root = cdir / "exp_root"
    (exp_root / "空目录").mkdir(parents=True)
    (exp_root / "子目录").mkdir(parents=True)
    (exp_root / "课程 说明.txt").write_bytes(b"abcde")
    (exp_root / "零字节.txt").write_bytes(b"")
    (exp_root / "子目录" / "标记.bin").write_bytes(b"XYZ")

    src_file = cdir / "source.txt"
    dst_file = cdir / "target.txt"
    src_file.write_bytes(b"NEW_SOURCE_PAYLOAD_2026_VERIFIED\n")
    dst_file.write_bytes(b"ORIGINAL_TARGET_PAYLOAD_V1\n")
    return cdir, exp_root, src_file, dst_file


def main() -> int:
    if OUT_DIR.exists():
        shutil.rmtree(OUT_DIR)
    OUT_DIR.mkdir(parents=True)

    summary_lines = [
        "MSVC 2022 x64 全链路三端端到端实机验证记录",
        f"测试时间: {time.strftime('%Y-%m-%d %H:%M:%S')}",
        "运行地址: 127.0.0.1 (隔离回环)",
        "",
    ]

    all_ok = True

    # ------------------------------------------------------------------
    # 场景 1: P0 全链路（文件浏览/下载/上传 + 进程 ps/pstart/pkill，先 deny 后 allow）
    # ------------------------------------------------------------------
    c1, root1, src1, dst1 = prepare_case_dir("case1_p0_full")
    orig_hash = sha256_file(dst1)
    src_hash = sha256_file(src1)
    course_hash = sha256_file(root1 / "课程 说明.txt")
    dl_file = c1 / "downloaded_course.txt"
    dummy1 = spawn_dummy_target()
    agent1 = guard1 = None
    try:
        guard1 = subprocess.Popen([str(BIN_DIR / "Guard.exe"), "--auto-allow"], cwd=str(c1))
        time.sleep(0.8)
        agent1 = subprocess.Popen(
            [str(BIN_DIR / "Agent.exe"), "--port", "19701", "--root", str(root1), "--test-auto-consent"],
            cwd=str(c1),
        )
        time.sleep(0.8)

        out1 = run_controller(
            19701,
            [
                "ls .",
                f'download "课程 说明.txt" "{dl_file}"',
                f'upload "{src1}" "{dst1}"',
                "ps",
                'pstart cmd.exe /c ping -n 45 127.0.0.1 >nul',
                f"pkill {dummy1.pid}",
                "ping",
            ],
            c1,
        )
        (c1 / "controller.log").write_text(out1, encoding="utf-8")

        m_started = re.search(r"PID=(\d+)", out1)
        started_pid = int(m_started.group(1)) if m_started else 0
        if started_pid:
            subprocess.run(["taskkill", "/PID", str(started_pid), "/F"], capture_output=True)

        dl_ok = dl_file.exists() and sha256_file(dl_file) == course_hash
        up_ok = sha256_file(dst1) == src_hash
        kill_ok = not is_pid_alive(dummy1.pid)
        ps_ok = "进程总数=" in out1
        pstart_ok = started_pid > 0
        ok1 = dl_ok and up_ok and kill_ok and ps_ok and pstart_ok
        all_ok = all_ok and ok1
        summary_lines.append(
            f"[场景1 P0 全链路(allow)] {'PASS' if ok1 else 'FAIL'} | "
            f"download_sha256_match={dl_ok} | upload_sha256_match={up_ok} | "
            f"ps_ok={ps_ok} | pstart_pid={started_pid} | pkill_exited={kill_ok}"
        )
    finally:
        kill_proc_quiet(agent1)
        kill_proc_quiet(guard1)
        kill_proc_quiet(dummy1)
        time.sleep(0.5)

    # ------------------------------------------------------------------
    # 场景 2: 拓展 2 — Agent V2 + GuardHook V1 (--auto-deny) -> 绕过 V1 高层 Hook
    # ------------------------------------------------------------------
    c2, root2, src2, dst2 = prepare_case_dir("case2_v2_bypass_v1")
    src2_hash = sha256_file(src2)
    dummy2 = spawn_dummy_target()
    agent2 = guard2 = None
    try:
        agent2 = subprocess.Popen(
            [str(BIN_DIR / "Agent.exe"), "--v2", "--port", "19702", "--root", str(root2), "--test-auto-consent"],
            cwd=str(c2),
        )
        time.sleep(0.8)
        guard2 = subprocess.Popen(
            [str(BIN_DIR / "Guard.exe"), "--auto-deny", "--inject", str(agent2.pid), "--hook-mode", "v1"],
            cwd=str(c2),
        )
        time.sleep(1.2)

        out2 = run_controller(19702, [f'upload "{src2}" "{dst2}"', f"pkill {dummy2.pid}", "ping"], c2)
        (c2 / "controller.log").write_text(out2, encoding="utf-8")

        bypass_file = sha256_file(dst2) == src2_hash
        bypass_kill = not is_pid_alive(dummy2.pid)
        ok2 = bypass_file and bypass_kill
        all_ok = all_ok and ok2
        summary_lines.append(
            f"[场景2 拓展2: Agent V2 + GuardHook V1(deny)] {'PASS' if ok2 else 'FAIL'} | "
            f"v2_bypassed_file={bypass_file} | v2_bypassed_kill={bypass_kill}"
        )
    finally:
        kill_proc_quiet(agent2)
        kill_proc_quiet(guard2)
        kill_proc_quiet(dummy2)
        time.sleep(0.5)

    # ------------------------------------------------------------------
    # 场景 3: 拓展 2 — Agent V2 + GuardHook V2 (--auto-deny) -> 二次拦截生效
    # ------------------------------------------------------------------
    c3, root3, src3, dst3 = prepare_case_dir("case3_v2_blocked_by_v2")
    orig3_hash = sha256_file(dst3)
    jpg3 = c3 / "blocked_screen.jpg"
    dummy3 = spawn_dummy_target()
    agent3 = guard3 = None
    try:
        agent3 = subprocess.Popen(
            [str(BIN_DIR / "Agent.exe"), "--v2", "--port", "19703", "--root", str(root3), "--test-auto-consent"],
            cwd=str(c3),
        )
        time.sleep(0.8)
        guard3 = subprocess.Popen(
            [str(BIN_DIR / "Guard.exe"), "--auto-deny", "--inject", str(agent3.pid), "--hook-mode", "v2"],
            cwd=str(c3),
        )
        time.sleep(1.2)

        out3 = run_controller(
            19703,
            [f'upload "{src3}" "{dst3}"', f"pkill {dummy3.pid}", f'screen "{jpg3}"', "ping"],
            c3,
        )
        (c3 / "controller.log").write_text(out3, encoding="utf-8")

        file_preserved = sha256_file(dst3) == orig3_hash
        proc_survived = is_pid_alive(dummy3.pid)
        screen_blocked = not jpg3.exists()
        ping_ok = "[心跳]" in out3
        ok3 = file_preserved and proc_survived and screen_blocked and ping_ok
        all_ok = all_ok and ok3
        summary_lines.append(
            f"[场景3 拓展2: Agent V2 + GuardHook V2(deny)] {'PASS' if ok3 else 'FAIL'} | "
            f"target_hash_preserved={file_preserved} | proc_survived={proc_survived} | "
            f"screen_blocked={screen_blocked} | ping_ok={ping_ok}"
        )
    finally:
        kill_proc_quiet(agent3)
        kill_proc_quiet(guard3)
        kill_proc_quiet(dummy3)
        time.sleep(0.5)

    # ------------------------------------------------------------------
    # 场景 4: 拓展 2 — Agent V2 + GuardHook V2 (--auto-allow) -> 放行正常执行 + 截屏 JPEG
    # ------------------------------------------------------------------
    c4, root4, src4, dst4 = prepare_case_dir("case4_v2_allowed_by_v2")
    src4_hash = sha256_file(src4)
    jpg4 = c4 / "screen_v2.jpg"
    dummy4 = spawn_dummy_target()
    agent4 = guard4 = None
    try:
        agent4 = subprocess.Popen(
            [str(BIN_DIR / "Agent.exe"), "--v2", "--port", "19704", "--root", str(root4), "--test-auto-consent"],
            cwd=str(c4),
        )
        time.sleep(0.8)
        guard4 = subprocess.Popen(
            [str(BIN_DIR / "Guard.exe"), "--auto-allow", "--inject", str(agent4.pid), "--hook-mode", "v2"],
            cwd=str(c4),
        )
        time.sleep(1.2)

        out4 = run_controller(
            19704,
            [f'upload "{src4}" "{dst4}"', f"pkill {dummy4.pid}", f'screen "{jpg4}"', "ping"],
            c4,
        )
        (c4 / "controller.log").write_text(out4, encoding="utf-8")

        file_replaced = sha256_file(dst4) == src4_hash
        proc_exited = not is_pid_alive(dummy4.pid)
        jpg_valid = False
        jpg_size = 0
        if jpg4.exists():
            data = jpg4.read_bytes()
            jpg_size = len(data)
            jpg_valid = len(data) > 100 and data[:2] == b"\xFF\xD8" and data[-2:] == b"\xFF\xD9"
        ok4 = file_replaced and proc_exited and jpg_valid
        all_ok = all_ok and ok4
        summary_lines.append(
            f"[场景4 拓展2: Agent V2 + GuardHook V2(allow)] {'PASS' if ok4 else 'FAIL'} | "
            f"file_replaced={file_replaced} | proc_exited={proc_exited} | "
            f"jpeg_valid={jpg_valid} ({jpg_size} bytes)"
        )
    finally:
        kill_proc_quiet(agent4)
        kill_proc_quiet(guard4)
        kill_proc_quiet(dummy4)
        time.sleep(0.5)

    # ------------------------------------------------------------------
    # 场景 5: 异常边界 — Guard 未启动 Fail-Closed + 紧跟心跳正常
    # ------------------------------------------------------------------
    c5, root5, src5, dst5 = prepare_case_dir("case5_guard_unavailable")
    orig5_hash = sha256_file(dst5)
    agent5 = None
    try:
        agent5 = subprocess.Popen(
            [str(BIN_DIR / "Agent.exe"), "--port", "19705", "--root", str(root5), "--test-auto-consent"],
            cwd=str(c5),
        )
        time.sleep(0.8)

        out5 = run_controller(19705, ["ls .", f'upload "{src5}" "{dst5}"', "ping"], c5)
        (c5 / "controller.log").write_text(out5, encoding="utf-8")

        unavail_ls = "被防护监测软件拦截" in out5 and "Guard不可用" in out5
        hash_kept = sha256_file(dst5) == orig5_hash
        ping_ok = "[心跳]" in out5
        ok5 = unavail_ls and hash_kept and ping_ok
        all_ok = all_ok and ok5
        summary_lines.append(
            f"[场景5 Guard不可用 Fail-Closed + 心跳] {'PASS' if ok5 else 'FAIL'} | "
            f"blocked_reason_ok={unavail_ls} | target_hash_kept={hash_kept} | ping_ok={ping_ok}"
        )
    finally:
        kill_proc_quiet(agent5)
        time.sleep(0.3)

    # ------------------------------------------------------------------
    # 场景 6: 回归 — Agent V1 + GuardHookDll V1(deny & allow) 单次弹窗与精准归因
    # ------------------------------------------------------------------
    c6d, root6d, src6d, dst6d = prepare_case_dir("case6a_v1_hook_v1_deny")
    orig6d_hash = sha256_file(dst6d)
    agent6d = guard6d = None
    ok6_deny = False
    deny_audit_cnt = -1
    try:
        agent6d = subprocess.Popen(
            [str(BIN_DIR / "Agent.exe"), "--port", "19706", "--root", str(root6d), "--test-auto-consent"],
            cwd=str(c6d),
        )
        time.sleep(0.8)
        guard6d = subprocess.Popen(
            [str(BIN_DIR / "Guard.exe"), "--auto-deny", "--inject", str(agent6d.pid), "--hook-mode", "v1"],
            cwd=str(c6d),
        )
        time.sleep(1.2)

        out6d = run_controller(19706, ["ls .", f'upload "{src6d}" "{dst6d}"', "ps", "ping"], c6d)
        (c6d / "controller.log").write_text(out6d, encoding="utf-8")

        audit_text = (c6d / "guard_audit.log").read_text(encoding="utf-8") if (c6d / "guard_audit.log").exists() else ""
        deny_lines = [ln for ln in audit_text.splitlines() if "DENY(AUTO-TEST)" in ln]
        deny_audit_cnt = len(deny_lines)
        blocked_count = out6d.count("被防护监测软件拦截 (3)")
        ok6_deny = (
            sha256_file(dst6d) == orig6d_hash
            and blocked_count == 3
            and deny_audit_cnt == 3
            and "[心跳]" in out6d
        )
    finally:
        kill_proc_quiet(agent6d)
        kill_proc_quiet(guard6d)
        time.sleep(0.5)

    c6a, root6a, src6a, dst6a = prepare_case_dir("case6b_v1_hook_v1_allow")
    src6a_hash = sha256_file(src6a)
    agent6a = guard6a = None
    ok6_allow = False
    allow_audit_cnt = -1
    try:
        agent6a = subprocess.Popen(
            [str(BIN_DIR / "Agent.exe"), "--port", "19707", "--root", str(root6a), "--test-auto-consent"],
            cwd=str(c6a),
        )
        time.sleep(0.8)
        guard6a = subprocess.Popen(
            [str(BIN_DIR / "Guard.exe"), "--auto-allow", "--inject", str(agent6a.pid), "--hook-mode", "v1"],
            cwd=str(c6a),
        )
        time.sleep(1.2)

        out6a = run_controller(19707, ["ls .", f'upload "{src6a}" "{dst6a}"', "ps", "ping"], c6a)
        (c6a / "controller.log").write_text(out6a, encoding="utf-8")

        audit_text = (c6a / "guard_audit.log").read_text(encoding="utf-8") if (c6a / "guard_audit.log").exists() else ""
        allow_lines = [ln for ln in audit_text.splitlines() if "ALLOW(AUTO-TEST)" in ln]
        allow_audit_cnt = len(allow_lines)
        ok6_allow = (
            sha256_file(dst6a) == src6a_hash
            and "[回执-成功]" in out6a
            and allow_audit_cnt == 3
            and "[心跳]" in out6a
        )
    finally:
        kill_proc_quiet(agent6a)
        kill_proc_quiet(guard6a)
        time.sleep(0.3)

    ok6 = ok6_deny and ok6_allow
    all_ok = all_ok and ok6
    summary_lines.append(
        f"[场景6 回归: Agent V1 + GuardHook V1 单次裁决] {'PASS' if ok6 else 'FAIL'} | "
        f"deny_ok={ok6_deny} (audit_events={deny_audit_cnt}/3) | "
        f"allow_ok={ok6_allow} (audit_events={allow_audit_cnt}/3)"
    )

    summary_lines.append("")
    summary_lines.append(f"总结论: {'ALL 6 SCENARIOS PASSED' if all_ok else 'SOME SCENARIOS FAILED'}")
    report_text = "\n".join(summary_lines) + "\n"
    (OUT_DIR / "验收记录.txt").write_text(report_text, encoding="utf-8")
    print(report_text)
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
