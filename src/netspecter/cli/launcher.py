#!/usr/bin/env python3
"""
NetSpecter — CLI Launcher
Usage: sudo netspecter [--lang auto|en|tr]
"""

import argparse
import os
import re
import subprocess
import sys
import time
from datetime import datetime

from netspecter.i18n import attack_label, get_lang, set_lang, t

# ── ANSI Colors ────────────────────────────────────────────────────────
R    = '\033[0;31m'
G    = '\033[0;32m'
Y    = '\033[1;33m'
B    = '\033[1;34m'
M    = '\033[0;35m'
C    = '\033[0;36m'
W    = '\033[1;37m'
DIM  = '\033[2m'
NC   = '\033[0m'
BOLD = '\033[1m'

ATTACK_COLORS = {
    'nmap_scan':        Y,
    'brute_force_ssh':  R,
    'brute_force_ftp':  Y,
    'brute_force_http': M,
    'dos_attack':       M + BOLD,
    'exploit':          R + BOLD,
    'malware':          R + BOLD,
    'web_attack':       C,
    'info_leak':        DIM,
    'unknown':          DIM,
}

WIDTH = 60


def clear():
    os.system('clear')


def banner():
    title = "NetSpecter IDS/IPS"
    subtitle = t("cli_subtitle")
    print(f"{B}╔{'═' * (WIDTH - 2)}╗{NC}")
    print(f"{B}║{NC}{W}{title.center(WIDTH - 2)}{NC}{B}║{NC}")
    print(f"{B}║{NC}{DIM}{subtitle.center(WIDTH - 2)}{NC}{B}║{NC}")
    print(f"{B}╚{'═' * (WIDTH - 2)}╝{NC}")


def divider(char='─', color=DIM):
    print(f"{color}{char * WIDTH}{NC}")


def run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True)


def is_running():
    r = run(['systemctl', 'is-active', 'netspecter'])
    return r.stdout.strip() == 'active'


def start_service():
    if is_running():
        print(f"  {Y}↻{NC}  {t('cli_restarting')}")
        run(['systemctl', 'restart', 'netspecter'])
    else:
        print(f"  {G}▶{NC}  {t('cli_starting')}")
        run(['systemctl', 'start', 'netspecter'])

    for i in range(10):
        time.sleep(1)
        if is_running():
            print(f"  {G}✓{NC}  {t('cli_service_ok')}\n")
            return True
        print(f"  {DIM}  {t('cli_waiting', sec=i + 1)}{NC}", end='\r')

    print(f"\n  {R}✗{NC}  {t('cli_service_fail')}")
    print(f"  {DIM}{t('cli_service_hint')}{NC}")
    return False


def get_stats():
    try:
        from netspecter.storage.database import get_cli_stats
        return get_cli_stats()
    except Exception:
        return {'blocked_count': 0, 'permanent_count': 0, 'top_violations': []}


def status_bar():
    stats  = get_stats()
    now    = datetime.now().strftime('%H:%M:%S')
    status = f"{G}● {t('cli_active')}{NC}" if is_running() else f"{R}● {t('cli_stopped')}{NC}"

    print(f"  {status}    "
          f"{W}{t('cli_blocked_lbl')}{NC} {R}{stats['blocked_count']}{NC}    "
          f"{W}{t('cli_perm_lbl')}{NC} {R}{stats['permanent_count']}{NC}    "
          f"{DIM}{now} [{get_lang().upper()}]{NC}")
    divider()


def format_log_line(line: str):
    match = re.search(r'python3\[\d+\]: (.+)', line)
    content = match.group(1).strip() if match else line.strip()

    skip_patterns = [
        'DEBUG', 'Traceback', 'File "/',
        'Starting', 'Started', 'Stopping', 'Stopped',
        'daemon:', 'systemd',
    ]
    if any(p in content for p in skip_patterns) or re.search(r'\bline \d+\b', content):
        return None

    # ── BLOCKED ────────────────────────────────────────────────────────
    if '[ENGELLENDİ]' in content:
        parts  = content.replace('[ENGELLENDİ]', '').strip().split('|')
        ip     = parts[0].strip() if len(parts) > 0 else '?'
        reason = parts[1].strip() if len(parts) > 1 else ''
        sure   = parts[2].strip() if len(parts) > 2 else ''
        ihlal  = parts[3].strip() if len(parts) > 3 else ''

        attack_key = reason.split()[0] if reason else 'unknown'
        color = ATTACK_COLORS.get(attack_key, R)
        label = attack_label(attack_key, upper=True) if attack_key in ATTACK_COLORS else t('cli_attack_default')

        hdr = f"🚫 {t('cli_box_block')} "
        pad = max(1, 52 - len(hdr))
        return (
            f"\n{R}┌─ {hdr}{'─' * pad}┐{NC}\n"
            f"{R}│{NC}  {W}{t('cli_field_ip')}{NC} {R}{BOLD}{ip:<41}{NC}  {R}│{NC}\n"
            f"{R}│{NC}  {W}{t('cli_field_type')}{NC} {color}{label:<41}{NC}  {R}│{NC}\n"
            f"{R}│{NC}  {W}{t('cli_field_reason')}{NC} {DIM}{reason[:41]:<41}{NC}  {R}│{NC}\n"
            f"{R}│{NC}  {W}{t('cli_field_status')}{NC} {sure:<25}{ihlal:>16}  {R}│{NC}\n"
            f"{R}└{'─' * 54}┘{NC}"
        )

    # ── ALERT ──────────────────────────────────────────────────────────
    if '[ALERT]' in content:
        parts   = content.replace('[ALERT]', '').strip().split('|')
        conn    = parts[0].strip() if len(parts) > 0 else ''
        tip     = parts[1].strip() if len(parts) > 1 else ''
        sev     = parts[2].strip() if len(parts) > 2 else ''

        color     = ATTACK_COLORS.get(tip, Y)
        label     = attack_label(tip, upper=True)
        sev_num   = sev.replace('sev=', '')
        sev_color = R if sev_num in ('1', '2') else Y
        now       = datetime.now().strftime('%H:%M:%S')
        return (
            f"{Y}│{NC} {DIM}{now}{NC} {W}ALERT{NC}  "
            f"{color}{label:<20}{NC}  "
            f"{W}{conn}{NC}  "
            f"{sev_color}[sev={sev_num}]{NC}"
        )

    # ── UNBLOCKED ──────────────────────────────────────────────────────
    if '[ENGEL KALDIRILDI]' in content:
        ip  = content.replace('[ENGEL KALDIRILDI]', '').strip()
        now = datetime.now().strftime('%H:%M:%S')
        return f"{G}│{NC} {DIM}{now}{NC} {G}{t('cli_unblocked')}{NC}  {W}{ip}{NC}"

    # ── ANOMALY ────────────────────────────────────────────────────────
    if '[ANOMALİ]' in content:
        now = datetime.now().strftime('%H:%M:%S')
        return f"{M}│{NC} {DIM}{now}{NC} {M}{t('cli_anomaly')}{NC}  {content.replace('[ANOMALİ]', '').strip()}"

    # ── SYSTEM MESSAGES ────────────────────────────────────────────────
    system_keywords = {
        'başlatılıyor': (G, '▶'),
        'başlatıldı':   (G, '✓'),
        'aktif':        (G, '✓'),
        'hazır':        (G, '✓'),
        'zinciri hazır': (G, '✓'),
        'durduruluyor': (Y, '↻'),
        'kurallar':     (C, '↓'),
        'güncellendi':  (C, '✓'),
        'bekleniyor':   (DIM, '…'),
        'hata':         (R, '✗'),
        'error':        (R, '✗'),
    }
    content_l = content.lower()
    for kw, (color, icon) in system_keywords.items():
        if kw in content_l:
            now   = datetime.now().strftime('%H:%M:%S')
            clean = re.sub(r'\[INFO\]|\[WARNING\]|\[ERROR\]', '', content).strip()
            return f"{color}│{NC} {DIM}{now}{NC} {color}{icon}  {clean}{NC}"

    return None


def watch_logs():
    print(f"\n{DIM}  {t('cli_ctrlc_hint')}{NC}\n")
    divider('═', B)
    print(f"  {W}{t('cli_live_stream')}{NC}")
    divider('═', B)
    print()

    proc = subprocess.Popen(
        ['journalctl', '-u', 'netspecter', '-f', '-n', '0',
         '--no-pager', '--output=short'],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        bufsize=1,
    )

    try:
        for line in proc.stdout:
            formatted = format_log_line(line)
            if formatted:
                print(formatted)
    except KeyboardInterrupt:
        proc.terminate()
        print(f"\n\n{DIM}  {t('cli_watch_stopped')}{NC}")
        print(f"  {DIM}{t('cli_watch_again')}{NC}\n")


def kill_process(name: str):
    subprocess.run(['pkill', '-f', name], capture_output=True)
    time.sleep(1)


def _subproc_env(explicit_lang: str | None = None) -> dict:
    env = os.environ.copy()
    src_dir = '/opt/netspecter/src'
    if os.path.isdir(src_dir):
        existing = env.get('PYTHONPATH', '')
        env['PYTHONPATH'] = f"{src_dir}:{existing}" if existing else src_dir
    if explicit_lang in ('tr', 'en'):
        env['NETSPECTER_LANG'] = explicit_lang
    return env


def start_telegram_bot(explicit_lang: str | None = None):
    env_file = '/opt/netspecter/.env'
    if not os.path.exists(env_file):
        print(f"  {DIM}  {t('cli_bot_no_env')}{NC}")
        return

    kill_process('netspecter.notifications.telegram_bot')
    print(f"  {B}▶{NC}  {t('cli_bot_starting')}")
    subprocess.Popen(
        ['python3', '-m', 'netspecter.notifications.telegram_bot'],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=_subproc_env(explicit_lang),
        start_new_session=True,
    )
    print(f"  {G}✓{NC}  {t('cli_bot_ok')}")


def start_dashboard(explicit_lang: str | None = None):
    kill_process('netspecter.web.app')
    print(f"  {B}▶{NC}  {t('cli_dash_starting')}")
    subprocess.Popen(
        ['python3', '-m', 'netspecter.web.app'],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=_subproc_env(explicit_lang),
        start_new_session=True,
    )
    time.sleep(2)
    check = subprocess.run(['ss', '-tlnp'], capture_output=True, text=True)
    if ':5000' in check.stdout:
        import socket
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(('10.255.255.255', 1))
            lan_ip = s.getsockname()[0]
        except Exception:
            lan_ip = '192.168.x.x'
        finally:
            s.close()
        print(f"  {G}✓{NC}  {t('cli_dash_ok')} {C}http://localhost:5000{NC} {DIM}|{NC} {C}http://{lan_ip}:5000{NC}")
    else:
        print(f"  {DIM}  {t('cli_dash_fail')}{NC}")


def main():
    parser = argparse.ArgumentParser(prog='netspecter', description='NetSpecter IDS/IPS Launcher')
    parser.add_argument('--lang', choices=['auto', 'en', 'tr'], default=None,
                        help='Interface language (default: auto from system locale)')
    args = parser.parse_args()

    explicit_lang = None
    if args.lang:
        set_lang(args.lang)
        if args.lang in ('en', 'tr'):
            explicit_lang = args.lang

    if os.geteuid() != 0:
        print(f"\n{R}  {t('cli_root_req')}{NC}  sudo netspecter\n")
        sys.exit(1)

    clear()
    banner()

    print(f"  {DIM}{t('cli_cleaning')}{NC}")
    kill_process('netspecter.web.app')
    kill_process('netspecter.notifications.telegram_bot')

    status_bar()
    print()
    if not start_service():
        sys.exit(1)

    start_dashboard(explicit_lang)
    start_telegram_bot(explicit_lang)
    print()

    status_bar()
    watch_logs()


if __name__ == '__main__':
    main()
