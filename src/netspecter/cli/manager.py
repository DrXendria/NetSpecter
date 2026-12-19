#!/usr/bin/env python3
"""
NetSpecter Administration CLI
Usage: sudo netspecter-manager [--lang auto|en|tr] <command>
"""

import argparse
import json
import os
import subprocess
import sys
import time
from datetime import datetime

from netspecter.core.blocker import CHAIN, add_drop_rules, remove_drop_rules, valid_ip
from netspecter.i18n import set_lang, t


def _run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True)


def _db():
    try:
        from netspecter.storage import database
        return database
    except Exception as e:
        print(f"✗ {t('mgr_db_err', err=e)}")
        print(f"  {t('mgr_db_hint')}")
        sys.exit(1)


def _require_ip(ip: str):
    if not valid_ip(ip):
        print(f"✗ {t('mgr_invalid_ip', ip=ip)}")
        sys.exit(1)


# ── Commands ────────────────────────────────────────────────────────────

def cmd_list(_):
    db = _db()
    blocks = db.get_active_blocks()
    if not blocks:
        print(t('mgr_no_blocks'))
        return

    now = time.time()
    print(f"\n{'#':<3} {'IP':<40} {t('mgr_col_perm'):<7} {t('mgr_col_rem'):<11} {t('mgr_col_when'):<20} {t('mgr_col_reason')}")
    print("─" * 120)
    for i, b in enumerate(blocks, 1):
        permanent = bool(b.get('permanent', 1))
        expires   = b.get('expires_at')
        if permanent or expires is None:
            remaining = t('mgr_perm_tag')
        else:
            remaining = t('mgr_min', m=max(0, int(expires.timestamp() - now)) // 60)
        blocked_at = b['blocked_at'].strftime('%d.%m.%Y %H:%M:%S')
        reason = (b.get('reason') or '')[:40]
        print(f"{i:<3} {b['ip']:<40} {t('mgr_yes') if permanent else t('mgr_no'):<7} "
              f"{remaining:<11} {blocked_at:<20} {reason}")
    print(f"\n{t('mgr_total', n=len(blocks))}")


def cmd_unblock(args):
    _require_ip(args.ip)
    db = _db()
    remove_drop_rules(args.ip)
    db.save_unblock(args.ip)
    print(f"✓ {t('mgr_unblocked_ok', ip=args.ip)}")


def cmd_block(args):
    _require_ip(args.ip)
    db = _db()
    try:
        if args.ip in db.get_whitelist_ips():
            print(f"✗ {t('mgr_whitelisted', ip=args.ip)}")
            return
    except Exception:
        pass

    if not add_drop_rules(args.ip):
        print(f"✗ {t('mgr_ipt_err')}")
        return
    db.save_block(args.ip, f"manual | {args.reason}", 'manual',
                  permanent=args.permanent, duration=args.duration)
    label = t('mgr_perm_tag') if args.permanent else t('mgr_min', m=args.duration // 60)
    print(f"✓ {t('mgr_blocked_ok', ip=args.ip, label=label)}")


def cmd_stats(_):
    db = _db()
    s = db.get_cli_stats()
    print(f"\n── {t('mgr_stats_hdr')} ───────────────")
    print(f"  {t('mgr_stats_active'):<24}: {s['blocked_count']}")
    print(f"  {t('mgr_stats_perm'):<24}: {s['permanent_count']}")
    try:
        a = db.get_alert_stats()
        print(f"  {t('mgr_stats_24h'):<24}: {a['total']}")
        print(f"  {t('mgr_stats_all'):<24}: {a['total_all']}")
        if a['dist']:
            print(f"\n  {t('mgr_stats_dist')}")
            for k, c in sorted(a['dist'].items(), key=lambda x: -x[1]):
                print(f"    {str(k):<20} {c:>6}")
    except Exception:
        pass
    if s['top_violations']:
        print(f"\n  {t('mgr_stats_top')}")
        for ip, cnt in s['top_violations']:
            print(f"    {ip:<40} {cnt:>4} {t('mgr_stats_blocks')}")


def cmd_iptables(_):
    for ipt in ('iptables', 'ip6tables'):
        r = _run([ipt, '-L', CHAIN, '-n', '-v', '--line-numbers'])
        print(f"── {ipt} ──")
        print(r.stdout or r.stderr)


def cmd_test(_):
    alert = {
        "timestamp":  datetime.now().isoformat() + "+0000",
        "event_type": "alert",
        "src_ip":     "192.168.100.200",
        "src_port":   54321,
        "dest_ip":    "192.168.1.1",
        "dest_port":  80,
        "proto":      "TCP",
        "alert": {
            "action":       "allowed",
            "gid":          1,
            "signature_id": 2009582,
            "rev":          5,
            "signature":    "ET SCAN Nmap Scripting Engine User-Agent Detected",
            "category":     "Detection of a Network Scan",
            "severity":     2
        }
    }
    eve = '/var/log/suricata/eve.json'
    os.makedirs(os.path.dirname(eve), exist_ok=True)
    with open(eve, 'a') as f:
        f.write(json.dumps(alert) + '\n')
    print(f"✓ {t('mgr_test_added', eve=eve)}")
    print(f"  src_ip    : {alert['src_ip']}")
    print(f"  signature : {alert['alert']['signature']}")
    print(f"  {t('mgr_test_note')}")
    print(f"  {t('mgr_test_unblock', ip=alert['src_ip'])}")


def cmd_whitelist(_):
    try:
        from netspecter.config import CONFIG
        print(t('mgr_wl_static'))
        for ip in CONFIG['blocking']['whitelist']:
            print(f"  {ip}")
    except Exception as e:
        print(f"Config error: {e}")

    try:
        db = _db()
        rows = db.get_whitelist()
        print(f"\n{t('mgr_wl_db')}")
        for r in rows:
            print(f"  {r['ip']:<40} {r.get('description') or ''}")
    except SystemExit:
        pass


def cmd_whitelist_add(args):
    _require_ip(args.ip)
    db = _db()
    if db.add_whitelist(args.ip, args.description):
        remove_drop_rules(args.ip)
        db.save_unblock(args.ip)
        print(f"✓ {t('mgr_wl_added', ip=args.ip)}")
    else:
        print(f"ℹ {t('mgr_wl_exists', ip=args.ip)}")


def cmd_whitelist_remove(args):
    db = _db()
    if db.remove_whitelist(args.ip):
        print(f"✓ {t('mgr_wl_removed', ip=args.ip)}")
    else:
        print(f"ℹ {t('mgr_wl_not_found', ip=args.ip)}")


# ── argparse ────────────────────────────────────────────────────────────

def main():
    p = argparse.ArgumentParser(prog='netspecter-manager', description=t('mgr_desc'))
    p.add_argument('--lang', choices=['auto', 'en', 'tr'], default=None,
                   help='Output language (default: auto from system locale)')
    sub = p.add_subparsers(dest='cmd', required=True)

    sub.add_parser('list',      help='List blocked IPs')
    sub.add_parser('stats',     help='Show statistics')
    sub.add_parser('iptables',  help='Show iptables/ip6tables IDS_IPS chain')
    sub.add_parser('test',      help='Inject a test Nmap alert into eve.json')
    sub.add_parser('whitelist', help='Show static and dynamic whitelists')

    p_wl_add = sub.add_parser('whitelist-add', help='Add an IP to the whitelist')
    p_wl_add.add_argument('ip')
    p_wl_add.add_argument('--description', default='CLI')

    p_wl_rm = sub.add_parser('whitelist-remove', help='Remove an IP from the whitelist')
    p_wl_rm.add_argument('ip')

    p_unblock = sub.add_parser('unblock', help='Unblock an IP')
    p_unblock.add_argument('ip')

    p_block = sub.add_parser('block', help='Manually block an IP')
    p_block.add_argument('ip')
    p_block.add_argument('--reason', default='Manual block')
    p_block.add_argument('--permanent', action='store_true', help='Permanent block')
    p_block.add_argument('--duration', type=int, default=3600,
                         help='Block duration in seconds (default: 3600)')

    args = p.parse_args()
    if args.lang:
        set_lang(args.lang)

    if os.geteuid() != 0:
        print(t('mgr_root_req'))
        sys.exit(1)

    {
        'list':             cmd_list,
        'unblock':          cmd_unblock,
        'block':            cmd_block,
        'stats':            cmd_stats,
        'iptables':         cmd_iptables,
        'test':             cmd_test,
        'whitelist':        cmd_whitelist,
        'whitelist-add':    cmd_whitelist_add,
        'whitelist-remove': cmd_whitelist_remove,
    }[args.cmd](args)


if __name__ == '__main__':
    main()
