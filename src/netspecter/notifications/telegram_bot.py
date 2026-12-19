#!/usr/bin/env python3
"""
NetSpecter — Telegram Bildirim Botu
Eve.json'u izler, kritik olaylarda Telegram'a mesaj gönderir.

Kurulum:
  pip3 install requests --break-system-packages
  nano /opt/netspecter/.env  (TELEGRAM_BOT_TOKEN ve TELEGRAM_CHAT_ID girin)
  sudo python3 -m netspecter.notifications.telegram_bot

Bot Token almak için: Telegram'da @BotFather → /newbot
Chat ID almak için:   @userinfobot'a mesaj at
"""

import html
import os
import subprocess
import sys
import json
import time
import threading
from datetime import datetime
from collections import defaultdict, deque

import requests
from pathlib import Path

from netspecter.core.monitor import classify, is_noisy  # tek sınıflandırma kaynağı
from netspecter.i18n import attack_label, get_lang, t


def load_env(env_path: str = None):
    """
    .env dosyasını yükler. Önce belirtilen yola, sonra şu sırayla bakar:
      1. /opt/netspecter/.env
      2. Script'in yanındaki .env
      3. Çalışma dizinindeki .env
    """
    candidates = []
    if env_path:
        candidates.append(Path(env_path))
    candidates += [
        Path('/opt/netspecter/.env'),
        Path(__file__).resolve().parents[3] / '.env',
        Path(__file__).parent / '.env',
        Path('.env'),
    ]
    for path in candidates:
        if path.exists():
            with open(path) as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith('#') or '=' not in line:
                        continue
                    key, _, val = line.partition('=')
                    os.environ.setdefault(key.strip(), val.strip())
            print(f'[BOT] .env yüklendi: {path}')
            return str(path)
    return None


# .env dosyasını yükle
load_env()

# ── AYARLAR (.env'den okunur) ───────────────────────────────────────────
BOT_TOKEN        = os.getenv('TELEGRAM_BOT_TOKEN', '')
CHAT_ID          = os.getenv('TELEGRAM_CHAT_ID', '')
DDOS_TIME_WINDOW = int(os.getenv('DDOS_TIME_WINDOW', '60'))
DDOS_MIN_IPS     = int(os.getenv('DDOS_MIN_IPS', '10'))
NOTIFY_COOLDOWN  = int(os.getenv('NOTIFY_COOLDOWN', '300'))
EVE_PATH         = '/var/log/suricata/eve.json'
# ───────────────────────────────────────────────────────────────────────

ATTACK_LABELS = {
    'nmap_scan':        'Port Tarama',
    'brute_force_ssh':  'SSH Brute Force',
    'brute_force_ftp':  'FTP Brute Force',
    'brute_force_http': 'HTTP Brute Force',
    'dos_attack':       'DoS Saldırısı',
    'exploit':          'Exploit',
    'malware':          'Malware / Trojan',
    'web_attack':       'Web Saldırısı',
    'info_leak':        'Bilgi Sızıntısı',
    'unknown':          'Bilinmeyen',
}

ATTACK_EMOJIS = {
    'nmap_scan':        '🔍',
    'brute_force_ssh':  '🔑',
    'brute_force_ftp':  '🔑',
    'brute_force_http': '🔑',
    'dos_attack':       '💥',
    'exploit':          '☠️',
    'malware':          '🦠',
    'web_attack':       '🕷️',
    'info_leak':        '📡',
    'unknown':          '⚠️',
}


def send_telegram(text: str) -> bool:
    """Telegram mesajı gönder. Başarıysa True döner."""
    url = f'https://api.telegram.org/bot{BOT_TOKEN}/sendMessage'
    try:
        r = requests.post(url, json={
            'chat_id':    CHAT_ID,
            'text':       text,
            'parse_mode': 'HTML',
        }, timeout=10)
        return r.status_code == 200
    except Exception as e:
        print(f'[Telegram HATA] {e}')
        return False


def fmt_time() -> str:
    return datetime.now().strftime('%d.%m.%Y %H:%M:%S')


def build_alert_msg(ip, attack_type, severity, dest_port, signature, violation_count=1, lang=None) -> str:
    l = lang or get_lang()
    emoji = ATTACK_EMOJIS.get(attack_type, '⚠️')
    label = html.escape(attack_label(attack_type, lang=l))
    sev_str = f"🔴 {t('tg_sev_crit', lang=l)}" if severity == 1 else f"🟠 {t('tg_sev_high', lang=l)}"
    safe_ip = html.escape(str(ip))
    safe_sig = html.escape(str(signature)[:100])
    return (
        f'{emoji} <b>{t("tg_title", lang=l)}</b>\n'
        f'━━━━━━━━━━━━━━━━━━━━\n'
        f'🕐 <b>{t("tg_time", lang=l)}:</b> {fmt_time()}\n'
        f'🌐 <b>{t("tg_src_ip", lang=l)}:</b> <code>{safe_ip}</code>\n'
        f'⚡ <b>{t("tg_attack_type", lang=l)}:</b> {label}\n'
        f'🎯 <b>{t("tg_dest_port", lang=l)}:</b> {dest_port}\n'
        f'📊 <b>{t("tg_severity", lang=l)}:</b> {sev_str} (sev={severity})\n'
        f'🔁 <b>{t("tg_violations", lang=l)}:</b> {violation_count}\n'
        f'📝 <b>{t("tg_signature", lang=l)}:</b> <code>{safe_sig}</code>'
    )


def build_ddos_msg(attack_type, ip_count, sample_ips, time_window, lang=None) -> str:
    l = lang or get_lang()
    emoji = '🚨'
    label = html.escape(attack_label(attack_type, lang=l))
    sample = '\n'.join(f'  • <code>{html.escape(str(ip))}</code>' for ip in list(sample_ips)[:5])
    return (
        f'{emoji} <b>{t("tg_ddos_title", lang=l)}</b>\n'
        f'━━━━━━━━━━━━━━━━━━━━\n'
        f'🕐 <b>{t("tg_time", lang=l)}:</b> {fmt_time()}\n'
        f'⚡ <b>{t("tg_attack_type", lang=l)}:</b> {label}\n'
        f'👥 <b>{t("tg_ddos_ips", lang=l)}:</b> {ip_count} ({t("tg_ddos_win", lang=l, w=time_window)})\n'
        f'🔍 <b>{t("tg_ddos_samples", lang=l)}:</b>\n{sample}\n'
        f'━━━━━━━━━━━━━━━━━━━━\n'
        f'⚠️ <b>{t("tg_ddos_footer", lang=l)}</b>'
    )


class TelegramNotifier:
    def __init__(self):
        # Cooldown: {ip} → last_notify_timestamp
        self.cooldown: dict[str, float] = {}
        # DDoS tracker: {attack_type} → deque of (timestamp, ip)
        self.ddos_tracker: dict[str, deque] = defaultdict(lambda: deque())
        # DDoS bildirimi cooldown
        self.ddos_notified: dict[str, float] = {}

    def _in_cooldown(self, ip: str) -> bool:
        last = self.cooldown.get(ip, 0)
        return (time.time() - last) < NOTIFY_COOLDOWN

    def _set_cooldown(self, ip: str):
        self.cooldown[ip] = time.time()

    def process_alert(self, ev: dict):
        alert      = ev.get('alert', {})
        src_ip     = ev.get('src_ip', '')
        dest_port  = ev.get('dest_port', 0)
        signature  = alert.get('signature', '')
        category   = alert.get('category', '')
        severity   = alert.get('severity', 4)

        if is_noisy(signature):
            return

        attack_type = classify(signature, category, dest_port)

        # ── DDoS tespiti ────────────────────────────────────────────────
        now = time.time()
        tracker = self.ddos_tracker[attack_type]
        tracker.append((now, src_ip))

        # Zaman penceresini temizle
        while tracker and (now - tracker[0][0]) > DDOS_TIME_WINDOW:
            tracker.popleft()

        unique_ips = {ip for _, ip in tracker}

        if len(unique_ips) >= DDOS_MIN_IPS:
            last_ddos = self.ddos_notified.get(attack_type, 0)
            if (now - last_ddos) > NOTIFY_COOLDOWN:
                # DDoS olayını MySQL ddos_events tablosuna kaydet
                try:
                    from netspecter.storage.database import save_ddos_event
                    save_ddos_event(attack_type, len(unique_ips), DDOS_TIME_WINDOW, list(unique_ips))
                except Exception as e:
                    print(f'[BOT HATA] save_ddos_event hatası: {e}')

                msg = build_ddos_msg(attack_type, len(unique_ips), unique_ips, DDOS_TIME_WINDOW)
                if send_telegram(msg):
                    self.ddos_notified[attack_type] = now
                    print(f'[BOT] DDoS bildirimi gönderildi: {attack_type} ({len(unique_ips)} IP)')

        # ── Yüksek severity bildirimi ────────────────────────────────────
        if severity <= 2:
            if self._in_cooldown(src_ip):
                return

            # İhlal sayısını state'den oku
            violation_count = self._get_violation_count(src_ip)

            msg = build_alert_msg(src_ip, attack_type, severity, dest_port, signature, violation_count)
            if send_telegram(msg):
                self._set_cooldown(src_ip)
                print(f'[BOT] Yüksek severity bildirimi: {src_ip} | {attack_type} | sev={severity}')

    def _get_violation_count(self, ip: str) -> int:
        try:
            from netspecter.storage.database import get_violation_count
            return get_violation_count(ip) or 1
        except Exception as e:
            print(f"[BOT HATA] get_violation_count hatası: {e}")
            return 1


def watch_eve(notifier: TelegramNotifier):
    """Eve.json'u tail -f gibi izle"""
    print(f'[BOT] Eve.json bekleniyor: {EVE_PATH}')
    while not os.path.exists(EVE_PATH):
        time.sleep(2)

    print(f'[BOT] İzleme başladı.')
    pos = 0
    with open(EVE_PATH, 'r', errors='replace') as f:
        f.seek(0, 2)
        pos = f.tell()

    while True:
        try:
            if not os.path.exists(EVE_PATH):
                time.sleep(3)
                continue

            with open(EVE_PATH, 'r', errors='replace') as f:
                f.seek(0, 2)
                size = f.tell()
                if size < pos:
                    pos = 0
                f.seek(pos)
                lines = f.readlines()
                pos = f.tell()

            for line in lines:
                line = line.strip()
                if not line:
                    continue
                try:
                    ev = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if ev.get('event_type') == 'alert':
                    notifier.process_alert(ev)

            time.sleep(0.5)

        except Exception as e:
            print(f'[BOT HATA] {e}')
            time.sleep(3)


def check_config():
    errors = []
    if not BOT_TOKEN or BOT_TOKEN in ('BURAYA_BOT_TOKEN', 'your_bot_token_here'):
        errors.append('TELEGRAM_BOT_TOKEN girilmemiş!')
    if not CHAT_ID or CHAT_ID in ('BURAYA_CHAT_ID', 'your_chat_id_here'):
        errors.append('TELEGRAM_CHAT_ID girilmemiş!')
    return errors


def test_connection(lang=None):
    """Başlangıçta test mesajı gönder"""
    l = lang or get_lang()
    msg = (
        f'✅ <b>{t("tg_active_title", lang=l)}</b>\n'
        f'🕐 {fmt_time()}\n'
        f'🛡️ {t("tg_monitoring", lang=l)}\n\n'
        f'📢 {t("tg_conditions", lang=l)}\n'
        f'  • {t("tg_cond_ddos", lang=l, w=DDOS_TIME_WINDOW, n=DDOS_MIN_IPS)}\n'
        f'  • {t("tg_cond_sev", lang=l)}'
    )
    return send_telegram(msg)


if __name__ == '__main__':
    # Eski process'leri temizle
    import signal
    current_pid = os.getpid()
    result = subprocess.run(['pgrep', '-f', 'netspecter.notifications.telegram_bot'], capture_output=True, text=True)
    for pid_str in result.stdout.strip().splitlines():
        pid = int(pid_str)
        if pid != current_pid:
            try:
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
    time.sleep(1)

    print("""
╔══════════════════════════════════════════╗
║    NetSpecter — Telegram Bildirim Botu   ║
╚══════════════════════════════════════════╝
""")

    # Yapılandırma kontrolü
    errors = check_config()
    if errors:
        print('HATA — Yapılandırma eksik:')
        for e in errors:
            print(f'  ✗ {e}')
        print('\n.env dosyasına TELEGRAM_BOT_TOKEN ve TELEGRAM_CHAT_ID değerlerini girin.')
        print('\nBot Token için: Telegram → @BotFather → /newbot')
        print('Chat ID için:   Telegram → @userinfobot')
        sys.exit(1)

    # Bağlantı testi
    print('[BOT] Telegram bağlantısı test ediliyor...')
    if test_connection():
        print('[BOT] ✓ Telegram bağlantısı başarılı, test mesajı gönderildi.')
    else:
        print('[BOT] ✗ Telegram bağlantısı başarısız! Token ve Chat ID\'yi kontrol edin.')
        sys.exit(1)

    # Eve.json izleyiciyi başlat
    notifier = TelegramNotifier()
    watch_eve(notifier)
