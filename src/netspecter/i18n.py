"""
NetSpecter internationalization (i18n) module.

Language resolution priority:
  1. Explicit runtime override via set_lang() (e.g. CLI --lang flag)
  2. NETSPECTER_LANG environment variable ('tr' or 'en'; 'auto' falls through)
  3. CONFIG['language'] ('tr' or 'en'; 'auto' falls through)
  4. Operating system locale (LC_ALL, LC_MESSAGES, LANG, LANGUAGE, locale.getlocale)
     -> 'tr' if locale starts with 'tr', otherwise 'en'.
"""

from __future__ import annotations

import locale
import os

SUPPORTED_LANGS = ("tr", "en")

_runtime_lang: str | None = None


def normalize_lang(value: str | None) -> str | None:
    """Normalize a locale/language string into 'tr', 'en', or None."""
    if not value:
        return None
    v = value.strip().lower().replace("-", "_")
    if v in ("", "auto"):
        return None
    if v == "tr" or v.startswith("tr_"):
        return "tr"
    return "en"


def detect_system_lang() -> str:
    """Return 'tr' if the active system locale is Turkish, otherwise 'en'."""
    # 1. Explicit env override
    env_override = os.getenv("NETSPECTER_LANG", "").strip().lower()
    if env_override in SUPPORTED_LANGS:
        return env_override

    # 2. Config override (lazy import avoids circular imports)
    try:
        from netspecter.config import CONFIG

        cfg_lang = str(CONFIG.get("language", "auto")).strip().lower()
        if cfg_lang in SUPPORTED_LANGS:
            return cfg_lang
    except Exception:
        pass

    # 3. POSIX locale environment variables (highest precedence first)
    for var in ("LC_ALL", "LC_MESSAGES", "LANG", "LANGUAGE"):
        val = os.getenv(var, "").strip()
        if val:
            first = val.split(":")[0]
            if first.lower().startswith("tr"):
                return "tr"
            if first.upper() not in ("C", "POSIX"):
                return "en"

    # 4. Python locale module fallback
    try:
        loc, _ = locale.getlocale()
        if loc and loc.lower().startswith("tr"):
            return "tr"
    except Exception:
        pass

    return "en"


def set_lang(lang: str | None) -> str:
    """Set runtime language ('tr', 'en', or None/'auto' to re-enable auto-detection)."""
    global _runtime_lang
    if lang is None or lang.strip().lower() == "auto":
        _runtime_lang = None
    else:
        _runtime_lang = "tr" if lang.strip().lower().startswith("tr") else "en"
    return get_lang()


def get_lang() -> str:
    """Return the active language code ('tr' or 'en')."""
    if _runtime_lang in SUPPORTED_LANGS:
        return _runtime_lang
    return detect_system_lang()


def lang_from_accept_header(header: str | None, fallback: str | None = None) -> str:
    """Pick 'tr' if Turkish is the top preferred language in HTTP Accept-Language, else 'en'."""
    if header:
        # Parse primary language tag (first entry with highest q-value)
        best_lang = None
        best_q = -1.0
        for part in header.split(","):
            item = part.strip()
            if not item:
                continue
            pieces = item.split(";")
            code = pieces[0].strip().lower()
            q = 1.0
            for p in pieces[1:]:
                p = p.strip()
                if p.startswith("q="):
                    try:
                        q = float(p[2:])
                    except ValueError:
                        q = 0.0
            if q > best_q:
                best_q = q
                best_lang = code
        if best_lang:
            return "tr" if best_lang.startswith("tr") else "en"
    return fallback if fallback in SUPPORTED_LANGS else get_lang()


ATTACK_LABELS = {
    "tr": {
        "nmap_scan":        "Port Tarama",
        "brute_force_ssh":  "SSH Brute Force",
        "brute_force_ftp":  "FTP Brute Force",
        "brute_force_http": "HTTP Brute Force",
        "dos_attack":       "DoS Saldırısı",
        "exploit":          "Exploit",
        "malware":          "Malware / Trojan",
        "web_attack":       "Web Saldırısı",
        "info_leak":        "Bilgi Sızıntısı",
        "unknown":          "Bilinmeyen",
    },
    "en": {
        "nmap_scan":        "Port Scan",
        "brute_force_ssh":  "SSH Brute Force",
        "brute_force_ftp":  "FTP Brute Force",
        "brute_force_http": "HTTP Brute Force",
        "dos_attack":       "DoS Attack",
        "exploit":          "Exploit",
        "malware":          "Malware / Trojan",
        "web_attack":       "Web Attack",
        "info_leak":        "Info Leak",
        "unknown":          "Unknown",
    },
}


def attack_label(attack_type: str, lang: str | None = None, upper: bool = False) -> str:
    l = lang if lang in SUPPORTED_LANGS else get_lang()
    label = ATTACK_LABELS[l].get(attack_type, ATTACK_LABELS[l]["unknown"])
    return label.upper() if upper else label


MESSAGES = {
    "tr": {
        # Launcher CLI
        "cli_subtitle":       "Raspberry Pi Saldırı Tespit ve Önleme Sistemi",
        "cli_root_req":       "Root yetkisi gerekli:",
        "cli_cleaning":       "Eski süreçler temizleniyor...",
        "cli_restarting":     "Servis yeniden başlatılıyor...",
        "cli_starting":       "NetSpecter başlatılıyor...",
        "cli_waiting":        "Bekleniyor... ({sec}s)",
        "cli_active":         "AKTİF",
        "cli_stopped":        "DURDURULDU",
        "cli_service_ok":     "Servis aktif.",
        "cli_service_fail":   "Servis başlatılamadı!",
        "cli_service_hint":   "Detay için: journalctl -u netspecter -n 20",
        "cli_blocked_lbl":    "Engelli:",
        "cli_perm_lbl":       "Kalıcı:",
        "cli_ctrlc_hint":     "Ctrl+C ile log izlemeyi durdurabilirsiniz (servis çalışmaya devam eder)",
        "cli_live_stream":    "CANLI OLAY AKIŞI",
        "cli_watch_stopped":  "Log izleme durduruldu. NetSpecter arka planda çalışmaya devam ediyor.",
        "cli_watch_again":    "Tekrar izlemek için: sudo netspecter",
        "cli_bot_no_env":     "Telegram botu: .env bulunamadı, atlanıyor.",
        "cli_bot_starting":   "Telegram botu başlatılıyor (arka plan)...",
        "cli_bot_ok":         "Telegram botu aktif.",
        "cli_dash_starting":  "Dashboard başlatılıyor (arka plan)...",
        "cli_dash_ok":        "Dashboard aktif →",
        "cli_dash_fail":      "Dashboard başlatılamadı (flask kurulu mu?)",
        "cli_box_block":      "ENGELLEME",
        "cli_field_ip":       "IP    :",
        "cli_field_type":     "Tip   :",
        "cli_field_reason":   "Sebep :",
        "cli_field_status":   "Durum :",
        "cli_unblocked":      "ENGEL KALDIRILDI",
        "cli_anomaly":        "ANOMALİ",
        "cli_attack_default": "SALDIRI",
        # Manager CLI
        "mgr_desc":           "NetSpecter Yönetim Aracı",
        "mgr_root_req":       "Root gerekli: sudo netspecter-manager ...",
        "mgr_db_err":         "Veritabanı modülü yüklenemedi: {err}",
        "mgr_db_hint":        "MySQL çalışıyor mu?  →  sudo systemctl status mariadb",
        "mgr_invalid_ip":     "Geçersiz IP adresi: {ip}",
        "mgr_no_blocks":      "Şu an engellenmiş IP yok.",
        "mgr_col_perm":       "Kalıcı",
        "mgr_col_rem":        "Kalan",
        "mgr_col_when":       "Engellenme",
        "mgr_col_reason":     "Sebep",
        "mgr_yes":            "EVET",
        "mgr_no":             "Hayır",
        "mgr_perm_tag":       "KALICI",
        "mgr_min":            "{m} dk",
        "mgr_total":          "Toplam: {n}",
        "mgr_unblocked_ok":   "{ip} engeli kaldırıldı (iptables + veritabanı).",
        "mgr_whitelisted":    "{ip} whitelist'te, engellenmedi.",
        "mgr_ipt_err":        "iptables kuralı eklenemedi.",
        "mgr_blocked_ok":     "{ip} engellendi ({label}).",
        "mgr_stats_hdr":      "NetSpecter İstatistikleri",
        "mgr_stats_active":   "Aktif engellenmiş IP",
        "mgr_stats_perm":     "Kalıcı engeller",
        "mgr_stats_24h":      "Son 24 saat alert",
        "mgr_stats_all":      "Toplam alert",
        "mgr_stats_dist":     "Son 24 saat saldırı dağılımı:",
        "mgr_stats_top":      "En çok engellenen IP'ler:",
        "mgr_stats_blocks":   "engel",
        "mgr_test_added":     "Test alert eklendi → {eve}",
        "mgr_test_note":      "NetSpecter çalışıyorsa bu IP birkaç saniye içinde engellenmeli.",
        "mgr_test_unblock":   "Kaldırmak için: sudo netspecter-manager unblock {ip}",
        "mgr_wl_static":      "Statik whitelist (config.py):",
        "mgr_wl_db":          "Dinamik whitelist (veritabanı / dashboard):",
        "mgr_wl_added":       "{ip} whitelist'e eklendi (varsa engeli kaldırıldı).",
        "mgr_wl_exists":      "{ip} zaten whitelist'te.",
        "mgr_wl_removed":     "{ip} whitelist'ten çıkarıldı.",
        "mgr_wl_not_found":   "{ip} whitelist'te bulunamadı.",
        # Telegram Bot
        "tg_title":           "NetSpecter Uyarısı",
        "tg_time":            "Zaman",
        "tg_src_ip":          "Kaynak IP",
        "tg_attack_type":     "Saldırı Tipi",
        "tg_dest_port":       "Hedef Port",
        "tg_severity":        "Önem",
        "tg_sev_crit":        "KRİTİK",
        "tg_sev_high":        "YÜKSEK",
        "tg_violations":      "İhlal Sayısı",
        "tg_signature":       "İmza",
        "tg_ddos_title":      "OLASI DDoS SALDIRISI!",
        "tg_ddos_ips":        "Farklı IP Sayısı",
        "tg_ddos_win":        "{w}sn içinde",
        "tg_ddos_samples":    "Örnek IP'ler",
        "tg_ddos_footer":     "Birden fazla kaynaktan koordineli saldırı tespit edildi!",
        "tg_active_title":    "NetSpecter Bot Aktif",
        "tg_monitoring":      "IDS/IPS sistemi izleniyor.",
        "tg_conditions":      "Bildirim koşulları:",
        "tg_cond_ddos":       "DDoS: {w}sn içinde {n}+ farklı IP",
        "tg_cond_sev":        "Yüksek severity alertler (sev=1 veya sev=2)",
        # PDF Reports
        "pdf_ip_doc_title":   "{ip} Saldırı Raporu",
        "pdf_ip_title":       "NetSpecter Güvenlik Analiz Raporu",
        "pdf_ip_sub":         "Saldırgan IP: {ip}",
        "pdf_date":           "Rapor Tarihi",
        "pdf_ip_attempts":    "Toplam Saldırı Girişimi",
        "pdf_ip_blocks":      "Toplam Engellenme Sayısı",
        "pdf_ip_table_hdr":   "Son Saldırı Girişimleri (Detay)",
        "pdf_col_time":       "Zaman",
        "pdf_col_type":       "Saldırı Tipi",
        "pdf_col_port":       "Hedef Port",
        "pdf_col_sev":        "Önem",
        "pdf_no_alerts":      "Kayıtlı alert bulunamadı.",
        "pdf_daily_doc":      "{date} Günlük Güvenlik Özeti",
        "pdf_daily_title":    "NetSpecter Günlük Güvenlik Özeti",
        "pdf_daily_date":     "Tarih: {date}",
        "pdf_daily_alerts":   "Son 24 Saatte Toplam Alert",
        "pdf_daily_blocked":  "Yeni Engellenen IP Sayısı",
        "pdf_daily_top":      "En Çok Saldıran IP Adresleri",
        "pdf_col_src":        "Kaynak IP",
        "pdf_col_count":      "Saldırı Sayısı",
        "pdf_daily_none":     "Son 24 saatte saldırı tespit edilmedi.",
        "pdf_ip_filename":    "saldiri_raporu_{ip}.pdf",
        "pdf_daily_filename": "gunluk_ozet_{date}.pdf",
        # Web / DB API messages
        "api_db_inactive":    "Veritabanı bağlantısı aktif değil.",
        "api_wrong_pass":     "Mevcut şifre hatalı.",
        "api_user_exists":    "Bu kullanıcı adı zaten kullanılıyor.",
        "api_user_changed":   "Kullanıcı adı değiştirildi.",
        "api_pass_short":     "Yeni şifre en az 8 karakter olmalı.",
        "api_pass_changed":   "Şifre değiştirildi.",
        "api_ip_empty":       "IP boş olamaz.",
        "api_ip_invalid":     "Geçersiz IP adresi.",
        "api_wl_added":       "Eklendi.",
        "api_wl_exists":      "Zaten ekli.",
        "api_too_many":       "Çok fazla hatalı deneme, lütfen daha sonra tekrar deneyin.",
        "api_report_err":     "Rapor oluşturulamadı",
        "api_perm_label":     "∞ Kalıcı",
    },
    "en": {
        # Launcher CLI
        "cli_subtitle":       "Raspberry Pi Intrusion Detection & Prevention System",
        "cli_root_req":       "Root privileges required:",
        "cli_cleaning":       "Cleaning up stale processes...",
        "cli_restarting":     "Restarting service...",
        "cli_starting":       "Starting NetSpecter...",
        "cli_waiting":        "Waiting... ({sec}s)",
        "cli_active":         "ACTIVE",
        "cli_stopped":        "STOPPED",
        "cli_service_ok":     "Service active.",
        "cli_service_fail":   "Failed to start service!",
        "cli_service_hint":   "Details: journalctl -u netspecter -n 20",
        "cli_blocked_lbl":    "Blocked:",
        "cli_perm_lbl":       "Permanent:",
        "cli_ctrlc_hint":     "Press Ctrl+C to stop watching logs (services keep running in background)",
        "cli_live_stream":    "LIVE EVENT STREAM",
        "cli_watch_stopped":  "Log streaming stopped. NetSpecter continues running in the background.",
        "cli_watch_again":    "To resume watching: sudo netspecter",
        "cli_bot_no_env":     "Telegram bot: .env not found, skipping.",
        "cli_bot_starting":   "Starting Telegram bot (background)...",
        "cli_bot_ok":         "Telegram bot active.",
        "cli_dash_starting":  "Starting Dashboard (background)...",
        "cli_dash_ok":        "Dashboard active →",
        "cli_dash_fail":      "Dashboard failed to start (is Flask installed?)",
        "cli_box_block":      "BLOCKED",
        "cli_field_ip":       "IP    :",
        "cli_field_type":     "Type  :",
        "cli_field_reason":   "Reason:",
        "cli_field_status":   "Status:",
        "cli_unblocked":      "UNBLOCKED",
        "cli_anomaly":        "ANOMALY",
        "cli_attack_default": "ATTACK",
        # Manager CLI
        "mgr_desc":           "NetSpecter Administration Tool",
        "mgr_root_req":       "Root required: sudo netspecter-manager ...",
        "mgr_db_err":         "Could not load database module: {err}",
        "mgr_db_hint":        "Is MariaDB/MySQL running?  →  sudo systemctl status mariadb",
        "mgr_invalid_ip":     "Invalid IP address: {ip}",
        "mgr_no_blocks":      "No IPs are currently blocked.",
        "mgr_col_perm":       "Perm",
        "mgr_col_rem":        "Remaining",
        "mgr_col_when":       "Blocked At",
        "mgr_col_reason":     "Reason",
        "mgr_yes":            "YES",
        "mgr_no":             "No",
        "mgr_perm_tag":       "PERMANENT",
        "mgr_min":            "{m} min",
        "mgr_total":          "Total: {n}",
        "mgr_unblocked_ok":   "Unblocked {ip} (iptables + database).",
        "mgr_whitelisted":    "{ip} is whitelisted; block skipped.",
        "mgr_ipt_err":        "Failed to insert iptables rule.",
        "mgr_blocked_ok":     "Blocked {ip} ({label}).",
        "mgr_stats_hdr":      "NetSpecter Statistics",
        "mgr_stats_active":   "Currently blocked IPs",
        "mgr_stats_perm":     "Permanent blocks",
        "mgr_stats_24h":      "Alerts (last 24h)",
        "mgr_stats_all":      "Total alerts (all time)",
        "mgr_stats_dist":     "Attack distribution (last 24h):",
        "mgr_stats_top":      "Top blocked IPs:",
        "mgr_stats_blocks":   "blocks",
        "mgr_test_added":     "Test alert injected → {eve}",
        "mgr_test_note":      "If NetSpecter is running, this IP should be blocked within seconds.",
        "mgr_test_unblock":   "To unblock: sudo netspecter-manager unblock {ip}",
        "mgr_wl_static":      "Static whitelist (config.py):",
        "mgr_wl_db":          "Dynamic whitelist (database / dashboard):",
        "mgr_wl_added":       "Added {ip} to whitelist (any active block removed).",
        "mgr_wl_exists":      "{ip} is already whitelisted.",
        "mgr_wl_removed":     "Removed {ip} from whitelist.",
        "mgr_wl_not_found":   "{ip} was not found in whitelist.",
        # Telegram Bot
        "tg_title":           "NetSpecter Alert",
        "tg_time":            "Time",
        "tg_src_ip":          "Source IP",
        "tg_attack_type":     "Attack Type",
        "tg_dest_port":       "Target Port",
        "tg_severity":        "Severity",
        "tg_sev_crit":        "CRITICAL",
        "tg_sev_high":        "HIGH",
        "tg_violations":      "Violations",
        "tg_signature":       "Signature",
        "tg_ddos_title":      "POSSIBLE DDoS ATTACK!",
        "tg_ddos_ips":        "Distinct Source IPs",
        "tg_ddos_win":        "within {w}s",
        "tg_ddos_samples":    "Sample IPs",
        "tg_ddos_footer":     "Coordinated attack detected from multiple sources!",
        "tg_active_title":    "NetSpecter Bot Active",
        "tg_monitoring":      "Monitoring IDS/IPS system.",
        "tg_conditions":      "Notification rules:",
        "tg_cond_ddos":       "DDoS: {n}+ distinct IPs within {w}s",
        "tg_cond_sev":        "High-severity alerts (sev=1 or sev=2)",
        # PDF Reports
        "pdf_ip_doc_title":   "{ip} Attack Report",
        "pdf_ip_title":       "NetSpecter Security Analysis Report",
        "pdf_ip_sub":         "Source IP: {ip}",
        "pdf_date":           "Report Date",
        "pdf_ip_attempts":    "Total Attack Attempts",
        "pdf_ip_blocks":      "Total Blocks",
        "pdf_ip_table_hdr":   "Recent Attack Attempts (Details)",
        "pdf_col_time":       "Timestamp",
        "pdf_col_type":       "Attack Type",
        "pdf_col_port":       "Target Port",
        "pdf_col_sev":        "Severity",
        "pdf_no_alerts":      "No recorded alerts found.",
        "pdf_daily_doc":      "{date} Daily Security Summary",
        "pdf_daily_title":    "NetSpecter Daily Security Summary",
        "pdf_daily_date":     "Date: {date}",
        "pdf_daily_alerts":   "Total Alerts (Last 24h)",
        "pdf_daily_blocked":  "Newly Blocked IPs",
        "pdf_daily_top":      "Top Attacking IP Addresses",
        "pdf_col_src":        "Source IP",
        "pdf_col_count":      "Alert Count",
        "pdf_daily_none":     "No attacks detected in the last 24 hours.",
        "pdf_ip_filename":    "attack_report_{ip}.pdf",
        "pdf_daily_filename": "daily_summary_{date}.pdf",
        # Web / DB API messages
        "api_db_inactive":    "Database connection is not active.",
        "api_wrong_pass":     "Current password is incorrect.",
        "api_user_exists":    "This username is already taken.",
        "api_user_changed":   "Username updated.",
        "api_pass_short":     "New password must be at least 8 characters.",
        "api_pass_changed":   "Password updated.",
        "api_ip_empty":       "IP address cannot be empty.",
        "api_ip_invalid":     "Invalid IP address.",
        "api_wl_added":       "Added to whitelist.",
        "api_wl_exists":      "Already whitelisted.",
        "api_too_many":       "Too many failed attempts, please try again later.",
        "api_report_err":     "Failed to generate report",
        "api_perm_label":     "∞ Permanent",
    },
}


def t(key: str, lang: str | None = None, **kwargs) -> str:
    """Return localized string for `key` in `lang` (or current active language)."""
    l = lang if lang in SUPPORTED_LANGS else get_lang()
    template = MESSAGES[l].get(key) or MESSAGES["en"].get(key, key)
    return template.format(**kwargs) if kwargs else template
