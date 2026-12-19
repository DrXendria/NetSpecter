#!/usr/bin/env python3
"""
NetSpecter — Sistem Konfigürasyonu
"""

CONFIG = {
    # Dil: 'auto' (sistem dili Türkçe ise 'tr', diğer tüm dillerde 'en'), 'tr' veya 'en'
    'language': 'auto',

    'suricata': {
        'config_path': '/etc/suricata/suricata.yaml',
        'eve_log':     '/var/log/suricata/eve.json',
        'log_dir':     '/var/log/suricata',
        'interface':   'wlan0',   # eth0 veya wlan0 — ağ arayüzünüze göre değiştirin
    },

    'blocking': {
        'enabled': True,
        'block_duration': 3600,             # 1 saat (saniye)
        'permanent_block_threshold': 5,     # 5 ihlal → kalıcı engel
        # True  → tüm engeller Dashboard/CLI'dan kaldırılana kadar kalıcıdır (varsayılan).
        # False → saldırı tipine göre süreli engel uygulanır (monitor.py SIGNATURES).
        'persist_until_manual_unblock': True,
        'whitelist': [
            '127.0.0.1',
            '::1',
            # Kendi IP'nizi buraya ekleyin: '192.168.1.x'
        ],
    },

    # Kayan zaman penceresi eşikleri (monitor.py tarafından okunur)
    'thresholds': {
        'brute_force_ssh':  {'max': 3, 'window': 60},
        'brute_force_ftp':  {'max': 3, 'window': 60},
        'brute_force_http': {'max': 5, 'window': 60},
    },

    # Suricata severity → aksiyon
    'severity_action': {
        1: 'block',
        2: 'block',
        3: 'log',
        4: 'log',
    },

    'rule_update_interval': 86400,   # 24 saat
    'report_interval':       3600,   # 1 saat
    'cleanup_interval':        60,   # 1 dakika

    'reports': {
        'output_dir': '/var/log/netspecter/reports',
    },
}
