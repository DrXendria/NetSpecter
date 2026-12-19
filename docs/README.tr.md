# 🛡️ NetSpecter — Kaynak Kısıtlı Ağlar İçin Gerçek Zamanlı IDS/IPS Mimarisi

[English](../README.md) | **Türkçe**

NetSpecter, **Raspberry Pi 5** (ve Debian/Ubuntu tabanlı tüm Linux sistemler) için tasarlanmış açık kaynaklı, gerçek zamanlı bir **Saldırı Tespit ve Önleme Sistemidir (IDS/IPS)**. Görünmez Katman-2 şeffaf köprü (`br0`) olarak konumlanan sistem; çok iş parçacıklı **Suricata 7** motorunu, uyarıları sınıflandıran ve **iptables / ip6tables** üzerinden çekirdek düzeyinde **1 saniyenin altında** otomatik engelleme yapan Python karar katmanıyla birleştirir. Tüm olaylar **MySQL / MariaDB** veritabanına kaydedilir; canlı **web dashboard**, renkli **terminal olay akışı**, **Telegram bildirimleri** ve indirilebilir **PDF raporları** üzerinden sunulur.

> *"NetSpecter: An Integrated Real-Time IDS/IPS Architecture with Automated Response for Resource-Constrained Networks"* (G. Uçkan, E. Cica, E. Oğuzay) çalışmasının referans uygulamasıdır. Akademik atıf bilgileri için [CITATION.cff](../CITATION.cff) dosyasına bakabilirsiniz.

---

## 📋 İçindekiler

- [Özellikler](#-özellikler)
- [Sistem Mimarisi ve Çalışma Akışı](#-sistem-mimarisi-ve-çalışma-akışı)
- [Gereksinimler](#-gereksinimler)
- [Kurulum](#-kurulum)
- [Kullanım](#-kullanım)
- [Web Dashboard](#-web-dashboard)
- [Telegram Bildirimleri](#-telegram-bildirimleri)
- [PDF ve JSON Raporları](#-pdf-ve-json-raporları)
- [Yapılandırma](#-yapılandırma)
- [Tespit Edilen Saldırılar ve Kurallar](#-tespit-edilen-saldırılar-ve-kurallar)
- [Veritabanı Şeması](#-veritabanı-şeması)
- [Dosya Yapısı](#-dosya-yapısı)
- [Test](#-test)
- [Sorun Giderme](#-sorun-giderme)
- [Güvenlik Notları](#-güvenlik-notları)
- [Atıf](#-atıf)
- [Lisans](#-lisans)

---

## ✨ Özellikler

| | Özellik | Açıklama |
|---|---|---|
| 🔍 | **Gerçek zamanlı tespit** | Suricata ve Emerging Threats kural seti (48.000+ kural) ile canlı ağ trafiği analizi |
| 🧠 | **Birleşik sınıflandırma** | İmzalar, kategoriler ve portlar 9 saldırı sınıfına (`nmap_scan`, `brute_force_*`, `dos_attack`, `exploit`, `malware`, `web_attack`, `info_leak`) ayrılır |
| 🚫 | **IPv4 & IPv6 otomatik engelleme** | Saldırgan IP'ler `br_netfilter` şeffaf köprü desteği ve mükerrer zincir/kural korumasıyla `IDS_IPS` zincirinde (`iptables` + `ip6tables`) anında bloklanır |
| ⏱️ | **Eşik ve süre mantığı** | `config.py` üzerinden yapılandırılabilir kayan zaman penceresi eşikleri; manuel kaldırmaya kadar kalıcı veya süreli engel seçeneği |
| 🧾 | **Protokol anomalisi engelleme** | Suricata `applayer`, `decode` ve `stream` anomalilerinde otomatik bloklama |
| 🛡️ | **İki katmanlı Whitelist** | `config.py` statik listesi + önbellekli MySQL dinamik listesi (Dashboard/CLI ile yönetilir); whitelist'e eklenen engelli IP anında açılır |
| 💾 | **Kalıcı durum (MySQL)** | Tüm alertler, engeller, whitelist kayıtları ve DDoS patlamaları (`ddos_events`) MariaDB/MySQL'de tutulur; sistem açılışında aktif engeller geri yüklenir |
| 📊 | **Canlı Web Dashboard** | Flask + kimlik doğrulamalı Socket.IO: XSS korumalı canlı alert akışı, saldırı dağılım grafiği, kronolojik 24 saatlik zaman çizelgesi, tek tıkla engel kaldırma ve whitelist yönetimi |
| 🔐 | **Güçlendirilmiş kimlik doğrulama** | Tuzlanmış `PBKDF2-HMAC-SHA256` (200.000 iterasyon) şifre özeti ve otomatik migration, giriş hız sınırı, `HttpOnly`/`SameSite=Lax` oturumları, korumalı WebSocket |
| 🌐 | **Otomatik dil & TR / EN geçişi** | İşletim sistemi dili Türkçeyse (`tr_*`) otomatik **Türkçe**, diğer tüm dillerde **İngilizce** başlar; Web UI, PDF raporlar, Telegram botu ve CLI (`--lang en\|tr`) genelinde anlık **TR / EN** geçişi sunar |
| 📱 | **Telegram botu** | HTML-kaçışlı, TR/EN yerelleştirmeli anlık kritik/yüksek alert (`sev 1–2`) ve koordineli DDoS bildirimleri (`ddos_events` kaydı ve IP soğuma süresiyle) |
| 📄 | **PDF & JSON raporlama** | Seçili dilde (TR / EN) günlük güvenlik özeti PDF'i, IP bazlı adli analiz PDF raporu (IPv4 & IPv6, Helvetica yedek font desteğiyle) ve saatlik JSON özetleri |
| 🖥️ | **Tek komutla başlatma** | `sudo netspecter` komutu servisi, dashboard'u ve botu başlatıp canlı renkli log akışını açar |
| ♻️ | **Otomatik bakım** | 24 saatte bir kural güncelleme (`SIGUSR2`), Suricata watchdog, 10 saniyede bir DB senkronizasyonu ve logrotate |

---

## 🏗️ Sistem Mimarisi ve Çalışma Akışı

```
                         ┌────────────────────────┐
                         │     sudo netspecter    │  (cli/launcher.py)
                         └───┬─────────┬────────┬─┘
                             │         │        │
              systemd servis │         │        │ arka plan süreçleri
                             ▼         ▼        ▼
┌───────────────────────────────┐ ┌──────────┐ ┌──────────────┐
│ core/engine.py (orkestratör)  │ │ web/     │ │notifications/│
│  ├─ Suricata başlat & izle    │ │ app.py   │ │ telegram_bot │
│  ├─ core/monitor.py (sınıfl.) │ │ :5000    │ │     .py      │
│  ├─ core/blocker.py (iptables)│ └────┬─────┘ └──────┬───────┘
│  └─ periyodik görev & DB sync │      │              │
└──────┬─────────────────┬──────┘      │              │
       │ tail            │ oku/yaz     │ tail + O/Y   │ tail + yaz
       ▼                 ▼             ▼              ▼
┌──────────────────┐  ┌──────────────────────────┐  ┌──────────────────┐
│ Suricata         │  │ MySQL  (netspecter)      │  │ Telegram Bot API │
│ eve.json         │  │ alerts / blocked_ips     │  └──────────────────┘
│ ← ağ trafiği     │  │ whitelist / users        │
└──────────────────┘  │ ddos_events              │
       │              └──────────────────────────┘
       ▼
iptables / ip6tables (br_netfilter)  INPUT & FORWARD ──► IDS_IPS zinciri ──► LOG + DROP <saldırgan-ip>
```

---

## 📦 Gereksinimler

- Raspberry Pi 3 / 4 / 5 (veya Debian / Ubuntu tabanlı herhangi bir Linux sistem)
- Raspberry Pi OS / Debian 12+ veya Ubuntu 22.04+
- Root yetkisi (`sudo`)
- Python 3.10+, Suricata 7.x, `iptables`/`ip6tables` + `br_netfilter`, MariaDB/MySQL (`scripts/install.sh` tamamını otomatik kurar)

---

## 🚀 Kurulum

### 1. Repoyu klonlayın

```bash
git clone https://github.com/DrXendria/NetSpecter.git
cd NetSpecter
```

### 2. Ortam değişkenlerini hazırlayın (isteğe bağlı)

```bash
cp .env.example .env
nano .env
```

`TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` ve isteğe bağlı olarak `NETSPECTER_LANG=auto` (`auto`, `tr` veya `en`) değerlerini düzenleyin. Veritabanı ve dashboard şifrelerini boş veya `CHANGE_ME` bırakırsanız `scripts/install.sh` otomatik olarak güçlü rastgele şifreler üretip `/opt/netspecter/.env` dosyasına yazar.

### 3. Kurulum scriptini çalıştırın

```bash
sudo bash scripts/install.sh
```

Script şunları otomatik olarak yapar:
- `suricata`, `suricata-update`, `iptables`, `mariadb-server`, derleme araçları ve `fonts-dejavu-core` paketlerini kurar
- Tüm proje dosyalarını **`/opt/netspecter/`** dizinine kopyalar (`.env` izinlerini `600` yapar)
- Katman-2 şeffaf köprü trafiğinin `iptables`/`ip6tables` tarafından filtrelenmesi için `br_netfilter` çekirdek modülünü (`/etc/modules-load.d/netspecter.conf`) ve `bridge-nf-call-iptables`/`ip6tables=1` ayarlarını (`/etc/sysctl.d/99-netspecter.conf`) etkinleştirip kalıcı hale getirir
- Varsayılan ağ arayüzünü (`br0` / `eth0` / `wlan0`) tespit edip `/opt/netspecter/src/netspecter/config.py` içine yazar
- `/etc/suricata/suricata.yaml` içinde `eve.json` çıktısını etkinleştirir ve kuralları indirir
- Python paketlerini (`flask`, `flask-socketio`, `requests`, `mysqlclient`, `reportlab`) kurar
- MariaDB veritabanını, kullanıcıyı ve tabloları (`python3 -m netspecter.storage.database`) oluşturur
- `deploy/netspecter.service` systemd servisini, `netspecter` ve `netspecter-manager` komutlarını ve `deploy/netspecter.logrotate` politikasını kurar

> [!IMPORTANT]
> Kurulum sonunda üretilen **Dashboard `admin` şifresi** ekrana yazdırılır ve `/opt/netspecter/.env` içinde `DASHBOARD_ADMIN_PASSWORD` anahtarına kaydedilir.

### 4. Kendi IP adresinizi Whitelist'e ekleyin ⚠️

```bash
sudo netspecter-manager whitelist-add 192.168.1.10 --description "Yönetim Bilgisayarım"
```

### 5. Kurulumu test edin

```bash
# Çevrimdışı birim testleri (root veya MySQL gerektirmez)
PYTHONPATH=src python3 -m unittest discover -s tests -p "test_classifier.py" -v

# Canlı sistem ve iptables doğrulama testi (hedef cihazda root ile)
sudo python3 /opt/netspecter/tests/test_system.py
```

---

## 🖥️ Kullanım

### Tek komutla başlatma

```bash
sudo netspecter                  # Sistem diline göre otomatik (tr_* → Türkçe, diğerleri → İngilizce)
sudo netspecter --lang tr        # Türkçe zorla (CLI, Dashboard varsayılanı, Telegram botu)
sudo netspecter --lang en        # İngilizce zorla
```

Bu komut sırasıyla:
1. NetSpecter systemd servisini başlatır,
2. Web Dashboard'u arka planda başlatır (`:5000`),
3. Telegram botunu arka planda başlatır (`.env` yapılandırılmışsa),
4. Terminalde canlı ve renkli olay akışını açar (`Ctrl+C` ile çıkıldığında servisler arka planda çalışmaya devam eder).

### Servis yönetimi

```bash
sudo systemctl start   netspecter
sudo systemctl stop    netspecter
sudo systemctl restart netspecter
sudo systemctl status  netspecter
sudo journalctl -u netspecter -f
```

### Yönetim CLI (`netspecter-manager`)

```bash
sudo netspecter-manager list                                              # Aktif engelli IP'leri listele
sudo netspecter-manager stats                                             # İstatistikleri göster
sudo netspecter-manager iptables                                          # IDS_IPS zincirini göster (v4 & v6)
sudo netspecter-manager block 203.0.113.5 --reason "Manuel" --permanent   # Kalıcı manuel engel
sudo netspecter-manager block 203.0.113.5 --duration 3600                 # Süreli manuel engel (saniye)
sudo netspecter-manager unblock 203.0.113.5                               # Engeli kaldır (iptables + DB)
sudo netspecter-manager whitelist                                         # Statik ve DB whitelist'i göster
sudo netspecter-manager whitelist-add 192.168.1.10 --description "Admin"  # DB whitelist'e ekle
sudo netspecter-manager whitelist-remove 192.168.1.10                     # DB whitelist'ten çıkar
sudo netspecter-manager test                                              # eve.json'a test Nmap alert'i ekle
sudo netspecter-manager --lang en stats                                   # Dili zorla (--lang tr | en)
```

---

## 🌐 Web Dashboard

Tarayıcıdan erişin:

```
http://<raspberry-pi-ip>:5000
```

- **Giriş:** `admin` ve kurulum sonunda verilen şifre (`/opt/netspecter/.env` → `DASHBOARD_ADMIN_PASSWORD`).
- **Ayarlar (`/settings`):** Kullanıcı adı ve şifrenizi (en az 8 karakter) istediğiniz zaman değiştirebilirsiniz.
- **Özellikler:** Kimlik doğrulamalı ve XSS korumalı canlı Socket.IO alert akışı, saldırı tipi dağılım grafiği, gece yarısı geçişinde doğru sıralanan 24 saatlik zaman çizelgesi, gerçek ihlal sayısıyla tek tıkla IP engeli kaldırma, dinamik Whitelist yönetimi (eklenen engelli IP anında açılır), aktif dile göre günlük ve IP bazlı (IPv4 & IPv6) PDF rapor indirme, işletim sistemi diline göre otomatik başlayan ve `/api/language` ile senkronize **TR / EN** dil anahtarı.

---

## 📱 Telegram Bildirimleri

1. Telegram'da `@BotFather` → `/newbot` ile token alın.
2. `@userinfobot` ile Chat ID'nizi öğrenin.
3. `/opt/netspecter/.env` dosyasına `TELEGRAM_BOT_TOKEN` ve `TELEGRAM_CHAT_ID` değerlerini ekleyin.

| Durum | Koşul |
|---|---|
| 🚨 **Olası DDoS** | `DDOS_TIME_WINDOW` (varsayılan 60 sn) içinde `DDOS_MIN_IPS` (varsayılan 10+) farklı IP'den aynı tipte saldırı |
| 🔴 **Kritik** | Severity = 1 alertler |
| 🟠 **Yüksek** | Severity = 2 alertler |

Aynı IP için `NOTIFY_COOLDOWN` (varsayılan 300 sn) boyunca tekrar bildirim gönderilmez. Tüm mesajlar HTML-kaçışlıdır, sistem diline / `NETSPECTER_LANG` ayarına göre otomatik Türkçe veya İngilizce gönderilir ve tespit edilen DDoS saldırıları MySQL `ddos_events` tablosuna kaydedilir.

---

## 📄 PDF ve JSON Raporları

Raporlar `/var/log/netspecter/reports/` dizinine kaydedilir ve Dashboard üzerinden aktif seçili dilde (`?lang=tr|en`) indirilebilir (DejaVu Sans fontu kurulu değilse yerleşik Helvetica'ya güvenli geçiş yapılır):
- **Günlük Güvenlik Özeti (PDF):** Son 24 saatteki toplam alert, yeni engellenen IP sayısı ve en çok saldıran ilk 5 IP (`/api/report/daily?lang=tr|en`).
- **IP Saldırı Analiz Raporu (PDF):** Seçilen IPv4/IPv6 adresinin toplam saldırı/engel sayısı ve son 40 saldırı girişiminin detayı (`/api/report/ip/<ip>?lang=tr|en`).
- **Periyodik Rapor (JSON):** Saatlik ve kapanış anındaki sistem istatistikleri.

---

## ⚙️ Yapılandırma (`/opt/netspecter/src/netspecter/config.py`)

```python
CONFIG = {
    'language': 'auto',                         # 'auto' (tr_* → Türkçe, diğerleri → İngilizce), 'tr' veya 'en'
    'suricata': {
        'config_path': '/etc/suricata/suricata.yaml',
        'eve_log':     '/var/log/suricata/eve.json',
        'log_dir':     '/var/log/suricata',
        'interface':   'wlan0',                 # scripts/install.sh otomatik tespit eder (br0/eth0/wlan0)
    },
    'blocking': {
        'enabled': True,                        # False → sadece IDS (loglama) modu
        'block_duration': 3600,                 # Varsayılan geçici engel süresi (sn)
        'permanent_block_threshold': 5,         # 5 ihlal → kalıcı engel
        'persist_until_manual_unblock': True,   # True → tüm engeller manuel kaldırılana dek kalıcı
        'whitelist': ['127.0.0.1', '::1'],
    },
    'thresholds': {
        'brute_force_ssh':  {'count': 3, 'window': 60},
        'brute_force_ftp':  {'count': 3, 'window': 60},
        'brute_force_http': {'count': 5, 'window': 60},
    },
}
```

---

## 🎯 Tespit Edilen Saldırılar ve Kurallar

| Sınıf | Örnek Araçlar / İmzalar | Aksiyon | Eşik | Tanımlı Süre* |
|---|---|---|---|---|
| `brute_force_ssh` | SSH tarama/brute, Hydra, Medusa | Engelle | 3 alert / 60 sn | 2 saat |
| `brute_force_ftp` | FTP brute/login hatası, anonim FTP | Engelle | 3 alert / 60 sn | 2 saat |
| `brute_force_http` | HTTP/Web brute, credential stuffing, Hydra | Engelle | 5 alert / 60 sn | 1 saat |
| `malware` | `ET MALWARE`, `ET TROJAN`, C2, botnet, ransomware | Engelle | Anında | Kalıcı |
| `exploit` | `ET EXPLOIT`, RCE, `CVE-*`, SQLi, Command Injection, Path Traversal, LFI/RFI, SSRF, XXE | Engelle | Anında | 24 saat |
| `dos_attack` | `ET DOS`, SYN/UDP/ICMP/HTTP flood | Engelle | Anında | 24 saat |
| `web_attack` | `ET WEB_SERVER`, XSS, CSRF, web shell, Nikto, sqlmap, gobuster, ffuf, wpscan, Burp, ZAP | Engelle | Anında | 1 saat |
| `nmap_scan` | `ET SCAN`, Nmap, Masscan, ZMap, SYN/NULL/XMAS/FIN taramaları | Engelle | Anında | 1 saat |
| `info_leak` | `ET INFO`, `ET HUNTING`, `ET POLICY`, keşif | Logla** | — | — |
| Protokol anomalisi | Suricata `applayer`, `decode`, `stream` anomalileri | Engelle | Anında | 30 dakika |

\* `persist_until_manual_unblock: True` (varsayılan) iken tüm engeller Dashboard veya CLI üzerinden kaldırılana kadar aktif kalır. Süreli engelleri kullanmak için `False` yapabilirsiniz.  
\** Suricata `severity <= 2` olan tüm uyarılar sınıfı ne olursa olsun engellenir.

---

## 🗄️ Veritabanı Şeması

| Tablo | Açıklama |
|---|---|
| `users` | Dashboard kullanıcıları (`pbkdf2_sha256` şifre özeti ve salt) |
| `alerts` | Sınıflandırılmış tüm Suricata uyarıları |
| `blocked_ips` | Aktif ve geçmiş IP engelleri (`permanent`, `expires_at`, `blocked_at`, `unblocked_at`) |
| `whitelist` | Dinamik beyaz liste IP kayıtları |
| `ddos_events` | Tespit edilen DDoS olayları |

---

## 📁 Dosya Yapısı

```text
NetSpecter/
├── README.md                          # İngilizce ana dokümantasyon
├── LICENSE                            # MIT Lisansı
├── CITATION.cff                       # Akademik atıf üst verisi
├── pyproject.toml                     # Python paket yapılandırması (PEP 621)
├── requirements.txt                   # Python bağımlılıkları
├── .env.example                       # Ortam değişkenleri şablonu
├── src/netspecter/
│   ├── __init__.py
│   ├── config.py                      # Merkezi yapılandırma (dil, Suricata, engelleme, eşikler)
│   ├── i18n.py                        # Otomatik dil (TR/EN) algılama ve çeviri kataloğu
│   ├── core/
│   │   ├── engine.py                  # Ana orkestratör, Suricata yönetimi ve watchdog
│   │   ├── monitor.py                 # eve.json okuyucu, birleşik sınıflandırıcı ve eşik motoru
│   │   └── blocker.py                 # iptables / ip6tables IDS_IPS zincir yönetimi ve DB senkronizasyonu
│   ├── storage/
│   │   ├── database.py                # MySQL/MariaDB katmanı, şema/migration ve PBKDF2 doğrulama
│   │   └── reporter.py                # PDF (günlük / IP bazlı) ve JSON rapor üretici
│   ├── web/
│   │   ├── app.py                     # Flask + Socket.IO web dashboard backend
│   │   └── templates/                 # dashboard.html, login.html, settings.html
│   ├── notifications/
│   │   └── telegram_bot.py            # Telegram bildirim ve DDoS tespit botu
│   └── cli/
│       ├── launcher.py                # `sudo netspecter` başlatıcı ve canlı olay akışı
│       └── manager.py                 # `sudo netspecter-manager` CLI yönetim aracı
├── scripts/
│   └── install.sh                     # Otomatik kurulum scripti
├── deploy/
│   ├── netspecter.service             # systemd servis tanımı
│   └── netspecter.logrotate           # logrotate yapılandırması
├── tests/
│   ├── test_classifier.py             # Çevrimdışı birim testleri (sınıflandırıcı, eşikler, IP, PBKDF2, i18n)
│   └── test_system.py                 # Canlı Suricata + iptables sistem doğrulama testi
└── docs/
    ├── README.tr.md                   # Türkçe dokümantasyon
    └── figures/                       # Mimari, şeffaf köprü ve arayüz görselleri
```

---

## 🧪 Test

```bash
# Çevrimdışı birim testleri (13 test — root veya MySQL gerekmez)
PYTHONPATH=src python3 -m unittest discover -s tests -p "test_classifier.py" -v

# Hedef Raspberry Pi / Linux cihazda canlı sistem testi
sudo python3 /opt/netspecter/tests/test_system.py

# Sahte Nmap alert'i ile uçtan uca test
sudo netspecter-manager test
```

---

## 🩺 Sorun Giderme

| Sorun | Çözüm |
|---|---|
| Hiç alert gelmiyor | `/opt/netspecter/src/netspecter/config.py` içindeki `interface` değerini `ip route show default` ile kontrol edin |
| Kendinizi engellediniz | Pi konsolundan `sudo iptables -F IDS_IPS` ve `sudo netspecter-manager whitelist-add <ip>` çalıştırın |
| Veritabanı hatası | `sudo systemctl status mariadb` ve `/opt/netspecter/.env` içindeki `DB_*` ayarlarını kontrol edin |
| PDF'te Türkçe karakter sorunu | `sudo apt install -y fonts-dejavu-core` paketini kurun |

---

## 🔒 Güvenlik Notları

- **`.env` dosyasını asla GitHub'a göndermeyin:** Daha önce git geçmişine girdiyse `git rm --cached .env` ile takipten çıkarın ve Telegram Bot Token (`@BotFather` → `/revoke`) ile veritabanı şifrenizi yenileyin.
- Testlere başlamadan önce kendi yönetim IP adresinizi mutlaka whitelist'e ekleyin.
- Dashboard'a yalnızca yerel ağdan (veya VPN / HTTPS ters vekil sunucu üzerinden) erişilmesi önerilir.

---

## 📚 Atıf

NetSpecter'ı veya mimarisini akademik çalışmalarınızda kullanırsanız GitHub'daki **"Cite this repository"** düğmesini veya [CITATION.cff](../CITATION.cff) dosyasını kullanabilirsiniz:

```bibtex
@software{uckan2026netspecter,
  author  = {U{\c{c}}kan, G{\"o}khan and Cica, Emir and O{\u{g}}uzay, E.},
  title   = {{NetSpecter: An Integrated Real-Time IDS/IPS Architecture with Automated Response for Resource-Constrained Networks}},
  year    = {2026},
  version = {2.1.0},
  url     = {https://github.com/DrXendria/NetSpecter}
}
```

---

## 📄 Lisans

Bu proje **MIT Lisansı** altında lisanslanmıştır. Detaylar için [LICENSE](../LICENSE) dosyasına bakabilirsiniz.
