# Apache2 Security

Hardening guide — DDoS mitigation i rate limiting na poziomie serwera.

> Apache operuje na IP — nie ma pojęcia o fingerprintach ani cookiesach. Wszystko poniżej działa przed PHP/WordPress.

---

## Architektura ochrony

Każda warstwa blokuje inny rodzaj zagrożeń. Ważna jest kolejność — im wcześniej zatrzymasz ruch, tym mniej obciążasz serwer.

| Warstwa | Co robi |
|---|---|
| Cloudflare | DDoS volumetric, znane złe IP, geo-blocking — przed dotarciem do serwera |
| Apache2 / fail2ban | Rate limiting per IP, connection limits, slowloris — na poziomie web servera |
| PHP / WordPress | Logika aplikacji |
| Arcanov Security | Fingerprint, CSRF, reCAPTCHA, ban ladder — identyfikacja urządzenia |

> ⚠️ Prawdziwy DDoS volumetric (tysiące requestów/s) zatrzyma serwer zanim Apache cokolwiek sprawdzi. Cloudflare przed serwerem to jedyna skuteczna ochrona przed tym scenariuszem.

---

## mod_evasive — podstawowa ochrona

Najprostszy moduł do ochrony przed szybkimi powtarzającymi się requestami z jednego IP. Dostępny w standardowych repozytoriach.

### Instalacja

```bash
sudo apt install libapache2-mod-evasive
sudo a2enmod evasive
sudo mkdir /var/log/mod_evasive
sudo chown www-data:www-data /var/log/mod_evasive
```

### Konfiguracja

Plik: `/etc/apache2/mods-available/evasive.conf`

```apache
<IfModule mod_evasive24.c>
    DOSHashTableSize    3097
    DOSPageCount        10
    DOSSiteCount        50
    DOSPageInterval     1
    DOSSiteInterval     1
    DOSBlockingPeriod   30
    DOSLogDir           /var/log/mod_evasive
    DOSEmailNotify      twoj@email.com
</IfModule>
```

| Parametr | Opis |
|---|---|
| `DOSPageCount` | Max requestów do tej samej strony w oknie `DOSPageInterval` sekund |
| `DOSSiteCount` | Max requestów do całej strony w oknie `DOSSiteInterval` sekund |
| `DOSPageInterval` | Okno czasowe dla DOSPageCount (sekundy) |
| `DOSSiteInterval` | Okno czasowe dla DOSSiteCount (sekundy) |
| `DOSBlockingPeriod` | Czas blokady IP po przekroczeniu limitu (sekundy) |
| `DOSHashTableSize` | Rozmiar tablicy hash dla śledzenia IP — większa = lepsza wydajność przy dużym ruchu |

> Powyższe wartości to dobry punkt startowy. Dostosuj `DOSSiteCount` do normalnego ruchu na stronie — zbyt niska wartość zablokuje prawdziwych użytkowników.

---

## mod_qos — kontrola równoległych połączeń

Bardziej zaawansowany moduł — kontroluje concurrent connections i chroni przed wolnymi atakami typu slowloris.

### Instalacja

```bash
sudo apt install libapache2-mod-qos
sudo a2enmod qos
```

### Konfiguracja

Plik: `/etc/apache2/conf-available/qos.conf`

```apache
<IfModule mod_qos.c>
    QS_SrvMaxConnPerIP      50
    QS_SrvMaxConn           400
    QS_SrvMinDataRate       150
</IfModule>
```

| Parametr | Opis |
|---|---|
| `QS_SrvMaxConnPerIP` | Max równoległych połączeń z jednego IP — chroni przed connection flooding |
| `QS_SrvMaxConn` | Max równoległych połączeń łącznie do serwera |
| `QS_SrvMinDataRate` | Minimalny transfer w bytes/s — klient poniżej tego progu jest rozłączany, eliminuje slowloris |

> `QS_SrvMinDataRate` to kluczowy parametr przeciwko slowloris — atakujący wysyła dane ekstremalnie wolno żeby utrzymać połączenie otwarte i wyczerpać pulę połączeń.

---

## Natywne ustawienia Apache

Podstawowe limity które powinny być ustawione na każdym serwerze produkcyjnym.

Plik: `/etc/apache2/apache2.conf` lub `/etc/apache2/sites-available/000-default.conf`

### Timeouty i keep-alive

```apache
Timeout              30
KeepAlive            On
MaxKeepAliveRequests 100
KeepAliveTimeout     5
```

| Parametr | Opis |
|---|---|
| `Timeout` | Max czas oczekiwania na request od klienta — krótszy = szybsze zwalnianie połączeń |
| `KeepAliveTimeout` | Jak długo trzymać połączenie otwarte po requeście — 5s wystarczy dla przeglądarek |
| `MaxKeepAliveRequests` | Max requestów na jedno keep-alive połączenie |

### Limity requestów

```apache
LimitRequestBody      10485760
LimitRequestFields    50
LimitRequestFieldSize 8190
LimitRequestLine      8190
```

| Parametr | Opis |
|---|---|
| `LimitRequestBody` | Max rozmiar body requestu w bajtach — 10MB (10485760) |
| `LimitRequestFields` | Max liczba nagłówków HTTP w requeście |
| `LimitRequestFieldSize` | Max długość pojedynczego nagłówka |
| `LimitRequestLine` | Max długość linii requestu (URL + metoda) |

> ⚠️ `LimitRequestBody` ustaw zgodnie z tym co strona faktycznie obsługuje. Jeśli masz upload plików, musi być wyższy niż max rozmiar uploadowanego pliku.

---

## fail2ban — ban na poziomie firewall

fail2ban czyta logi Apache i banuje IP przez iptables — ruch jest blokowany zanim Apache w ogóle go zobaczy. Najskuteczniejsza metoda blokowania persistent attackers.

### Instalacja

```bash
sudo apt install fail2ban
```

### Konfiguracja

Plik: `/etc/fail2ban/jail.d/apache.conf`

```ini
[apache-badbots]
enabled  = true
port     = http,https
filter   = apache-badbots
logpath  = /var/log/apache2/access.log
maxretry = 2
bantime  = 86400

[apache-auth]
enabled  = true
port     = http,https
filter   = apache-auth
logpath  = /var/log/apache2/error.log
maxretry = 6
findtime = 600
bantime  = 3600

[apache-overflows]
enabled  = true
port     = http,https
filter   = apache-overflows
logpath  = /var/log/apache2/error.log
maxretry = 2
bantime  = 86400
```

Własna reguła dla rate limit (oparty o logi mod_evasive):

```ini
[apache-ddos]
enabled  = true
port     = http,https
filter   = apache-ddos
logpath  = /var/log/mod_evasive/*
maxretry = 5
findtime = 60
bantime  = 600
```

Plik filtra: `/etc/fail2ban/filter.d/apache-ddos.conf`

```ini
[Definition]
failregex = ^<HOST>
ignoreregex =
```

| Parametr | Opis |
|---|---|
| `maxretry` | Ile razy IP może trafić do logów przed banem |
| `findtime` | Okno czasowe w którym liczymy maxretry (sekundy) |
| `bantime` | Czas blokady (sekundy) — `-1` = permanentny ban |

### Przydatne komendy

```bash
sudo fail2ban-client status
sudo fail2ban-client status apache-ddos
sudo fail2ban-client set apache-ddos unbanip 1.2.3.4
```

---

## Security headers

Dodaj do konfiguracji VirtualHost lub `.htaccess`. Nie chronią przed DDoS ale wzmacniają ogólną postawę bezpieczeństwa.

```apache
<IfModule mod_headers.c>
    Header always set X-Frame-Options "SAMEORIGIN"
    Header always set X-Content-Type-Options "nosniff"
    Header always set X-XSS-Protection "1; mode=block"
    Header always set Referrer-Policy "strict-origin-when-cross-origin"
    Header always unset Server
    Header always unset X-Powered-By
</IfModule>
```

> `Header unset Server` i `X-Powered-By` ukrywa wersję Apache i PHP — redukuje automatyczne skanowanie ukierunkowane na konkretne wersje z lukami.

---

## Wyłączenie niepotrzebnych modułów

Każdy załadowany moduł to potencjalny wektor ataku i dodatkowe zużycie pamięci.

```bash
sudo a2dismod status
sudo a2dismod autoindex
sudo a2dismod -f include
```

| Moduł | Dlaczego wyłączyć |
|---|---|
| `mod_status` | Wystawia szczegółowe info o serwerze — może być użyte do recon przez atakującego |
| `mod_autoindex` | Listowanie katalogów — często case wycieku informacji wrażliwych |
| `mod_include` | Server-Side Includes — rzadko używane, potencjalne SSI injection |

---

## Zastosowanie zmian

```bash
sudo apache2ctl configtest
sudo systemctl reload apache2
```

Zawsze najpierw `configtest` — jeśli jest błąd w konfiguracji i zrobisz `restart` zamiast `reload`, serwer nie wstanie.

> ⚠️ Na shared hostingu większość powyższego nie zadziała — dostęp tylko do `.htaccess`. W takim przypadku jedyną realną opcją jest Cloudflare.

---

## Podsumowanie

| Konfiguracja | Chroni przed |
|---|---|
| mod_evasive | Szybkim floodingiem requestów z jednego IP, podstawowy HTTP flood |
| mod_qos `QS_SrvMinDataRate` | Slowloris — utrzymywanie połączeń otwartych przez wolne wysyłanie |
| mod_qos `QS_SrvMaxConnPerIP` | Connection flooding — wyczerpaniem puli połączeń przez jeden IP |
| fail2ban | Persistent attackers — ban na poziomie iptables przed dotarciem do Apache |
| `LimitRequestBody` | Upload flooding, oversized requests |
| Security headers | Clickjacking, MIME sniffing, XSS (marginalnie) |
| Cloudflare | DDoS volumetric, botnet flooding, znane złe IP globalnie |