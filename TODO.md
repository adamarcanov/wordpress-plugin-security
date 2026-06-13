# Arcanov Security — lista do zrobienia

Przegląd kodu pluginu pod kątem ulepszeń wzorowanych na kokos-accounts security system.

---

## Bugi

### 1. Debug logi w produkcji — `add_strike()`

`class-ip-blocker.php` ma kilkanaście `error_log("=== STRIKE DEBUG ...")` bezpośrednio w kodzie produkcyjnym. Każdy strike generuje ~10 wpisów w PHP error logu. Do usunięcia.

```php
// DO USUNIĘCIA — cały blok:
error_log("=== STRIKE DEBUG START ===");
error_log("STRIKE: Reason = $reason");
// ...itd
```

---

### 2. `DOING_CRON` debug log w produkcji — `run_unified_security()`

```php
if (defined('DOING_CRON') && DOING_CRON) {
    error_log("DOING CRON: " . (defined('DOING_CRON') ? DOING_CRON : 'undefined')); // ← zostać
    return $context['original_result'] ?? null;
}
```

---

### 3. Eskalacja banu — ten sam błąd co był w kokos-accounts

`add_strike()` ma `ESCALATION_COOLDOWN = 60s` — jeśli ban był nałożony w ciągu 60 sekund, nie eskaluje, trzyma `$current_level`. W praktyce przy szybkich atakach bot nigdy nie dostaje wyższego poziomu.

Poprawna logika (z kokos-accounts):
- Ban aktywny → ignoruj, klient już zablokowany
- Ban wygasł, klient w trakcie decay → eskaluj o 1 poziom wyżej
- Brak bana lub po pełnym decay → nowy ban od starting level

```php
// OBECNE (błędne):
if ($time_since_last_ban < 60) {
    $new_level = $current_level; // brak eskalacji przy szybkich atakach
}

// POPRAWNE:
if ($last_ban->expires_at && strtotime($last_ban->expires_at) > $current_wp_timestamp) {
    return $current_level; // ban aktywny — ignoruj
}
if ($current_level > 0) {
    $new_level = min($current_level + 1, $max_level); // w trakcie decay — eskaluj
}
```

---

### 4. Unban — DELETE zamiast `unbanned_at`

`unban()` robi `DELETE FROM ... WHERE client_id = %s` — usuwa całą historię banów klienta. W kokos-accounts unban ustawia `unbanned_at = NOW()` — ban jest natychmiast nieaktywny ale historia zostaje.

Korzyści `unbanned_at`:
- Historia banu zachowana w panelu admina
- Wiadomo kto i kiedy był banowany
- Widać pattern u klienta który jest często banowany i odbanowywany

Wymaga: nowa kolumna `unbanned_at TIMESTAMP NULL` w tabeli banów + sprawdzenie w `get_active_ban()`.

---

### 5. Manualne bany po fingerprincie — `block_type=full` nie działa

W `run_unified_security()` pełny blok (`block_type=full`) jest sprawdzany tylko w `emergency_full_block()` który sprawdza **wyłącznie po IP**:

```php
// emergency_full_block() — tylko IP:
AND (ban_scope = 'ip' AND banned_value = %s)
```

Bany po fingerprincie z `block_type=full` (np. z client management) nie blokują w `emergency_full_block()` — wchodzą dopiero do `run_unified_security()` ale tam też nie ma rozróżnienia `block_type`. Klient z full-ban po fingerprincie może nadal przeglądać GET.

Poprawka: w `run_unified_security()` sprawdzić `block_type` aktywnego banu — jeśli `full` blokuj wszystko włącznie z GET, jeśli `endpoint` blokuj tylko POST/API.

---

### 6. `get_active_ban()` sprawdza tylko `client_id` — nie sprawdza IP

```php
WHERE client_id = %s
```

Bany nałożone po IP (`ban_scope='ip'`) nie są sprawdzane przy standardowym `check()`. Tylko `emergency_full_block()` sprawdza IP i to tylko `block_type=full`. Klient z IP banem może swobodnie przechodzić przez `IP_Blocker::check()`.

Poprawka analogiczna do `BanService::getActiveBan()` w kokos-accounts — sprawdzaj oba: fingerprint i IP.

---

### 7. Double increment `request_count`

W `update_fingerprint_counter()` przy nowym rekordzie:
```php
$wpdb->insert(..., ['request_count' => 1, ...]); // insert z 1
```
Przy istniejącym rekordzie:
```php
SET request_count = request_count + 1 // update +1
```

Na pierwszy rzut oka nie ma double increment (INSERT vs UPDATE). Ale przy race condition (dwa równoległe requesty) oba trafią w INSERT i jeden poleci na duplikate — zależy czy jest UNIQUE index na `fingerprint_hash`. Do sprawdzenia.

---

## Architektura — do przepisania

### 8. Brak podziału handshake/verify

Obecny flow: jeden endpoint `/arcanov-security/v1/secure-handshake` robi wszystko naraz — fingerprint + CSRF + honeypot + behavioral + score.

Problem: challenge jest generowany przy załadowaniu strony przez PHP (`wp_localize_script`) i osadzany w HTML. Po uśpieniu kompa challenge wygasa → trzeba przeładować stronę żeby przeszło logowanie. W kokos-accounts challenge pobierany dynamicznie przez JS przed każdym submitem.

**Proponowany podział (wzór z kokos-accounts):**

- `POST /arcanov-security/v1/handshake` — lekki, tylko fingerprint, ustala `verified/unverified`, ustawia cookie sesji
- `POST /arcanov-security/v1/verify` — pełne security (CSRF/puzzle, honeypot, behavioral, score, reCAPTCHA), wołany przez JS przed każdym submitem

Efekt: wejście na stronę rejestruje visitora (verified/not), pełna weryfikacja tylko przy akcji.

---

### 9. Challenge osadzony w HTML — problem z wygaśnięciem

`wp_localize_script` w PHP osadza `challenge` w HTML przy renderowaniu strony:
```php
wp_localize_script('arcanov-csrf-core', 'arcanovCSRF', [
    'challenge' => null, // No challenge until fingerprint is established
]);
```

Po handshake serwer zwraca `csrf_token` który JS cache'uje. Po uśpieniu kompa token wygasa w WP options/transients → kolejny submit odpada → trzeba przeładować stronę.

Rozwiązanie: JS pobiera challenge dynamicznie (`GET /challenge`) przed każdym submitem zamiast używać cached tokenu. `security-interceptor.js` robi to przy każdym `fetch`/`XHR`/`form submit`.

---

### 10. Weryfikacja `last_verified_at` po stronie serwera

Obecny model: serwer sprawdza czy klient jest `verified` (przeszedł handshake). Nie sprawdza czy klient przeszedł verify (puzzle/honeypot) w ramach aktualnej sesji.

Ktoś z aktywną sesją `arc_bid` cookie może wysyłać raw requesty POST bez puzzle — serwer przepuści bo klient jest `verified`.

Rozwiązanie: kolumna `last_verified_at` w tabeli fingerprints + sprawdzenie w security middleware że `last_verified_at` jest nowsze niż TTL sesji.

---

### 11. Transients zamiast dedykowanych tabel dla sesji

Sesje/weryfikacje trzymane w WordPress transients (`wp_options`):
```php
set_transient('arc_fp_' . md5($ip . $ua . $browser_id), $full_hash, 12 * HOUR_IN_SECONDS);
```

Problemy:
- `wp_options` nie jest zoptymalizowany pod częste odczyty/zapisy
- Autoload transients ładują się przy każdym requestem WP
- Brak możliwości efektywnego czyszczenia/queryowania
- Brak indeksów — szukanie wszystkich sesji jest niemożliwe

Rozwiązanie: osobna tabela `arcanov_security_sessions` (jak `security_clients` w kokos-accounts).

---

## Testy

### 12. Brak testów automatycznych

Plugin nie ma żadnych testów. WP ma framework `WP_UnitTestCase` który pozwala pisać testy integracyjne przez bazę.

Setup:
```bash
# Instalacja środowiska testowego
bin/install-wp-tests.sh wordpress_test root '' localhost latest
```

```xml
<!-- phpunit.xml -->
<phpunit bootstrap="tests/bootstrap.php">
    <testsuites>
        <testsuite name="arcanov-security">
            <directory>tests/</directory>
        </testsuite>
    </testsuites>
</phpunit>
```

Co testować (wzór z kokos-accounts `SecurityTest.php`):
- `add_strike()` — eskalacja poziomów, cooldown, decay
- `get_active_ban()` — fingerprint + IP scope
- `unban()` — historia zachowana, dostęp przywrócony
- `is_verified()` — po handshake vs przed
- Scenariusze: bot bez JS, headless bot, user z przeglądarką
- Manualne bany: fingerprint/IP, czasowe/permanentne, endpoint/full

---

## Kosmetyka

### 13. Zakomentowane `error_log()` w całym kodzie

Kilkadziesiąt zakomentowanych `// error_log(...)` w `class-unified-protector.php`. Można je usunąć — są reliktem debugowania, nie mają wartości dokumentacyjnej. Jeśli potrzebne logowanie — zrobić przez `Arcanov_Security_Logger::log()` z `severity='info'` i warunkiem `WP_DEBUG`.

---

## Admin session security

### 14. Brak powiązania sesji admina z urządzeniem

WordPress trzyma sesję admina w cookie `wordpress_logged_in_*` bez żadnego powiązania z IP ani UA. Skradziony cookie działa z dowolnego urządzenia dopóki nie wygaśnie (domyślnie 14 dni na "zapamiętaj mnie", 2 dni bez).

W kokos-accounts zaimplementowano `device_hash = SHA256(IP + '|' + UA)` zapisywany przy logowaniu i weryfikowany przy każdym requeście — skradziony cookie z innego IP/przeglądarki natychmiast unieważnia sesję.

**Implementacja w WP:**

Hook `wp_login` — przy logowaniu zapisz device hash w transiencie powiązanym z user ID:

```php
add_action('wp_login', function($user_login, $user) {
    $device_hash = hash('sha256', $_SERVER['REMOTE_ADDR'] . '|' . $_SERVER['HTTP_USER_AGENT']);
    set_transient('arc_admin_device_' . $user->ID, $device_hash, 8 * HOUR_IN_SECONDS);
}, 10, 2);
```

Hook `admin_init` — przy każdym requeście w panelu admina weryfikuj hash:

```php
add_action('admin_init', function() {
    if (!is_user_logged_in()) return;

    $user_id     = get_current_user_id();
    $stored_hash = get_transient('arc_admin_device_' . $user_id);

    if (!$stored_hash) return; // brak transientu — pierwsze logowanie lub wygasl

    $current_hash = hash('sha256', $_SERVER['REMOTE_ADDR'] . '|' . $_SERVER['HTTP_USER_AGENT']);

    if ($stored_hash !== $current_hash) {
        // Device mismatch — wyloguj i zaloguj incydent
        Arcanov_Security_Logger::log('admin_device_mismatch', 'Admin session device mismatch', 'high', [
            'user_id'    => $user_id,
            'stored'     => substr($stored_hash, 0, 16) . '...',
            'current'    => substr($current_hash, 0, 16) . '...',
        ]);
        delete_transient('arc_admin_device_' . $user_id);
        wp_logout();
        wp_redirect(wp_login_url() . '?device_mismatch=1');
        exit;
    }
});
```

**Uwagi:**
- Transients w `wp_options` są wolniejsze niż Redis — rozważyć własną tabelę lub Object Cache (Redis/Memcached)
- Zmiana sieci (VPN, hotspot) wyloguje admina — to świadomy trade-off
- Można ograniczyć tylko do użytkowników z rolą `administrator` / `editor`
- WP nie ma odpowiednika `SecurityLogger` po stronie DB — zdarzenie można logować do istniejącej tabeli `arcanov_security_log`

---

## Priorytety

| # | Priorytet | Co |
|---|---|---|
| 3 | 🔴 Krytyczny | Eskalacja banu — boty nie dostają wyższych poziomów |
| 5, 6 | 🔴 Krytyczny | Bany po fingerprincie `full` nie blokują GET; bany IP nie sprawdzane |
| 14 | 🔴 Krytyczny | Brak powiązania sesji admina z urządzeniem — skradziony cookie działa wszędzie |
| 1, 2 | 🟠 Wysoki | Debug logi w produkcji — zaśmiecają PHP error log |
| 4 | 🟠 Wysoki | Unban usuwa historię — zastąpić `unbanned_at` |
| 8, 9 | 🟡 Średni | Podział handshake/verify + dynamiczny challenge |
| 10 | 🟡 Średni | `last_verified_at` — weryfikacja po stronie serwera |
| 11 | 🟡 Średni | Transients → dedykowana tabela sesji |
| 12 | 🟡 Średni | Testy automatyczne |
| 7 | 🟢 Niski | Double increment — sprawdzić czy jest UNIQUE index |
| 13 | 🟢 Niski | Zakomentowane error_logi do usunięcia |