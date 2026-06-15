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

## Sesje — device binding (admin + user)

### 14. Brak powiązania sesji z urządzeniem (dotyczy obu ról)

WordPress trzyma sesję w cookie `wordpress_logged_in_*` bez żadnego powiązania z IP ani UA. Skradziony cookie działa z dowolnego urządzenia dopóki nie wygaśnie. Dotyczy zarówno adminów jak i zwykłych userów.

W kokos-accounts zaimplementowano jedną tabelę `user_sessions` dla obu ról z `device_hash = SHA256(IP + '|' + UA)` per sesja. Każde urządzenie ma swój własny rekord — multi-device działa naturalnie. Przeniesienie cookie na inne urządzenie → mismatch → sesja usunięta, incydent zalogowany jako `high` severity.

**Nowa tabela `arcanov_user_sessions`:**
```sql
CREATE TABLE arcanov_user_sessions (
    id             BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id        BIGINT UNSIGNED NOT NULL,
    role           ENUM('user', 'admin') NOT NULL,
    session_token  VARCHAR(64) NOT NULL UNIQUE,
    device_hash    VARCHAR(64) NOT NULL,
    ip             VARCHAR(45) NOT NULL,
    user_agent     VARCHAR(512),
    last_active_at DATETIME NOT NULL,
    expires_at     DATETIME NOT NULL,
    created_at     DATETIME NOT NULL,
    INDEX (session_token),
    INDEX (user_id, role),
    INDEX (expires_at)
);
```

**Hook `wp_login`** — jeden hook dla obu ról, tworzy rekord sesji:
```php
add_action('wp_login', function($user_login, $user) {
    $token       = bin2hex(random_bytes(32));
    $device_hash = hash('sha256', $_SERVER['REMOTE_ADDR'] . '|' . $_SERVER['HTTP_USER_AGENT']);
    $role        = user_can($user, 'administrator') ? 'admin' : 'user';
    $expires_at  = date('Y-m-d H:i:s', time() + 8 * HOUR_IN_SECONDS);

    setcookie('arc_session', $token, [
        'expires'  => time() + 8 * HOUR_IN_SECONDS,
        'path'     => '/',
        'secure'   => is_ssl(),
        'httponly' => true,
        'samesite' => 'Lax',
    ]);

    global $wpdb;
    $wpdb->insert($wpdb->prefix . 'arcanov_user_sessions', [
        'user_id'        => $user->ID,
        'role'           => $role,
        'session_token'  => $token,
        'device_hash'    => $device_hash,
        'ip'             => $_SERVER['REMOTE_ADDR'],
        'user_agent'     => substr($_SERVER['HTTP_USER_AGENT'] ?? '', 0, 512),
        'last_active_at' => current_time('mysql'),
        'expires_at'     => $expires_at,
        'created_at'     => current_time('mysql'),
    ]);
}, 10, 2);
```

**Hook `init`** — jeden hook dla obu ról, weryfikuje device hash:
```php
add_action('init', function() {
    if (!is_user_logged_in()) return;

    $token = $_COOKIE['arc_session'] ?? null;
    if (!$token) return;

    global $wpdb;
    $session = $wpdb->get_row($wpdb->prepare(
        "SELECT * FROM {$wpdb->prefix}arcanov_user_sessions
         WHERE session_token = %s AND expires_at > %s LIMIT 1",
        $token, current_time('mysql')
    ));

    if (!$session) {
        wp_logout();
        return;
    }

    $current_hash = hash('sha256', $_SERVER['REMOTE_ADDR'] . '|' . $_SERVER['HTTP_USER_AGENT']);
    if ($session->device_hash !== $current_hash) {
        $wpdb->delete($wpdb->prefix . 'arcanov_user_sessions', ['session_token' => $token]);
        Arcanov_Security_Logger::log('session_device_mismatch', 'Session device mismatch', 'high', [
            'user_id'    => $session->user_id,
            'role'       => $session->role,
            'stored_ip'  => $session->ip,
            'current_ip' => $_SERVER['REMOTE_ADDR'],
        ]);
        wp_logout();
        wp_redirect(wp_login_url() . '?session_stolen=1');
        exit;
    }

    $wpdb->update(
        $wpdb->prefix . 'arcanov_user_sessions',
        ['last_active_at' => current_time('mysql')],
        ['session_token' => $token]
    );
});
```

**Hook `wp_logout`** — usuwa rekord sesji:
```php
add_action('wp_logout', function() {
    $token = $_COOKIE['arc_session'] ?? null;
    if (!$token) return;
    global $wpdb;
    $wpdb->delete($wpdb->prefix . 'arcanov_user_sessions', ['session_token' => $token]);
});
```

**Cleanup WP-Cron** (raz dziennie):
```php
add_action('arcanov_cleanup_sessions', function() {
    global $wpdb;
    $wpdb->query("DELETE FROM {$wpdb->prefix}arcanov_user_sessions WHERE expires_at < NOW()");
});
```

**Uwagi:**
- Multi-device: każde logowanie = nowy rekord, wiele równoległych sesji per user
- Zmiana sieci (VPN, hotspot) wyloguje — świadomy trade-off
- Wygaśnięcie `_ks_session` (handshake) obsługiwane przez JS automatycznie — nie wymaga retry flow
- Można rozszerzyć o widok "aktywne sesje" w profilu

---

## Form interception — `interceptForms()` (z kokos-accounts)

### 15. Wzorzec do przeniesienia: delegacja submit na `document`

W kokos-accounts `security.js` przechwytuje submit formularzy aby wywołać handshake/verify przed wysłaniem (`last_verified_at`). Pierwsza implementacja (`querySelectorAll('form').forEach(addEventListener)`) miała dwa realne bugi, oba naprawione w jednej zmianie:

**Bug A — formularze z własną logiką submit (modale potwierdzenia).**
Jeśli formularz ma własny JS który robi `e.preventDefault()` + pokazuje modal preview, a `interceptForms()` też ma listener na tym samym formularzu — **oba** listenery odpalają się na evencie `submit`. Jeśli nasz listener wykonał się jako pierwszy (bo `security.js` ładuje się wcześniej), robi `form.submit()` (natywny submit, omija wszystkie inne JS listenery) **zanim** modal się nawet pokazał. Efekt: transakcja wykonuje się niezależnie czy user kliknął "Potwierdź" czy "Anuluj" w modalu — modal jest tylko kosmetyką.

**Bug B — formularze wstrzykiwane do DOM po inicjalizacji.**
`querySelectorAll('form')` w momencie `initialize()`/`window.load` nie złapie formularzy dodanych do DOM później (modale otwierane na klik, AJAX-loaded sekcje, shortcode'y renderowane async). Taki formularz nie ma naszego listenera → nigdy nie robi `doVerify()` → `SecurityHandshake` (po stronie serwera) odmawia `handshake_required`/`verify_required`.

**Rozwiązanie — jeden listener, delegacja, `composedPath`:**

```js
document.addEventListener('submit', async (e) => {
    // composedPath()[0] zamiast e.target — dziala rowniez dla formularzy
    // w open shadow root (e.target bylby retargetowany na host element)
    const form = e.composedPath()[0];
    if (!(form instanceof HTMLFormElement)) return;

    // Inny handler juz przejal ten submit (np. modal potwierdzenia) —
    // nie robimy form.submit() za niego
    if (e.defaultPrevented) return;

    e.preventDefault();

    if (!hasActiveSession()) {
        await doHandshake();
    }

    const verified = await doVerify();
    if (verified) {
        form.submit();
    } else {
        if (!hasActiveSession()) await doHandshake();
        if (await doVerify()) form.submit();
    }
});
```

Dlaczego to działa bez `MutationObserver`:
- `document` istnieje od początku do końca życia strony — jeden listener raz, na zawsze, zero rejestrowania/czyszczenia
- Event `submit` **bąbelkuje** do `document` z każdego formularza, niezależnie kiedy powstał (Bug B rozwiązany)
- Bubble idzie `form → ... → document` — handlery na samym `<form>` (modale) wykonują się **przed** naszym, więc `e.defaultPrevented` jest już ustawione gdy nasz listener się odpala (Bug A rozwiązany, bez potrzeby atrybutów typu `data-skip`)
- `closed` shadow root jest poza zasięgiem z definicji — świadoma izolacja tego komponentu, nie nasza sprawa

**Dodatkowo — odświeżanie `last_verified_at` przy page load:**

Formularze z własną logiką submit (Bug A) nie wywołują `doVerify()` przy submicie. Żeby `last_verified_at` było świeże, `initialize()` przy każdym ładowaniu strony z `meta[name="ks-challenge-url"]` (chroniona strona) robi handshake (jeśli potrzeba) + `doVerify()` w tle. Edge case: karta otwarta >1h bez przeładowania, potem klik na formularz z własną logiką → `verify_required`. Serwer (`denyAccess`) dla zalogowanego usera robi `redirect()->back()` z komunikatem "odśwież" — nie traktuje tego jako wylogowanie.

**Dla WP**: ten wzorzec jest szczególnie istotny — formularze membership/login bywają renderowane przez shortcode, modal-on-click, lub AJAX (np. po `wp_login_form` w popupie). Delegacja na `document` obejmuje je automatycznie, bez konieczności pamiętania o rejestracji per-formularz przy każdym nowym miejscu w kodzie.

---

## reCAPTCHA v3 — fail-closed approach

### 16. reCAPTCHA jako obowiązkowa warstwa weryfikacji (z kokos-accounts)

W kokos-accounts reCAPTCHA v3 jest zaimplementowane z **fail-closed approach**: jeśli `RECAPTCHA_ENABLED=true`, token jest **wymagany**. Brak tokenu = blokada.

**Dlaczego fail-closed:**
- Użytkownicy bez JS to boty które nie mogą wykonać fingerprintu ani puzzle
- Użytkownicy z blokerami Google mogą być abuse users próbującymi ominąć detekcję
- reCAPTCHA v3 to jedna z najlepszych metod wykrywania zaawansowanych botów
- Prawdziwi użytkownicy rzadko blokują Google (Gmail, Maps, Search powszechnie używane)
- System e-commerce wymaga JS do zakupów — użytkownik bez JS i tak nic nie kupi

**Implementacja w kokos-accounts:**

```php
// SecurityService.php - handleVerify()
$recaptchaScore = null;
if (config('security.recaptcha_enabled', false)) {
    if (!$recaptchaToken) {
        // BRAK TOKENU = BLOKADA
        SecurityLogger::log(SecurityEvents::HANDSHAKE_FAILED_CAPTCHA, 'Verify: brak tokenu reCAPTCHA', 'medium', [], $clientIp, $fingerprintHash);
        return ['error' => 'recaptcha_required'];
    }

    $recaptchaScore = $this->verifyRecaptcha($recaptchaToken);
    $threshold      = config('security.recaptcha_threshold', 0.5);
    if ($recaptchaScore < $threshold) {
        SecurityLogger::log(SecurityEvents::HANDSHAKE_FAILED_CAPTCHA, "Verify: reCAPTCHA score za niski: $recaptchaScore", 'medium', ['recaptcha_score' => $recaptchaScore], $clientIp, $fingerprintHash);
        return ['error' => 'captcha_failed', 'recaptcha_score' => $recaptchaScore];
    }
}
```

**Frontend (security.js):**

```js
// Przed każdym verify pobiera token z Google
async function getRecaptchaToken() {
    const siteKey = document.querySelector('meta[name="recaptcha-site-key"]')?.content;
    if (!siteKey || !window.grecaptcha) {
        return null;
    }

    try {
        await new Promise((resolve) => {
            if (window.grecaptcha.ready) {
                window.grecaptcha.ready(resolve);
            } else {
                resolve();
            }
        });

        return await window.grecaptcha.execute(siteKey, { action: 'verify' });
    } catch (error) {
        console.error('Kokos Security: reCAPTCHA error', error);
        return null;
    }
}

async function doVerify() {
    // ... puzzle, challenge ...
    const recaptchaToken = await getRecaptchaToken();

    // Token wysyłany do /api/v1/security/verify
    const response = await fetch('/api/v1/security/verify', {
        method: 'POST',
        body: JSON.stringify({
            // ...
            recaptcha_token: recaptchaToken,
        }),
    });
}
```

**Panel admina:**

W `/admin/clients` widoczne są dwa score:
- **Score Browser** (0-100) — z fingerprintu przeglądarki (canvas, WebGL, fonts, behavioral)
- **Score reCAPTCHA** (0.00-1.00) — z Google reCAPTCHA v3

Score zapisywany w `security_clients.recaptcha_score` (decimal 3,2 nullable).

**Dla WP:**

Obecna implementacja w `class-recaptcha-manager.php` ma **fail-open** (linia 34-48): brak tokenu = przepuszcza dalej.

```php
// OBECNE (fail-open):
if (empty($recaptcha_token)) {
    error_log("reCAPTCHA token missing - allowing request to proceed");
    return true; // Allow request to proceed
}
```

Zmienić na **fail-closed**:

```php
// PROPONOWANE (fail-closed):
if (!$recaptcha_token) {
    Arcanov_Security_Logger::log('recaptcha_token_missing', 'reCAPTCHA token missing', 'medium');
    return new WP_Error('recaptcha_required', 'Security verification failed');
}
```

**Konfiguracja:**

```php
// wp-config.php
define('ARCANOV_RECAPTCHA_ENABLED', true);
define('ARCANOV_RECAPTCHA_SITE_KEY', '6Lxxx...');
define('ARCANOV_RECAPTCHA_SECRET_KEY', '6Lxxx...');
define('ARCANOV_RECAPTCHA_THRESHOLD', 0.5);
```

**Uwagi:**
- reCAPTCHA v3 działa na localhost jeśli dodasz `localhost` lub `127.0.0.1` do listy dozwolonych domen w [Google reCAPTCHA Console](https://www.google.com/recaptcha/admin)
- Token invisible (user nic nie widzi), pobierany automatycznie przed każdym verify
- Score 0.0-1.0 gdzie 0.9+ = bardzo prawdopodobnie człowiek, 0.0-0.5 = prawdopodobnie bot

---

## Priorytety

| # | Priorytet | Co |
|---|---|---|
| 3 | 🔴 Krytyczny | Eskalacja banu — boty nie dostają wyższych poziomów |
| 5, 6 | 🔴 Krytyczny | Bany po fingerprincie `full` nie blokują GET; bany IP nie sprawdzane |
| 14 | 🔴 Krytyczny | Brak powiązania sesji z urządzeniem (admin + user) — jeden mechanizm `arcanov_user_sessions` |
| 16 | 🔴 Krytyczny | reCAPTCHA fail-open → fail-closed (wymagaj tokenu gdy enabled) |
| 15 | 🟠 Wysoki | `interceptForms()` — delegacja submit na `document`, naprawia modal-bypass i async-wstrzykiwane formularze |
| 1, 2 | 🟠 Wysoki | Debug logi w produkcji — zaśmiecają PHP error log |
| 4 | 🟠 Wysoki | Unban usuwa historię — zastąpić `unbanned_at` |
| 8, 9 | 🟡 Średni | Podział handshake/verify + dynamiczny challenge |
| 10 | 🟡 Średni | `last_verified_at` — weryfikacja po stronie serwera |
| 11 | 🟡 Średni | Transients → dedykowana tabela sesji |
| 12 | 🟡 Średni | Testy automatyczne |
| 7 | 🟢 Niski | Double increment — sprawdzić czy jest UNIQUE index |
| 13 | 🟢 Niski | Zakomentowane error_logi do usunięcia |