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

- `POST /arcanov-security/v1/handshake` — lekki, tylko fingerprint, ustala `verified/unverified`, ustawia cookie sesji. **Nie blokuje requestu** nawet po przekroczeniu rate limitu — ban ląduje w DB ale odpowiedź zawsze wraca. Wydajny sam z siebie: bot bez danych JS dostaje score=0 → cichy success bez session_token, kilka linii PHP.
- `GET /arcanov-security/v1/challenge` — pobiera puzzle + honeypot. Wymaga aktywnej sesji (`arc_bid` cookie z handshake) — bez handshake natychmiastowy 403, żadna logika nie jest uruchamiana.
- `POST /arcanov-security/v1/verify` — pełne security (puzzle, honeypot, behavioral, score, reCAPTCHA), wołany przez JS przed każdym submitem. Wymaga aktywnej sesji. **Tu nakładany jest ban** — przekroczenie rate limitu → `add_strike()` → ladder ban (unverified cap=3, verified cap=7). Curl bez sesji nie dobije do tej logiki.

**Rate limit — dwa tiery (wzór z kokos-accounts):**
- Unverified (nowy/nieznany klient): niższy limit, cap ban poziom 3
- Verified (klient znany z poprzedniej sesji): wyższy limit, pełny ladder do poziomu 7
- Tier wyznaczany przez `hasValidSession(fingerprint_hash)` przed sprawdzeniem licznika
- `/handshake` i `/verify` mają osobne liczniki Redis — nie sumują się

Efekt: wejście na stronę rejestruje visitora (verified/not), pełna weryfikacja i potencjalny ban tylko przy akcji (submit formularza).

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

## Endpoint Access Control — mrożenie dostępu i whitelist webhooków

### 17. Mrożenie endpointów — przepisać pod nową architekturę (powiązane z punktem 8)

Plugin **już ma** mechanizm mrożenia endpointów w `run_unified_security()` — blokuje POST/API dopóki klient nie przejdzie weryfikacji. Problem w tym że weryfikacja to stary model: jeden endpoint `secure-handshake` robi wszystko naraz (fingerprint + puzzle + honeypot), a sesja trzymana w transients.

Po przepisaniu na podział handshake/verify (punkt 8) i dedykowaną tabelę sesji (punkt 11), `run_unified_security()` musi zostać zaktualizowany żeby sprawdzał nowe struktury (`_ks_session` / `arc_bid`, `last_verified_at`) zamiast starych transients.

**Docelowy flow `run_unified_security()` po przepisaniu:**

```
Request → run_unified_security()
  1. Sprawdź ban (IP, php_fingerprint) — 403 jeśli aktywny
  2. Sprawdź czy endpoint jest na whitelist (punkt 18) — przepuść bez security
  3. GET — zawsze przepuść, JS zrobi handshake po załadowaniu
  4. POST/API: sprawdź _ks_session (arc_bid cookie) — brak → 403 handshake_required
  5. Sprawdź verified — false → 403 handshake_required
  6. Sprawdź last_verified_at TTL — wygasł → 403 verify_required
  7. Rate limit per fingerprint — przekroczony → 429 rate_limited + addStrike()
  8. Przepuść
```

Zmiana jest ewolucyjna — nie budujemy od nowa, tylko podmieniamy co jest sprawdzane (transients → tabela sesji) i dodajemy kroki 6-7 których teraz brakuje. REST API wymaga osobnego hooka (`rest_pre_dispatch`) bo `init` nie zawsze go łapie.

---

### 18. Endpoint Whitelist — webhooks i zewnętrzne API poza security flow

Niektóre endpointy **muszą być poza security flow** — webhooks (Stripe, WooCommerce, zewnętrzne integracje) przychodzą z serwerów bez przeglądarki, bez JS, bez `_ks_session`. Rate limit per IP je zabije przy dużym ruchu (np. 200 płatności naraz = 200 requestów z jednego IP Stripe).

**Zasada:** webhook ma własną weryfikację (HMAC, shared secret, podpis) — to wystarczy. Security flow (handshake, fingerprint, rate limit) jest dla przeglądarek użytkowników, nie dla server-to-server.

**Konfiguracja w panelu admina (nowy panel "Endpoint Guard"):**

```
┌─────────────────────────────────────────────────────────────┐
│ Endpoint Guard                                              │
├─────────────────────────────────────────────────────────────┤
│ Tryb domyślny: [● Blokuj bez handshake] [○ Przepuść]      │
│                                                             │
│ Whitelistowane endpointy (poza security flow):              │
│ ┌──────────────────────────────┬────────┬────────────────┐  │
│ │ Pattern URI                  │ Method │ Powód          │  │
│ ├──────────────────────────────┼────────┼────────────────┤  │
│ │ /wp-json/wc/v3/webhooks/*   │ POST   │ WooCommerce    │  │
│ │ /?wc-api=*                  │ POST   │ WooC payment   │  │
│ │ /wp-json/stripe/webhook     │ POST   │ Stripe         │  │
│ │ /wp-cron.php                │ GET    │ WP-Cron        │  │
│ └──────────────────────────────┴────────┴────────────────┘  │
│                                                             │
│ [+ Dodaj endpoint]                                         │
│                                                             │
│ Predefiniowane (jednym kliknięciem):                       │
│ [WooCommerce webhooks] [Stripe] [PayU] [Przelewy24]       │
│ [WP-Cron] [WP-CLI] [XML-RPC (wyłącz)]                    │
└─────────────────────────────────────────────────────────────┘
```

**Implementacja `Arcanov_Endpoint_Guard`:**

```php
class Arcanov_Endpoint_Guard {

    /**
     * Sprawdza czy URI jest na whitelist — poza security flow.
     * Pattern obsługuje wildcard (*): /wp-json/wc/* matchuje /wp-json/wc/v3/anything
     */
    public static function is_whitelisted(string $uri, string $method): bool {
        $whitelist = get_option('arcanov_endpoint_whitelist', self::get_defaults());

        foreach ($whitelist as $entry) {
            if ($entry['method'] !== '*' && strtoupper($method) !== strtoupper($entry['method'])) {
                continue;
            }
            $pattern = '#^' . str_replace('*', '.*', preg_quote($entry['uri'], '#')) . '$#';
            if (preg_match($pattern, parse_url($uri, PHP_URL_PATH))) {
                return true;
            }
        }

        return false;
    }

    /**
     * Domyślna whitelist — endpointy które zawsze powinny być poza security flow.
     * Admin może je usunąć lub dodać własne.
     */
    public static function get_defaults(): array {
        return [
            ['uri' => '/wp-cron.php',              'method' => 'GET',  'reason' => 'WP-Cron'],
            ['uri' => '/wp-login.php',              'method' => '*',    'reason' => 'WP Login (własna ochrona)'],
            ['uri' => '/arcanov-security/v1/*',     'method' => '*',    'reason' => 'Security endpointy pluginu'],
        ];
    }
}
```

**Predefiniowane presety (do dodania w panelu):**

| Preset | URI pattern | Method | Kiedy używać |
|---|---|---|---|
| WooCommerce webhooks | `/wp-json/wc/v3/webhooks/*` | POST | Przy WooCommerce |
| WooCommerce payment | `/?wc-api=*` | POST | Przy WooCommerce |
| Stripe webhook | `/wp-json/stripe/webhook` | POST | Przy Stripe |
| PayU webhook | `/wp-json/payu/webhook` | POST | Przy PayU |
| Przelewy24 | `/wp-json/przelewy24/*` | POST | Przy Przelewy24 |
| XML-RPC (wyłącz) | `/xmlrpc.php` | `*` | Zawsze — XML-RPC to wektor ataku |
| WP-Cron | `/wp-cron.php` | GET | Domyślnie włączony |
| REST API publiczne | `/wp-json/wp/v2/posts*` | GET | Jeśli blog jest publiczny |

**Uwagi:**

- Whitelist dotyczy tylko security flow (handshake/verify/rate limit). Ban check (IP, php_fingerprint) nadal działa dla whitelistowanych endpointów — `/wp-cron.php` może być whitelistowany ale zbanowane IP nadal dostaje 403.
- `/wp-login.php` powinien być na whitelist bo WP obsługuje go przed `init` — próba ochrony przez plugin może powodować pętle redirectów.
- `xmlrpc.php` warto dodać do whitelist z `method=*` i od razu zwracać 403 — skuteczniejsze wyłączenie niż przez `remove_action('xmlrpc_methods', ...)`.
- Zapis opcji: `arcanov_endpoint_whitelist` w `wp_options` jako JSON — prosta serializacja, nie wymaga osobnej tabeli.

---

### 19. Klient z niskim score (score < SECURITY_MIN_SCORE) = PHP fingerprint, nie JS

Wzorując się na zmianach w kokos-accounts (`handleHandshake()`): jeśli klient wysyła fingerprint z score poniżej progu, **nie tworzymy JS rekordu** i **nie dajemy session_token**.

**Docelowe zachowanie:**

```
POST /arcanov-security/v1/handshake
  → calculateScore(fingerprint)
  → score < SECURITY_MIN_SCORE?
      TAK:
        → trackRequest(IP, UA)  ← rejestruj jako PHP fingerprint
        → addStrike() jeśli rate limit przekroczony
        → tryb domyślny: zwróć {"success": true} bez session_token  ← bot nie wie
        → tryb strict (ARCANOV_STRICT_MODE=true): zwróć 403
        → STOP — brak JS rekordu, brak session_token
      NIE:
        → upsertClient(fingerprint_type='js', verified=true, session_token=...)
        → zwróć {"success": true, "session_token": "...", ...}
```

**Tryb strict** (`ARCANOV_STRICT_MODE`):
- `false` (domyślnie) — cichy sukces bez tokenu. Bot dostaje 200 bez tokenu i nie wie że go wykryliśmy. Dalsze requesty do endpointów dostaną 403 `handshake_required` bo brak tokenu.
- `true` — jawny 403. Przydatne gdy chcemy aktywnie blokować i logować próby.

**Ważne:** `WP_DEBUG=false` na produkcji. Przy `true` nieobsłużone wyjątki mogą ujawnić strukturę pluginu w odpowiedzi HTTP.

**Implementacja:**

```php
// class-unified-protector.php lub nowy class-handshake.php
public function handle_handshake(array $data, string $ip, string $ua): array {
    $fingerprint = $data['fingerprint'] ?? [];
    $score       = $this->calculate_score($fingerprint);
    $min_score   = (int) get_option('arcanov_min_score', 60);

    if ($score < $min_score) {
        // Rejestruj jako PHP fingerprint — zlicza requesty, wchodzi w rate limit
        Arcanov_Security_Client::track_request($ip, $ua);

        Arcanov_Security_Logger::log(
            'handshake_failed_score',
            "Score za niski: $score < $min_score",
            'medium',
            ['score' => $score],
            $ip
        );

        if (get_option('arcanov_strict_mode', false)) {
            wp_send_json(['error' => '403 Forbidden'], 403);
            exit;
        }

        // Cichy sukces — bot nie wie że został wykryty
        return ['success' => true];
    }

    // Score OK — twórz JS rekord, daj session_token
    return $this->upsert_client($ip, $ua, $fingerprint, $score);
}
```

---

## Priorytety

| # | Priorytet | Co |
|---|---|---|
| 3 | 🔴 Krytyczny | Eskalacja banu — boty nie dostają wyższych poziomów |
| 5, 6 | 🔴 Krytyczny | Bany po fingerprincie `full` nie blokują GET; bany IP nie sprawdzane |
| 14 | 🔴 Krytyczny | Brak powiązania sesji z urządzeniem (admin + user) — jeden mechanizm `arcanov_user_sessions` |
| 16 | 🔴 Krytyczny | reCAPTCHA fail-open → fail-closed (wymagaj tokenu gdy enabled) |
| 17 | 🔴 Krytyczny | Mrożenie endpointów — przepisać `run_unified_security()` pod nową architekturę (powiązane z punktem 8 i 11) |
| 18 | 🔴 Krytyczny | Endpoint Whitelist — webhooks i zewnętrzne API poza security flow |
| 19 | 🔴 Krytyczny | Klient z niskim score = PHP fingerprint, nie JS — nie dawaj session_token botom |
| 15 | 🟠 Wysoki | `interceptForms()` — delegacja submit na `document`, naprawia modal-bypass i async-wstrzykiwane formularze |
| 1, 2 | 🟠 Wysoki | Debug logi w produkcji — zaśmiecają PHP error log |
| 4 | 🟠 Wysoki | Unban usuwa historię — zastąpić `unbanned_at` |
| 8, 9 | 🟡 Średni | Podział handshake/verify + dynamiczny challenge |
| 10 | 🟡 Średni | `last_verified_at` — weryfikacja po stronie serwera |
| 11 | 🟡 Średni | Transients → dedykowana tabela sesji |
| 12 | 🟡 Średni | Testy automatyczne |
| 7 | 🟢 Niski | Double increment — sprawdzić czy jest UNIQUE index |
| 13 | 🟢 Niski | Zakomentowane error_logi do usunięcia |