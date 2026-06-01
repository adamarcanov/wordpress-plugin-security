# Frontend Security Modules

Dokumentacja modułów JS odpowiedzialnych za bezpieczeństwo po stronie przeglądarki.

---

## Architektura modułów

```
csrf-core.js          — SHA-256 token generation, CSRF cache, ArcanovDebug global
recaptcha-provider.js — grecaptcha.execute() wrapper
behavioral-tracking.js — fingerprint collection, handshake
honeypot-injector.js  — dynamic honeypot field injection
security-interceptor.js — request interception, token injection
```

Kolejność ładowania jest ważna — `csrf-core.js` musi być pierwszy bo definiuje `window.ArcanovDebug` i `window.ArcanovCSRF` z których korzystają pozostałe moduły.

---

## `csrf-core.js`

Odpowiada za:
- Generowanie SHA-256 CSRF tokenu z challenge + timestamp
- Cache tokenu w pamięci (`CACHED_CSRF`)
- Globalne `window.ArcanovCSRF` API
- Globalny `window.ArcanovDebug` logger (dostępny dla wszystkich modułów)

### `window.ArcanovCSRF` API

```javascript
ArcanovCSRF.getToken()           // → { csrf_response, csrf_timestamp } | null
ArcanovCSRF.refreshCache()       // regeneruje token z aktualnego challenge
ArcanovCSRF.updateChallenge(new) // aktualizuje challenge + odświeża cache
ArcanovCSRF.getNonce()           // → WP REST nonce (admini only)
```

### `window.ArcanovDebug` — globalny logger

Zdefiniowany w `csrf-core.js`, dostępny we wszystkich modułach. Loguje tylko gdy `WP_DEBUG` jest włączony (via `arcanovConfig.debug` z PHP).

```javascript
ArcanovDebug.log(...)   // tylko gdy WP_DEBUG = true
ArcanovDebug.warn(...)  // tylko gdy WP_DEBUG = true
ArcanovDebug.error(...) // zawsze — błędy powinny być zawsze widoczne
```

**Dlaczego w `csrf-core.js`:** Ten moduł ładuje się pierwszy i ma najszerszy zasięg. Definiując `ArcanovDebug` tutaj, wszystkie późniejsze moduły mogą go używać bez własnych implementacji.

---

## `recaptcha-provider.js`

Wrapper na `grecaptcha.execute()` z obsługą race condition (Google script może nie być jeszcze załadowany).

### `window.ArcanovRecaptcha` API

```javascript
ArcanovRecaptcha.getToken() // → Promise<string | null>
// zwraca null gdy: reCAPTCHA wyłączona, grecaptcha niedostępne, błąd wykonania
```

Token jest generowany per-request — reCAPTCHA v3 wymaga świeżego tokenu dla każdej weryfikacji.

---

## `behavioral-tracking.js`

Zbiera fingerprint przeglądarki i wykonuje handshake z serwerem.

**Co zbiera:**
- Canvas hash, WebGL vendor/renderer, Audio fingerprint
- Screen, fonts, UA, language, platform, timezone
- `browserName`, `browserVersion` (parsowane przez `detectBrowser()`)
- Hardware: `hardwareConcurrency`, `deviceMemory`, `maxTouchPoints`

**Flow:**
1. Zbiera komponenty fingerprinta
2. Generuje SHA-256 hash komponentów
3. Wysyła POST na `/wp-json/arcanov-security/v1/secure-handshake`
4. Odbiera `csrf_token` → wywołuje `ArcanovCSRF.updateChallenge()`
5. Od tego momentu `security-interceptor.js` ma aktywny token

**Ważne:** Komponenty fingerprinta są używane tylko do generowania hasha. Po handshake serwer przechowuje tylko lean data (`user_agent`, `browser_name`, `browser_version`, `url_stats`, `badges`) — nie same komponenty.

---

## `honeypot-injector.js`

Dynamicznie wstrzykuje ukryte pola z losowymi nazwami do każdego formularza na stronie. Boty które wypełniają wszystkie pola zostaną zablokowane przez backend.

Pola mają losowe nazwy per-session i są niewidoczne dla użytkownika (CSS `display: none`). Prawdziwy użytkownik ich nie widzi i nie wypełnia — bot zazwyczaj wypełnia wszystko.

---

## `security-interceptor.js`

Główny moduł interceptujący. Przechwytuje **każdy non-GET request na stronie** niezależnie od źródła (Twój kod, WooCommerce, pluginy, frameworki).

### Jak działa przechwytywanie

**Monkey patching** — nadpisuje globalne funkcje przeglądarki przed ich pierwszym wywołaniem:

```javascript
const originalFetch = window.fetch;
window.fetch = async function(url, options) {
    // przechwytujemy i modyfikujemy
    return originalFetch.call(this, url, options); // delegujemy do oryginału
};
```

To samo dla `XMLHttpRequest.prototype.send` i `HTMLFormElement.prototype.submit`.

### 4 kanały — wszystkie pokryte

| Kanał | CSRF | reCAPTCHA | Mechanizm |
|---|---|---|---|
| **Fetch API** | headers + body | body | async, `addTokensToBody()` |
| **XHR** | headers + body | body | async `.then()` przed `send()` |
| **Form submit (klik)** | hidden inputs | hidden input | `preventDefault` → async → `requestSubmit(submitter)` |
| **`form.submit()` programowy** | hidden inputs | hidden input | async `.then()` |

### Wykrywanie typu body w `addTokensToBody()`

```javascript
// JSON (zaczyna się od { lub [)
body.startsWith('{') || body.startsWith('[')
→ JSON.parse → dodaj pola → JSON.stringify

// URL-encoded string (jQuery $.ajax default — zawiera = ale nie jest JSON)
body.includes('=') && !body.startsWith('{') && !body.startsWith('[')
→ URLSearchParams → append → toString()

// FormData → append bezpośrednio
// URLSearchParams → append bezpośrednio
```

### Same-origin check

Interceptor modyfikuje tylko requesty do zaufanych domen. Zewnętrzne requesty (Google reCAPTCHA API, Stripe, CDN) są przepuszczane bez zmian.

```javascript
const trustedOrigins = window.arcanovConfig?.trustedOrigins ?? [window.location.origin];
const isTrusted = requestUrl.startsWith('/') || trustedOrigins.some(o => requestUrl.startsWith(o));
if (!isTrusted) return originalFetch.call(this, url, options);
```

`trustedOrigins` jest budowane automatycznie przez PHP — patrz sekcja `arcanovConfig`.

### `requestSubmit(submitter)` vs `form.submit()`

**Problem:** `form.submit()` wywołane programowo **nie dołącza wartości przycisku submit** do POST body. WordPress i WooCommerce używają nazw przycisków do identyfikacji akcji:

```php
// WordPress settings
if (isset($_POST['arcanov_security_save_settings'])) { ... }

// WooCommerce cart
if (isset($_POST['update_cart'])) { ... }
```

Bez wartości przycisku w POST body te warunki są `false` — akcja jest ignorowana. Formularz wygląda jakby się submitował (redirect następuje) ale nic się nie zapisuje.

**Fix:** `requestSubmit(event.submitter)` wysyła formularz z kontekstem klikniętego przycisku — jego `name` i `value` trafiają do POST normalnie.

### Flow formularza krok po kroku

```
1. Użytkownik klika "Save Settings"
   → browser triggeruje submit event
   → nasz handler łapie event

2. event.preventDefault() — blokujemy natywny submit

3. addCSRFToForm(form) — dodajemy hidden inputs: csrf_response, csrf_timestamp
   await addRecaptchaToForm(form) — generujemy token i dodajemy: recaptcha_token

4. form.dataset.arcanovReady = '1'
   form.requestSubmit(event.submitter) — triggeruje NOWY submit event z kontekstem przycisku

5. Handler odpala się po raz drugi
   → form.dataset.arcanovReady === '1' → delete → return (bez preventDefault)
   → przeglądarka wysyła formularz naturalnie z tokenami i wartością przycisku
```

### Double-submit problem i rozwiązanie

`requestSubmit()` triggeruje nowy `submit` event który trafia z powrotem do naszego handlera. Bez ochrony skończyłoby się nieskończoną pętlą.

Ochrona przez flagę `dataset.arcanovReady`:
- Pierwszy submit: brak flagi → `preventDefault` → dodaj tokeny → ustaw flagę → `requestSubmit`
- Drugi submit (z `requestSubmit`): flaga istnieje → usuń flagę → `return` **bez** `preventDefault` → przeglądarka wysyła

Kluczowe: `return` **bez** `preventDefault` na drugim przejściu — przeglądarka otrzymuje submit event bez blokady i wysyła formularz.

---

## `arcanovConfig` — konfiguracja z PHP

Przekazywana przez `wp_localize_script` do `window.arcanovConfig`:

```php
wp_localize_script('arcanov-security-interceptor', 'arcanovConfig', [
    'trustedOrigins' => array_values(array_unique(array_filter([
        get_site_url(),
        is_multisite() ? network_site_url() : null
    ]))),
    'debug' => defined('WP_DEBUG') && WP_DEBUG
]);
```

| Klucz | Opis |
|---|---|
| `trustedOrigins` | Lista zaufanych domen — same-origin check w interceptorze |
| `debug` | Kontroluje `ArcanovDebug.log/warn` — włączone tylko gdy `WP_DEBUG = true` |

### Multisite

`trustedOrigins` jest budowane automatycznie z danych WordPress:

| Instalacja | `trustedOrigins` |
|---|---|
| Single site | `['https://example.com']` |
| Multisite — subsite | `['https://sklep.example.com', 'https://example.com']` |

Cross-subdomain requesty między podstroną a siecią główną automatycznie dostają tokeny — bez ręcznej konfiguracji. Requesty między dwiema różnymi podstronami są traktowane jako zewnętrzne (każda podstrona ma własny backend).

---

## Debugging

Włącz `WP_DEBUG = true` w `wp-config.php` żeby zobaczyć logi w konsoli przeglądarki:

```
Arcanov Security: CSRF Token updated abc123...
Arcanov Security: Interceptors initialized
Arcanov Security: CSRF added to form { formAction: "...", csrf_response: "..." }
Arcanov Security: reCAPTCHA token added to form 0CAfcWeA5nNA3OSbp...
Arcanov Security: Tokens added to URL-encoded body { csrf_response: "...", recaptcha_token: "..." }
Arcanov Security: resubmitting via requestSubmit save_settings
```

Błędy (`ArcanovDebug.error`) są zawsze widoczne niezależnie od `WP_DEBUG`.