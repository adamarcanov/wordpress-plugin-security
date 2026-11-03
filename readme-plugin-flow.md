to add: init weight of 'Security Plugin Tables' without data is 0.76 MB

# Arcanov Security - Flow & Protection Layers

## 🚀 Initial Flow (Page Load)

### 1. WordPress Loads Scripts
```javascript
window.arcanovCSRF = {
    challenge: null, // No challenge yet
}
```

### 2. JavaScript Fingerprinting
- Generate device fingerprint (Canvas, WebGL, Fonts, Screen, etc.)
- POST to `/wp-json/arcanov-security/v1/secure-handshake`
- Server responds with CSRF challenge token

#### **Fingerprint Database Flow & Post-Handshake Cleanup**

**Initial PHP Fingerprint (Page Load):**
```
1. GET request arrives → count_all_requests() runs
2. get_client_id() generates PHP-only hash (IP + UA + cookie if exists)
3. PHP hash NOT stored in fingerprints table (auto_store = false)
4. update_fingerprint_counter() creates lightweight record (is_verified: 0, created_via: lightweight_counter)
5. PHP hash saved to transient: arc_php_{md5(ip+ua)} → TTL 10 minutes
```

**JavaScript Fingerprint Processing (Handshake):**
```
1. Handshake reads arc_php_ transient BEFORE get_client_id() reads JS body → captures PHP hash
2. JS generates rich fingerprint → store() called → INSERT/UPDATE record (is_verified: 1)
3. post_handshake_cleanup(php_hash, js_hash) called
4. If php_hash ≠ js_hash: DELETE WHERE fingerprint_hash = php_hash AND is_verified = 0
5. Transient arc_php_ deleted
6. RESULT: Only verified JS record remains
```

**Post-Handshake Cleanup Logic:**
```php
// php_hash = hash captured from transient before JS overrides client_id
// js_hash  = newly generated JS fingerprint hash
public static function post_handshake_cleanup($php_hash, $js_hash) {
    if ($php_hash === $js_hash) return false; // returning client, nothing to clean

    $wpdb->delete(fingerprints_table, [
        'fingerprint_hash' => $php_hash,
        'is_verified'      => 0
    ]);
}
```

**Orphaned Record Prevention:**
- **Problem:** PHP lightweight record created on every GET before JS handshake runs
- **Solution:** PHP hash captured in transient during GET, used for exact deletion after handshake
- **Precision:** Direct `fingerprint_hash` match - no IP guessing, no cookie dependency
- **Works in incognito:** Transient key is `md5(ip+ua)` - no cookie required
- **Result:** One device = One verified fingerprint record (zero orphans for real users)

**Browser Detection Logic:**
- **Real Browser:** lightweight PHP record → JS handshake → exact cleanup → Clean database ✅
- **Headless/Bot:** lightweight PHP record only → No handshake → record remains (intended) ✅
- **Returning verified client:** php_hash === js_hash → skip cleanup, update existing record ✅
- **Incognito:** works identically - transient key based on IP+UA, not cookie ✅

**Expected Database State:**
```
✅ Single verified record per legitimate device
❌ No orphaned PHP fingerprints for real users
✅ Unverified lightweight records remain for bots/scrapers (proper filtering)
✅ Clean fingerprint→client mapping
✅ Automatic cleanup across normal/incognito/multiple sessions
```

### 3. CSRF Challenge Setup
```javascript
// Handshake response contains CSRF challenge
window.arcanovCSRF.challenge = "abc123..."

// csrf-core.js generates and caches token
ArcanovCSRF.refreshCache()
// Result: { csrf_response: "sha256hash", csrf_timestamp: 1746700000000 }
```

**JS Modules (frontend):**
- **`csrf-core.js`** — `window.ArcanovCSRF` — SHA-256 token generation, cache, challenge updates
- **`recaptcha-provider.js`** — `window.ArcanovRecaptcha` — `grecaptcha.execute()` wrapper, returns null if unavailable
- **`security-interceptor.js`** — intercepts all non-GET requests, attaches CSRF + reCAPTCHA tokens

**CSRF Flow:**
- **Challenge TTL:** Configurable in Admin Settings (default: 900s = 15 min)
- **Storage:** Token cached in memory (`csrf-core.js`)
- **Auto-Regeneration:** Backend regenerates expired tokens for verified clients
- **reCAPTCHA token:** Non-blocking — request proceeds even if `grecaptcha` unavailable

---

### Frontend Request Interception (`security-interceptor.js`)

`security-interceptor.js` overrides `window.fetch` and `XMLHttpRequest.prototype.send` to intercept every non-GET request on the page — regardless of who made it (your code, WooCommerce, plugins, frameworks).

**4 request channels — all covered:**

| Channel | CSRF | reCAPTCHA | Notes |
|---|---|---|---|
| **Fetch API** | headers + JSON body | JSON body | Async, full coverage |
| **XHR** | headers + body | body | URL-encoded + JSON + FormData |
| **Form submit (click)** | hidden inputs | hidden input | Async via `preventDefault` → `requestSubmit(submitter)` |
| **`form.submit()` programmatic** | hidden inputs | hidden input | Async via `.then()` |

**Body type detection in `addTokensToBody()`:**
```javascript
// JSON body (starts with { or [)
body.startsWith('{') || body.startsWith('[')
→ JSON.parse → add fields → JSON.stringify

// URL-encoded string (jQuery $.ajax default — contains = but not JSON)
body.includes('=') && !body.startsWith('{') && !body.startsWith('[')
→ URLSearchParams → append → toString()

// FormData → append fields directly
// URLSearchParams → append fields directly
```

**`requestSubmit(submitter)` vs `form.submit()`:**
`form.submit()` does not include the clicked button's `name/value` in POST body. WordPress and WooCommerce use submit button names to identify actions (e.g. `arcanov_security_save_settings`, `update_cart`). `requestSubmit(event.submitter)` preserves the submitter context. Fallback to `form.submit()` for older browsers.

**Same-origin check:**
Interceptor only modifies requests to trusted origins — external requests (Google reCAPTCHA API, Stripe, CDNs) pass through unchanged.

```javascript
const trustedOrigins = window.arcanovConfig?.trustedOrigins ?? [window.location.origin];
const isTrusted = requestUrl.startsWith('/') || trustedOrigins.some(o => requestUrl.startsWith(o));
if (!isTrusted) return originalFetch.call(this, url, options);
```

**`arcanovConfig.trustedOrigins` — Multisite aware:**
Built automatically by PHP via `wp_localize_script` on every page load:
```php
$trusted_origins = array_unique(array_filter([
    get_site_url(),                            // current subsite URL
    is_multisite() ? network_site_url() : null // network root (multisite only)
]));
```

| Setup | `trustedOrigins` value |
|---|---|
| Single site | `['https://example.com']` |
| Multisite subsite | `['https://sklep.example.com', 'https://example.com']` |

Cross-subdomain requests between a subsite and the network root automatically get tokens — no manual configuration needed. Requests between two different subsites are treated as external (each subsite has its own backend).

### 4. Full Protection Active
User can now submit forms with complete security validation.

---

## 🛡️ Security Layers (Applied to ALL Requests)

### Layer 0: Verification Gatekeeper
- **Unverified clients blocked** (no fingerprint = no access)
- Only fingerprint handshake allowed for unverified

#### **Fingerprint Endpoint Protection (Adaptive Rate Limiting):**

**Problem:** Verified users who get strikes and lose CSRF tokens need to perform handshakes to recover, but strict rate limits can cause deadlock.

**Solution: Verification-Aware Rate Limiting**

| User Type | Burst Mode (after CSRF expiry) | Normal Mode | Window |
|-----------|-------------------------------|-------------|--------|
| **Verified Users** | 100 attempts / 60s | 50 attempts / 60s | 60s |
| **Unverified Users (Bots)** | 10 attempts / 60s | 5 attempts / 60s | 60s |

**Burst Trigger:**
- Activates when `inactive_hours > csrf_ttl_hours` (configurable in admin)
- Default CSRF TTL: 3600s (1 hour)
- Example: User offline for 2+ hours → Burst mode activates on first handshake

**Key Features:**
- ✅ **Prevents deadlock** - Verified users can always recover from strikes (50 attempts vs 5)
- ✅ **Bot protection** - Unverified users strictly limited (5/10 attempts)
- ✅ **Multi-tab support** - 100 attempts in burst handles browser restart with many tabs
- ✅ **Fast recovery** - 60s window resets quickly
- ✅ **Admin configurable** - Burst trigger follows CSRF TTL setting

**Edge Case Solved:**
```
Verified user gets strike → Ban expires → CSRF token invalid
→ Tries to recover token (50 attempts/60s allowed)
→ Gets new token successfully ✅
→ Can login/submit forms

Bot tries handshake spam (5 attempts/60s limit)
→ Request 6+: BLOCKED ❌
→ Cannot abuse system
```

### Layer 1: IP/Fingerprint Blocker
- **Progressive decay system** with dynamic level calculation (no cron required)
- **7 levels:** 2min → 5min → 15min → 3hrs → 24hrs → 30days → **permanent**
- **Smart escalation:** Security threats (SQL injection, XSS) start at Level 7 (permanent)
- **Dynamic decay:** Each level has its own decay time calculated in real-time
  - **Security threats:** 24h per level (constant for severity)
  - **Performance issues:** 2x ban duration of that specific level
  - Example: Level 3→2: 30min, Level 2→1: 10min, Level 1→0: 4min

### Layer 2: Rate Limiter
- **Grace period:** 60 requests for new clients
- **Normal limit:** 30 requests per 60 seconds  
- **Smart cleanup:** Rate limits preserved for banned clients (decay integrity)
- **Target:** REST API endpoints, AJAX calls, form submissions (NOT regular page views)
- **Search Bot Bypass:** Verified crawlers (Google, Bing, etc.) skip rate limiting entirely
- **Incremental counting:** Uses database `total_requests_lifetime` for permanent tracking

#### Rate Limiter Behavior:
```
New Client (≤60 requests lifetime): Grace period - all requests allowed
Established Client (>60 requests): 30 requests per 60-second window maximum
Violation: Strike issued → Ban Level 1 (2 minutes) → Progressive escalation
Search Bots: Complete bypass via DNS verification (googlebot.com, etc.)
```

### Layer 3: CSRF Protection (Auto-Regenerating)

**Architecture: "Backend Decides, Frontend Reacts"**

#### Configuration:
```
Admin Panel → Settings → CSRF
Challenge max age: [___900___] seconds (15 minutes)
                    ↑
              JEDYNE MIEJSCE!
```

#### How It Works:

**1. Token Generation:**
```php
// Backend (class-csrf-challenge.php)
$ttl = Settings_Manager::get('csrf_max_age'); // From admin setting
// Token stored with fingerprint for TTL duration
```

**2. Token Validation:**
```
Frontend → Sends request with current token
Backend  → Checks token validity:
           ├─ Valid (< TTL)?        → Accept request ✅
           └─ Expired (> TTL)?      → Check if verified:
              ├─ Verified client?   → Auto-regenerate + return new token ✅
              └─ Unverified client? → Return 403 error ❌
```

**3. Auto-Regeneration (Verified Clients Only):**
```javascript
// Backend response (403) when the token does not match - the request is NOT carried out:
{
    code: "csrf_invalid",
    message: "...",
    data: {
        status: 403,
        new_csrf_challenge: "xyz789..." // ← challenge valid now
    }
}

// Fetch interceptor automatically:
await ArcanovCSRF.updateChallenge(data.new_csrf_challenge);
// → repeats the same request with a token from it (at most twice), the caller gets its result
```

- expired / missing challenge → a new one is generated and sent,
- token from an older challenge (the challenge is shared by all tabs, another tab got a new one) → the current one is sent,
- unverified client → plain 403, no challenge (handshake needed).

Until 03.11.2026 the regeneration answered `200 {success, new_csrf_challenge}` without carrying out the request (the editor could take a save that never happened as done), and a token from an older challenge got a plain 403 - every retry sent the same token until a page refresh.

**4. Interceptors (Automatic):**
- **Every request gets a fresh token** (`refreshCache()` - new timestamp); the token cached at page load aged past `csrf_max_age`
- **Fetch API:** CSRF in headers + body, reCAPTCHA in body — external domains skipped via `trustedOrigins`; a 403 with `new_csrf_challenge` is repeated (not for stream bodies)
- **XHR:** CSRF in headers + body (URL-encoded, JSON, FormData), reCAPTCHA in body
- **Traditional Forms (click):** CSRF hidden inputs + reCAPTCHA hidden input, `requestSubmit(submitter)` preserves button value
- **`form.submit()` programmatic:** CSRF + reCAPTCHA async via `.then()`
- **All Fetch/XHR check response** for `new_csrf_challenge` (200 and 403) and call `ArcanovCSRF.updateChallenge()` - XHR does not repeat, its next request goes with a valid token

#### Key Features:
- ✅ **Zero frontend timing logic** - Backend controls everything
- ✅ **One configuration** - Admin setting (default: 900s = 15 min)
- ✅ **Natural rate limiting** - Token expiry IS the rate limit
- ✅ **DRY principle** - Settings Manager as single source
- ✅ **Seamless UX** - User never sees 403 errors (auto-regeneration)
- ✅ **Full coverage:** Fetch, XHR, form click submit, programmatic form.submit()
- ✅ **Multisite aware** — trusted origins built automatically from WP site config

#### Security:
- SHA-256 challenge-response system
- JavaScript execution required (blocks simple bots)
- Auto-regeneration ONLY for verified clients (fingerprint required)
- Audit logging: `csrf_auto_regenerated`, `csrf_failed`

#### Server Restart / Session Loss:

After a server restart (or local dev environment sleep/wake), the following state is lost:
- **CSRF challenge** stored in Storage Manager (DB-backed transients) — wiped on restart
- **`verified_` flags** in Storage Manager — wiped on restart
- **`arc_bid` cookie** — survives restart (stored in browser), but the server-side state it maps to is gone

**What happens on next request:**
```
User submits form → CSRF token invalid (challenge gone from storage)
                 → Backend: "no challenge in storage" → 403
                 → Auto-regeneration fires (client is verified in DB is_verified column)
                 → New challenge generated, returned in response
                 → BUT: the original request already failed
```

The `is_verified` column in the fingerprints table **survives** restarts (it's in the DB), so the client can re-establish its session via a new handshake without losing verified status. However, the Storage Manager `verified_` flag is gone, so `is_verified()` returns false until handshake runs again.

**What the user sees:**
The very first POST after restart hits an invalid CSRF challenge. Auto-regeneration returns a new challenge in the 403 response and the fetch interceptor repeats the request with it - nothing to do for the user. Traditional form posts (page navigation) cannot be repeated - there the message to refresh still shows.

**On production this is rare** — servers don't restart mid-session under normal conditions. On local dev it happens frequently due to sleep/wake cycles.

**Unverified client** (no `verified_` flag): plain 403, refresh the page - the page load triggers a new handshake which re-establishes the CSRF challenge and verified flag.

---

#### One-Time Use Mode (`csrf_one_time_use`):
Each request consumes the challenge — the next request gets a 403 with a new challenge and the fetch interceptor repeats it (an extra round trip per request).

**Works well for:** Single-submit frontends (contact forms, booking forms) where one user action = one request.

**Do NOT enable for WP admin / Gutenberg:** Gutenberg fires multiple parallel requests per save (autosave + meta + REST queries). First request consumes the token, remaining parallel requests carry the now-invalid token → 403 on part of the requests. Keep this option disabled when working in WP admin.

**Default:** `false` — disabled.

### Layer 4: Honeypot
- Dynamic hidden fields with random names
- Bots typically fill all fields = instant detection

### Layer 5: Timing Analysis
- Form submission timing validation
- Too fast (<2s) or too slow (>5min) = suspicious

### Layer 6: Behavioral Analysis
- Mouse/touch/keyboard interaction tracking
- Headless browsers have zero interactions

### Layer 7: reCAPTCHA v3 (Optional)
- Google verification with score threshold
- Additional bot protection layer

### Layer 8: Threat Detection
- SQL injection, XSS, path traversal scanning
- Pattern matching on all request data

### **NEW: Channel 6 - Universal Request Tracking**
- **Lightweight counting** for all GET requests (curl, wget, page views)
- **Zero logging** - only `request_count++` and `last_seen` updates
- **Smart skipping** - ignores favicon, CSS, JS, static assets
- **Bot detection** - identifies curl/wget/crawlers in User-Agent
- **Future analytics ready** - hook prepared for optional detailed tracking

### **NEW: URL Analytics & Client Intelligence**
- **URL Hit Tracking** - Records every endpoint accessed (wp-json, pages, admin)
- **Storage Method** - JSON `url_stats` in `fingerprint_data` column
- **Top 20 URLs** - Displays most accessed endpoints per client in modal
- **Last URL Display** - Shows most recent URL + HTTP method in Client Management
- **Browser Detection** - Parses User-Agent for browser name and version
- **OS Detection** - Extracts operating system and version (Windows, macOS, iOS, Android, Linux)
- **Multiple IP Tracking** - Shows last 20 unique IPs + total counter per client
- **REST API Fix** - Verified users now properly track wp-json/* URLs

---

## 🔄 CSRF Auto-Regeneration

### Konfiguracja TTL

```
Settings Manager (admin/class-settings-manager.php)
    'csrf_max_age' => 900
         ↓
    Admin Panel (Settings → CSRF)
    Challenge max age: [___900___] seconds
         ↓
    Backend (includes/security/class-csrf-challenge.php)
    $ttl = Settings_Manager::get('csrf_max_age')
```

### Przepływ walidacji

```
1. Frontend wysyła request z tokenem

2. Backend (validate_request):
   Token ważny (age < TTL)? → request wykonany
   Token wygasły (age > TTL)?
      ├─ Client verified → generuje nowy token
      │                    zwraca {new_csrf_challenge: "..."}
      └─ Client unverified → 403 error

3. Frontend odbiera response:
   Zawiera new_csrf_challenge? → aktualizuje window.arcanovCSRF.challenge
                                 → regeneruje CACHED_CSRF
```

### Implementacja

**Backend (class-csrf-challenge.php):**
```php
public static function validate_request($request) {
    if (token_expired && client_verified) {
        self::clear();
        $new_challenge = self::generate();
        return ['new_csrf_challenge' => $new_challenge];
    }
    if (token_expired && !client_verified) {
        return new WP_Error('csrf_invalid', 'Session expired');
    }
    return true;
}
```

**Frontend (csrf-protection.js):**
```javascript
// Interceptory Fetch/XHR sprawdzają response
if (data.new_csrf_challenge) {
    window.arcanovCSRF.challenge = data.new_csrf_challenge;
    CACHED_CSRF = await generateCSRFResponse(data.new_csrf_challenge);
}
```

### Przykład

```
T=0:00   Token A (TTL 15 min)
T=5:00   Request → Token A ważny → OK
T=16:00  Request → Token A wygasły
         Backend generuje Token B
         Response: {new_csrf_challenge: "B"}
         Frontend aktualizuje cache
T=20:00  Request → Token B ważny → OK
```

---

## 📊 URL Analytics & Client Intelligence System

### **Architecture Overview**
The plugin tracks which URLs each client accesses, providing visibility into client behavior patterns and endpoint usage.

### **Data Storage**
```json
// fingerprint_data column in wp_arcanov_security_fingerprints
{
  "user_agent": "Mozilla/5.0...",
  "ip": "192.168.1.100",
  "url_stats": {
    "/wp-json/wp/v2/posts": 47,
    "/wp-login.php": 3,
    "/wp-admin/admin-ajax.php": 156,
    "/page-example/": 12
  },
  "last_url": "/wp-json/wp/v2/posts",
  "last_method": "GET"
}
```

### **Tracking Mechanism**

#### **Method 1: Lightweight Counter (REST API & AJAX)**
```php
// In class-unified-protector.php after client identification
// Executes BEFORE any early returns (critical for verified users)
if (in_array($context['channel'], ['REST_API', 'AJAX'])) {
    $user_agent = $_SERVER['HTTP_USER_AGENT'] ?? '';
    self::update_fingerprint_counter($client_id, $client_ip, $user_agent);
}

// Updates fingerprint_data with URL statistics
- url_stats[$request_uri]++ (increment hit counter)
- last_url = $request_uri
- last_method = GET|POST|PUT|DELETE
```

**Why positioned early in flow:**
- ✅ **Before all early returns** - Ensures verified users get tracked
- ✅ **After client identification** - client_id is already known
- ✅ **Critical fix** - Verified users now properly track wp-json/* URLs
- ❌ **Previous bug** - Tracking at end of function never executed due to early returns

#### **Method 2: Full Fingerprint Store (Initial page load)**
```php
// In class-client-fingerprint.php store() method
$request_uri = $_SERVER['REQUEST_URI'] ?? '/';
$request_method = $_SERVER['REQUEST_METHOD'] ?? 'GET';

$fingerprint_data = [
    'url_stats' => [$request_uri => 1],
    'last_url' => $request_uri,
    'last_method' => $request_method
];
```

#### **Method 3: Template Redirect Hook (Regular page views)**
```php
// In class-arcanov-security.php for verified clients
add_action('template_redirect', 'count_all_requests');

// Calls update_fingerprint_counter() for normal page navigation
// Note: Does NOT fire for REST API or AJAX (handled by Method 1)
```

### **Client Management Display**

#### **Origin/Domain Column Enhancement**
```
Last: /wp-json/wp/v2/posts (GET)
Client: Safari 14.1 | macOS 10.15.7
```

**Information shown:**
- **Last URL** - Most recently accessed endpoint
- **HTTP Method** - GET, POST, PUT, DELETE, etc.
- **Browser** - Name and version parsed from User-Agent
- **Operating System** - OS name and version

#### **Multiple IP Tracking**
```sql
-- Main query aggregation
GROUP_CONCAT(DISTINCT l.client_ip ORDER BY l.created_at DESC SEPARATOR ',') as unique_ips_raw,
COUNT(DISTINCT l.client_ip) as total_unique_ips
```

**Display logic:**
- Shows **last 20 unique IPs** per client
- Displays **total counter** (e.g., "Showing last 20 of 47 unique IPs")
- IPs ordered by most recent activity first
- Prevents memory issues with high-IP clients

#### **Top URLs Modal (Client Details)**
```
Top URLs (47 total)
─────────────────────────────────
/wp-admin/admin-ajax.php    156 hits
/wp-json/wp/v2/posts         47 hits
/page-example/               12 hits
/wp-login.php                 3 hits
```

**Features:**
- Sorted by hit count (descending)
- Limited to top 20 URLs
- Shows total unique URL count
- Real-time data from `fingerprint_data`

### **OS Detection Logic**
```php
// In client-management.php parse_os_from_ua()
function parse_os_from_ua($ua) {
    // Detects: Windows, macOS, iOS, iPadOS, Android, Linux
    // Special handling for CLI tools: curl, wget

    // Examples:
    'Windows NT 10.0' → 'Windows 10'
    'Mac OS X 10_15_7' → 'macOS 10.15.7'
    'iPhone OS 14_2' → 'iOS 14.2'
    'Android 11' → 'Android 11'
    'curl/7.68.0' → 'curl 7.68.0'
}
```

### **REST API Tracking Fix (Critical)**

#### **The Problem**
```php
// OLD CODE (at end of run_unified_security):
if (in_array($context['channel'], ['REST_API', 'AJAX'])) {
    self::update_fingerprint_counter(...); // Line 638
}
return $context['original_result']; // Line 648
```

**Issue:** Verified users accessing wp-json/* via GET hit early return at line 441:
```php
if ($method === 'GET') {
    // ... ban checks ...
    return $context['original_result']; // EXITS HERE - never reaches line 638!
}
```

**Result:** Unverified users tracked wp-json URLs (passed through to end), verified users didn't (early return).

#### **The Solution**
```php
// NEW CODE (after client identification):
$client_id = Arcanov_Security_Client_Identifier::get_client_id();
$client_ip = Arcanov_Security_Client_Identifier::get_client_ip();
$is_verified = Arcanov_Security_Client_Identifier::is_verified($client_id);

// TRACK BEFORE ANY EARLY RETURNS (Line 417-422)
if (in_array($context['channel'], ['REST_API', 'AJAX'])) {
    $user_agent = $_SERVER['HTTP_USER_AGENT'] ?? '';
    self::update_fingerprint_counter($client_id, $client_ip, $user_agent);
}

// === UNIVERSAL BYPASSES === (early returns can happen now)
if ($method === 'GET') {
    return ...; // URL already tracked above!
}
```

**Why it works:**
1. ✅ Tracking happens **immediately after client identification**
2. ✅ Positioned **before all early returns** (GET bypass, whitelist, admin, etc.)
3. ✅ **Every REST/AJAX request** gets tracked regardless of verification status
4. ✅ **Verified and unverified** users now have identical tracking behavior

### **Performance Considerations**

#### **JSON Storage Efficiency**
- Stored in existing `fingerprint_data` column (no schema changes)
- Average size: ~500 bytes per client (20 URLs × 25 bytes)
- No separate analytics table needed
- Automatic cleanup with fingerprint deletion

#### **Query Optimization**
- URL stats loaded only when client details requested (AJAX)
- Main table query uses aggregation for IP lists (no N+1)
- Top 20 limit prevents UI performance issues
- Sorting happens in PHP (small dataset, no DB overhead)

#### **Memory Safety**
- IP list limited to 20 most recent + counter
- URL list limited to 20 most visited
- Total URLs tracked unlimited (JSON scalable)
- No array explosion risk with high-traffic clients

### **Use Cases**

#### **Security Analysis**
- Identify suspicious endpoint patterns (excessive wp-login attempts)
- Detect API abuse (repeated wp-json calls)
- Track admin panel access patterns
- Correlate URLs with ban triggers

#### **Client Behavior Understanding**
- See which endpoints legitimate users access most
- Identify bot patterns (narrow URL focus vs. human browsing)
- Understand user journey through site
- Analyze REST API consumer behavior

#### **Debugging & Support**
- Verify client can access specific endpoints
- Check if AJAX requests reaching server
- Confirm REST API integration working
- Troubleshoot access issues with user reports

---

## 🚫 Manual Ban System (Admin Control)

### **Ban Creation Flow**
```
Admin Panel → Client Management → Ban Button → Modal Selection → Database Insert
```

### **Ban Scopes**
```
CLIENT   → Fingerprint hash (device-specific)
IP       → IP address (affects all devices from IP)
```

**Note on Domain Bans:**
- Domain resolution removed from automatic ban system (performance/security)
- Optional manual DNS lookup available in Client Management panel
- Use IP bans for network-level blocking instead

### **Ban Types**
```
ENDPOINT → Blocks API/forms/admin (normal site browsing allowed)
FULL     → Complete HTTP block (403 immediately, no WordPress processing)
```

### **Ban Duration Options**
- **Temporary:** Level 1-7 (2min → permanent) based on ban ladder
- **Permanent:** Direct Level 7 (never expires automatically)

### **Manual Ban Processing**
1. **Form Submission** - Admin selects scope, type, duration, reason
2. **Database Logic** - UPDATE existing ban OR INSERT new ban (no stacking)
3. **Immediate Effect** - Next request applies block based on type
4. **Admin Logging** - Action recorded with admin context

### **Ban Application Flow**

#### **Endpoint Bans:**
```
Request → Channel Protection → Security Layers → Block or Allow
```
- GET requests: ✅ Allowed (page views work)
- POST/API: ❌ Blocked (interactive features disabled)

#### **Full Bans (Emergency):**
```
Request → emergency_full_block() [Priority 1] → 403 Die
```
- ALL requests: ❌ Blocked (complete site lockout)
- Processed BEFORE all security layers
- Immediate 403 response, no WordPress execution

### **Cross-Scope Detection**
```php
// Client Management shows ban status for all matching clients
IP Ban → All clients from that IP show "🚫 BANNED (IP: 192.168.1.100)"
Client Ban → Specific client shows "🚫 Level X Ban"
```

### **Ban Management Interface**

#### **All Bans View** (permanent-bans.php)
- **Filter Tabs:** Active (default) | All | Temporary | Permanent | Expired  
- **Clickable Stats:** Cards filter table on click
- **Visual Status:** Active (normal) | Permanent (red border) | Expired (grayed)
- **Retention:** Expired bans cleaned after 90 days (for history)

#### **Client Management View**
- **Ban Button:** Per-client ban creation with full modal
- **Status Badges:** Shows ban type and scope 
- **Cross-scope Display:** IP bans affect all clients from that IP
- **Action Buttons:** Unban, Whitelist, Ban options

### **Manual Ban Database Schema**
```sql
wp_arcanov_security_bans:
  - ban_scope: 'client' | 'ip'
  - banned_value: fingerprint | IP (what's actually banned)
  - block_type: 'endpoint' | 'full'
  - ban_level: 1-7 (progressive ladder)
  - created_at: DATETIME (for decay calculation)
  - expires_at: DATETIME | NULL (NULL = permanent)
  - reason: VARCHAR (why banned - used for decay rules)
  - client_id: fingerprint | NULL (for IP bans)
  - user_agent: VARCHAR (for analysis)
  - created_by: BIGINT (admin user ID for audit trail)
```

### **Priority & Enforcement**
1. **Full Bans** - Emergency blocking (Priority 1, bypasses all layers)
2. **Endpoint Bans** - Channel-specific blocking (integrated with security layers)
3. **Scope Priority** - Client > IP > Domain (most specific wins)

---

## 🎯 Key Features

### Progressive Enhancement
```
No Fingerprint → Blocked
Fingerprint OK → Basic Access  
Full Verification → Complete Access
```

### Multi-Channel Protection
- **REST API** - Complete validation
- **Form Submissions** - Full security suite
- **AJAX Requests** - Automatic protection
- **Admin Panel** - Minimal security (CSRF only)
- **GET Requests** - Lightweight counting only (no blocking)

### Smart Bypasses
- **Whitelisted IPs** - Skip all validation
- **Search Engine Bots** - Verified crawlers allowed (automatic DNS verification)
- **GET Requests** - Allowed but tracking applies

### Session Management
- **Challenge Updates** - Fresh tokens via handshake
- **Fingerprint Stability** - One per browser session
- **Verification Caching** - 24-hour validity

---

## 📊 Logging & Analytics System

### **Two-Tier Log Retention Policy**
- **Noise logs** (`info`, `low` severity) - Cleaned per admin setting (default: 30 days)
- **Security events** (`medium`, `high`, `critical`) - Fixed 90-day retention

### **Log Severity Levels**
```
INFO     → Normal operations (behavioral_valid, csrf_challenge_generated)
LOW      → Minor issues (honeypot_missing, timing_data_missing)  
MEDIUM   → Important events (csrf_failed, rate_limit_exceeded)
HIGH     → Security violations (timing_too_fast, honeypot_filled)
CRITICAL → Attacks & threats (threat_detected, sql_injection)
```

### **Smart Database Cleanup** (Every 24 hours)
```php
// Noise reduction - configurable via admin panel
DELETE logs WHERE severity IN ('info', 'low') AND age > {admin_setting} days

// Security events - fixed retention  
DELETE logs WHERE severity IN ('medium', 'high', 'critical') AND age > 90 days

// Rate limits - only for clean clients
DELETE rate_limits WHERE age > 7 days AND client NOT banned

// Expired bans - keep history for decay calculation
DELETE bans WHERE expired AND age > 90 days
```

---

## 🏗️ Client Management Dashboard

### **Real-time Client Tracking**
- **Total requests** - From fingerprint table (`request_count`)
- **Recent events** - Security logs from last 24h
- **Max hits/minute** - All-time peak request rate
- **User-Agent display** - Current browser/tool from fingerprint data
- **Multiple IP tracking** - Shows last 20 unique IPs with total counter
- **URL analytics** - Top 20 most accessed endpoints with hit counts
- **Last URL visited** - Displays most recent endpoint + HTTP method
- **Client info** - Browser name/version + OS name/version parsed from User-Agent

### **Client Status Indicators** (Priority system)
1. 🔍 **Whitelisted Search Bot** (blue) - Verified crawlers
2. 👤 **Whitelisted User** (purple) - Fingerprint-based whitelist
3. 🌐 **Whitelisted IP** (green) - IP-based whitelist  
4. 🏢 **Whitelisted Domain** (orange) - Domain-based whitelist
5. 🚫 **Banned Level X** (red) - Ban level + time to decay
6. ✅ **Clean (Verified)** (green) - Normal verified users
7. ⚠️ **Clean (Unverified)** (yellow) - GET-only clients

### **Advanced Filtering**
- Filter by verification status, whitelist type, ban level
- Search by IP, fingerprint hash, User-Agent
- Time-based activity filters

---

## 📈 Ban System Architecture

### **Dynamic Progressive Decay System (No Cron Required)**
```
Strike → Calculate Current Level → Apply New Ban → Real-time Decay → Lower Level
```

### **Core Innovation: Real-Time Level Calculation**
The system calculates the **current effective ban level** dynamically based on:
- Original ban level stored in database
- Time elapsed since ban creation
- Threat type (security vs performance)
- Ban ladder durations for each specific level

**Key Benefits:**
- ✅ No cron jobs needed - decay calculated on-demand
- ✅ Accurate to the second - no delays in level reduction
- ✅ Level-specific decay times - each level has unique decay period
- ✅ Persistent history - original ban data preserved for calculation

### **Ban Level Calculator** (`class-ban-level-calculator.php`)
```php
// Real-time calculation of current ban level
Arcanov_Security_Ban_Level_Calculator::get_current_level($ban_data)
  → Returns: 0-7 (current level with decay applied)

// Time until next decay step
Arcanov_Security_Ban_Level_Calculator::get_time_to_next_decay($ban_data)
  → Returns: seconds until next level reduction | null if permanent
```

### **Starting Levels by Threat Type**
```php
'rate_limit_exceeded'    => 1  // Performance issues
'csrf_validation_failed' => 1  // Form problems
'honeypot_filled'        => 2  // Bot detection
'timing_too_fast'        => 1  // Speed violations
'threat_detected'        => 7  // Security attacks → PERMANENT
'sql_injection'          => 7  // Critical threats → PERMANENT
'xss_attempt'            => 7  // Critical threats → PERMANENT
'path_traversal'         => 7  // Critical threats → PERMANENT
'command_injection'      => 7  // Critical threats → PERMANENT
```

### **Ban Ladder** (Single source of truth: Settings Manager)
```
Level 1: 120 seconds    (2 minutes)   → Decay: 240s (4 min)
Level 2: 300 seconds    (5 minutes)   → Decay: 600s (10 min)
Level 3: 900 seconds    (15 minutes)  → Decay: 1800s (30 min)
Level 4: 10800 seconds  (3 hours)     → Decay: 21600s (6 hours)
Level 5: 86400 seconds  (24 hours)    → Decay: 172800s (2 days)
Level 6: 2592000 sec    (30 days)     → Decay: 5184000s (60 days)
Level 7: NULL           (PERMANENT)   → Decay: NEVER
```

### **Decay Rules by Threat Type**

#### **Security Threats (Critical):**
- SQL injection, XSS, Path traversal, Command injection, Threat detected
- **Decay Time: Fixed 24 hours per level** (constant for severity)
- Example timeline:
  ```
  Level 6 → Level 5: 24 hours
  Level 5 → Level 4: 24 hours
  Level 4 → Level 3: 24 hours
  (continues at 24h per level)
  ```

#### **Performance Issues (Non-Critical):**
- Rate limit, CSRF failed, Honeypot, Timing violations
- **Decay Time: 2× ban duration of that specific level**
- Example timeline for Level 3 ban:
  ```
  t=0:     Ban Level 3 created (ban expires in 15 min)
  t=30m:   Level 3 → Level 2 (2 × 15min = 30min decay)
  t=40m:   Level 2 → Level 1 (2 × 5min = 10min decay)
  t=44m:   Level 1 → Level 0 (2 × 2min = 4min decay)
  t=44m+:  Fully cleared (current_ban_level = 0)
  ```

### **How Dynamic Decay Works**

#### **Step 1: Store Ban in Database**
```php
// When strike occurs, store original ban level
INSERT INTO wp_arcanov_security_bans (
    client_id,
    ban_level = 3,              // Original level
    created_at = '2024-01-15 10:00:00',
    reason = 'rate_limit_exceeded',
    expires_at = '2024-01-15 10:15:00'
)
```

#### **Step 2: Real-Time Level Calculation**
```php
// Calculate current level whenever needed (admin panel, new strike, etc.)
$current_level = Ban_Level_Calculator::get_current_level($ban_data);

// Internal calculation:
1. Start at original_ban_level = 3
2. Calculate decay time for Level 3: 900s × 2 = 1800s (30 min)
3. Time since ban: 2500s (41 min 40s)
4. Level 3 decayed? YES (2500s > 1800s) → Now Level 2
5. Calculate decay time for Level 2: 300s × 2 = 600s (10 min)
6. Total time to reach Level 2: 1800s + 600s = 2400s
7. Level 2 decayed? YES (2500s > 2400s) → Now Level 1
8. Calculate decay time for Level 1: 120s × 2 = 240s (4 min)
9. Total time to reach Level 1: 2400s + 240s = 2640s
10. Level 1 decayed? NO (2500s < 2640s) → Stay at Level 1
11. Return: current_level = 1 ✅
```

#### **Step 3: Calculate Time to Next Decay**
```php
$time_remaining = Ban_Level_Calculator::get_time_to_next_decay($ban_data);

// For current_level = 1 at t=2500s:
1. Time accumulated from Level 3→2→1: 1800s + 600s = 2400s
2. Decay time for current Level 1: 240s
3. Total time to next decay: 2400s + 240s = 2640s
4. Time remaining: 2640s - 2500s = 140s (2 min 20s)
5. Return: 140 seconds ✅
```

#### **Step 4: Apply to New Strike**
```php
// When client gets new strike during decay period
$current_level = Ban_Level_Calculator::get_current_level($last_ban);
// Returns: 1 (not 3!) because decay already applied

// Escalate from current level
$new_level = $current_level + 1; // 1 + 1 = 2

// Store new ban with escalated level
INSERT INTO bans (ban_level = 2, created_at = NOW(), ...)
```

### **Level 7 (Permanent) - No Decay**
```php
// Permanent bans never decay
if ($original_ban_level >= 7) {
    return 7; // Always returns 7, no decay calculation
}

// Time to decay returns null for permanent
if ($current_level >= 7) {
    return null; // No decay time available
}
```

### **Admin Panel Display**
```php
// Client Management shows real-time status
- Status: "Clean" (ban expired) or "Level X Ban" (still active)
- Time to Decay: "15m to Level 2" or "2h 20m to Clear"
- Current Level: Calculated dynamically, not from database
- Original Level: Stored in database for history
```

### **Database Efficiency**
- **Bans table:** Stores original ban data (never modified)
- **No updates needed:** Decay calculated on-demand from original data
- **History preserved:** Can always see when ban was created and at what level
- **Cleanup:** Expired bans deleted after 90 days (for storage efficiency)

---

## 🔧 Configuration Management

### **Single Source of Truth**
- All defaults defined in `Settings_Manager::DEFAULTS`
- **Activator**, **Settings Panel**, **Database Manager** use same values
- Zero configuration conflicts or duplicated defaults

### **Admin Panel Settings**
```php
// Security Layers
'enabled', 'ip_blocker_enabled', 'rate_limit_enabled', 'csrf_enabled'
'honeypot_enabled', 'timing_enabled', 'behavioral_enabled'

// Rate Limiting  
'rate_limit_grace_period' => 20     // New client allowance
'rate_limit_max' => 10              // Requests per window
'rate_limit_window' => 60           // Window size (seconds)

// Logging
'log_retention_days' => 7          // Configurable noise cleanup
```

### **Fingerprint Cleanup Logic (True Session Separation)**
```php
// STEP 1: Store fingerprint with NULL session_id (identification only)
public static function store($fingerprint_hash, $components, $is_js_fingerprint = null) {
    // Ensure cookie exists for identification
    self::ensure_browser_cookie();
    
    // SESSION ID STAYS NULL UNTIL HANDSHAKE (true separation)
    $session_id = null;
    
    // Store in database with NULL session_id
    $wpdb->insert([
        'fingerprint_hash' => $fingerprint_hash,
        'session_id' => null, // NULL until handshake assigns session
        'is_verified' => $is_js_fingerprint ? 1 : 0
    ]);
    
    // Store PHP record ID for cleanup using COOKIE (not session)
    if (!$is_js_fingerprint) {
        $cookie = $_COOKIE['arc_bid'];
        $cleanup_key = 'arc_cleanup_' . $cookie;
        set_transient($cleanup_key, $new_record_id, 10 * MINUTE_IN_SECONDS);
    }
}

// STEP 2: Session assignment and cleanup in handshake (after JS verification)
public static function handle_handshake_ready($request) {
    // FIRST-TIME SESSION ASSIGNMENT after successful JS verification
    $session_id = $_COOKIE['arc_bid']; // TRUE session assignment!
    
    // POST-HANDSHAKE CLEANUP using newly assigned session
    $cleanup_result = post_handshake_cleanup($session_id);
    
    // UPDATE DATABASE with session_id for client management display
    $wpdb->update(
        'arcanov_security_fingerprints',
        ['session_id' => $session_id],
        ['fingerprint_hash' => $full_hash]
    );
}

// STEP 3: Cleanup method with session parameter
public static function post_handshake_cleanup($session_id = null) {
    if (!$session_id) {
        $session_id = $_COOKIE['arc_bid'] ?? null; // Backward compatibility
    }
    
    $cleanup_key = 'arc_cleanup_' . $session_id;
    $php_record_id = get_transient($cleanup_key);
    
    if ($php_record_id) {
        $wpdb->delete(['id' => $php_record_id, 'is_verified' => 0]);
        delete_transient($cleanup_key);
        return true;
    }
    return false;
}
```

**True Session Separation Architecture:**
- 🍪 **Cookie Creation** - Early page load for browser identification
- ❌ **Session = NULL** - No session assignment until handshake success
- ✅ **Session Assignment** - First-time assignment only in handshake endpoint
- 🧹 **Cleanup Logic** - Uses cookie for transient key, session for lookup
- 📊 **Database Storage** - session_id = NULL initially, updated after handshake
- 🔒 **API Protection** - Non-browsers never get session assignment

**Cookie vs Session Conceptual Separation:**
- ✅ **Cookie** - Browser identification (exists immediately)
- ✅ **Session** - Verified browser state (exists only after JS handshake)
- ✅ **Database** - Stores NULL session_id until verification
- ✅ **Client Manager** - Shows session_id only for verified browsers

**Cleanup Triggers:**
- ✅ **Browser sessions**: Cookie created → JS handshake → Session assigned → Cleanup executed
- ✅ **Session isolation**: Each session cleans only its own orphaned records
- ✅ **API/cURL protection**: No handshake = no session = no cleanup interference
- ✅ **Database integrity**: session_id = NULL for unverified, actual value for verified
- ✅ **True separation**: session_id meaningless until handshake success

**Integration Point:**
```php
// In handle_handshake_ready() endpoint - AFTER JS verification
$session_id = $_COOKIE['arc_bid']; // First-time session assignment
$cleanup_result = Arcanov_Security_Client_Fingerprint::post_handshake_cleanup($session_id);
$wpdb->update('fingerprints', ['session_id' => $session_id], ['fingerprint_hash' => $hash]);
```

---

## 🚫 Split Ban System - Early + Post-Verification Blocking

### **Two-Phase Ban Checking Architecture:**

#### **Phase 1: Early Emergency Block (No Side Effects)**
```php
// Called immediately on request arrival - before fingerprint verification
emergency_full_block() → is_full_banned_early()

// Checks ONLY:
- IP bans (banned_value = client IP)
- Domain bans (banned_value = reverse DNS domain)

// DOES NOT check:
- Client fingerprint bans (avoids get_client_id() side effects)
- Requires completed fingerprint verification
```

#### **Phase 2: Post-Verification Block (After Handshake)**
```php
// Called after fingerprint verification is complete
handle_handshake_ready() → is_full_banned_fingerprint($verified_hash)

// Checks:
- Client fingerprint bans (banned_value = verified fingerprint hash)
- Requires successful JS handshake and session assignment
```

### **Ban Scope Implementation:**

#### **IP Bans (Early Check):**
```sql
WHERE ban_scope = 'ip' AND banned_value = '192.168.1.100'
```
- ⚡ **Immediate blocking** - fastest response
- 🔒 **No fingerprint required** - blocks before verification
- 🎯 **Network-level protection** - entire IP ranges
- 💪 **Recommended for network threats** - use instead of domain bans

#### **Client Fingerprint Bans (Post-Verification):**
```sql
WHERE ban_scope = 'client' AND banned_value = '68151ea9cb14b453...'
```
- 🔐 **Device-specific blocking** - precise targeting
- ✅ **After verification** - requires completed handshake
- 💯 **Highest precision** - unique browser/device identification

#### **Domain Resolution (Optional Manual Feature):**
- 🔍 **Available in Client Management** - on-demand DNS lookup button
- ⚠️ **Not used for automatic banning** - performance/security concerns
- 📊 **Analysis only** - helps identify ISP/organization
- 💡 **Use IP bans instead** - for blocking entire networks/providers

### **Request Flow with Split Bans:**

```
1. Request Arrival
   ↓
2. emergency_full_block() → is_full_banned_early()
   ↓ (Check IP bans only - fast network-level block)
3. If not banned: Proceed with fingerprint verification
   ↓
4. Fingerprint generation → Cookie creation → Session assignment
   ↓
5. handle_handshake_ready() → is_full_banned_fingerprint()
   ↓ (Check client fingerprint bans - device-level block)
6. If not banned: Complete handshake success
   ↓
7. Normal request processing
```

### **Benefits of Split Architecture:**

- ✅ **No Side Effects** - Early ban check doesn't interfere with fingerprint flow
- ⚡ **Performance** - IP/domain blocks happen immediately  
- 🎯 **Precision** - Fingerprint bans target specific verified devices
- 🔒 **Security** - Dual-layer protection (network + device level)
- 🧹 **Clean Flow** - Controlled fingerprint verification process

### **Ban Triggers by Scope:**

#### **IP Ban Triggers (Manual - Admin Panel):**
```php
// Network-level threats - for manual IP blocking
'repeated_attacks_from_ip', 'datacenter_abuse', 'proxy_detected'
'malicious_ip_reputation', 'tor_exit_node', 'vpn_abuse'
'entire_subnet_blocking', 'organization_policy_violation'
```

#### **Client Fingerprint Ban Triggers (Automatic):**
```php
// Device/browser-specific threats - automatic progressive bans
'threat_detected', 'sql_injection', 'xss_attempt', 'path_traversal'
'command_injection', 'behavioral_suspicious', 'honeypot_filled'
'csrf_failed_repeatedly', 'rate_limit_exceeded', 'timing_too_fast'
'device_fingerprint_spoofing', 'session_hijacking_attempt'
```

### **Progressive Ban Escalation:**
```
Level 1-2: Light violations (still allows page browsing)
- Rate limit exceeded, CSRF failures, timing violations
- GET requests: ✅ ALLOWED | POST/REST: ❌ BLOCKED
- Duration: 2-5 minutes

Level 3+: Aggressive abuse (complete lockout)  
- Repeated security violations, honeypot interactions
- ALL requests: ❌ BLOCKED (complete site access denied)
- Duration: 15 minutes → 30 days → PERMANENT

Level 7: Permanent Ban (security threats)
- SQL injection, XSS, path traversal attempts
- ALL requests: ❌ BLOCKED (immediate permanent ban)
- Duration: No expiry (manual removal required)
```

### **Search Bot Protection:**
- ✅ **Verified Crawlers** - Complete bypass for legitimate search engines
- ✅ **Whitelist-Based** - Google, Bing, Yandex automatically whitelisted by User-Agent
- ❌ **Fake Crawlers** - Spoofed user-agents still get banned if they violate rules
- 🔍 **Manual Verification** - Optional DNS lookup available in Client Management panel

---

## 🚫 What Gets Blocked (Summary)

- **Headless browsers** (no user interactions)
- **Simple bots** (curl, wget) - *when accessing interactive features*
- **Form spam** (honeypot violations)
- **Rate limit abuse** (too many API/form requests)
- **Malicious payloads** (SQL injection, XSS)
- **Timing anomalies** (too fast/slow submissions)
- **CSRF attacks** (missing/invalid tokens)
- **High-level bans** (Level 3+) - *complete site lockout*

---

## ✅ What Gets Allowed

- **Normal users** with JavaScript enabled
- **Mobile browsers** (proper fingerprinting)  
- **Privacy tools** (graceful fallbacks)
- **Accessibility tools** (don't interfere)
- **Legitimate crawlers** (Google, Bing, etc.)
- **Whitelisted sources** (trusted IPs/domains)
- **Simple GET requests** (curl, wget) - *tracked but not blocked*

---

## 🎛️ Performance Optimizations

### **Lightweight GET Tracking** 
- No detailed logging for simple page views
- Only fingerprint updates (`request_count++`, `last_seen=NOW()`)
- Smart asset skipping (CSS, JS, images, favicon)

### **Smart Database Cleanup**
- Two-tier retention (noise vs security)  
- Preserved data integrity for ban system
- Automatic cleanup every 24 hours

### **Unified Settings Architecture**
- Single configuration source eliminates conflicts
- Consistent behavior across all components
- Easy maintenance and updates

---

## 🔮 Future Extensions

### **Analytics Module** (Prepared)
- Optional detailed page tracking (disabled by default)
- UTM parameter analysis, referrer tracking
- Geographic distribution, device analytics
- User journey mapping and session analysis
- *One checkbox activation in admin panel*

### **Advanced Threat Intelligence**
- Pattern learning from attack attempts
- Automatic rule generation
- Threat sharing between installations
- ML-based anomaly detection

### **DDoS Protection Module** (Planned)
- Real-time traffic analysis per IP and site-wide
- Automatic IP-level blocking for volumetric attacks
- Emergency lockdown mode for severe attacks
- Email notifications for administrators
- Integration with CDN/reverse proxy solutions
- *See DDoS Implementation Plan for details*

---

*Security philosophy: "Track everything, block intelligently, clean automatically"*

## 📋 Quick Statistics

### **Current Protection Coverage**
- ✅ **8 Security Layers** + Universal request tracking
- ✅ **7-Level Progressive Ban System** with real-time dynamic decay (no cron)
- ✅ **Level-Specific Decay Times** (each level has unique decay period)
- ✅ **Two-Tier Log Management** (noise vs security)
- ✅ **Multi-Channel Protection** (REST, AJAX, Forms, Admin, GET)
- ✅ **Smart Whitelist System** (IP, Fingerprint, Search Bots)
- ✅ **Real-time Client Dashboard** with advanced filtering
- ✅ **Optional DNS Lookup** (manual, on-demand in admin panel)
- ✅ **Single Configuration Source** (zero conflicts)
- ✅ **Performance Optimized** (lightweight GET tracking, no automatic DNS)
- ✅ **URL Analytics System** (endpoint tracking, top 20 URLs, last URL display)
- ✅ **Client Intelligence** (browser detection, OS parsing, multiple IP tracking)
- ✅ **Optimized Storage** (removed redundant `fingerprint` scope, verification via direct DB check)

### **Database Efficiency**
- **Logs:** Smart cleanup based on severity (7-90 days)
- **Bans:** Preserved for decay integrity (90 days post-expiry)
- **Rate Limits:** Cleaned only for non-banned clients (7 days)
- **Fingerprints:** Permanent record with lightweight updates
- **Storage scope `fingerprint`:** Removed - `current_fingerprint` replaced by direct `is_verified()` DB check
- **Storage scope `verification`:** Active - stores `verified_{hash}` flags (24h TTL per client)