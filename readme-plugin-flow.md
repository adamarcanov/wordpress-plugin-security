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

#### **Fingerprint Database Flow**

**Initial PHP Fingerprint (Page Load):**
```php
1. PHP creates basic fingerprint (IP + UserAgent + timing)
2. INSERT into fingerprints table → Record ID: 123 (is_verified: 0)
3. Cookie set: arc_bid = session_abc123...
```

**JavaScript Fingerprint (Handshake):**
```php
1. JS generates rich fingerprint (Canvas + WebGL + Fonts + Hardware)
2. $exists = $wpdb->get_var("SELECT id FROM fingerprints WHERE fingerprint_hash = %s", $js_hash);

// CASE A: New JS Fingerprint  
3a. if (!$exists) {
    $wpdb->insert('fingerprints', [...], ['is_verified' => 1]);
    $new_record_id = $wpdb->insert_id;
}

// CASE B: Existing JS Fingerprint (same device, new session)
3b. if ($exists && $is_js_fingerprint) {
    // Update existing record
    $wpdb->query("UPDATE fingerprints SET last_seen = NOW(), request_count = request_count + 1 WHERE fingerprint_hash = %s");
    
    // CLEANUP: Find orphaned PHP fingerprint from same IP (last 10 min)
    $orphaned_record = $wpdb->get_row("SELECT id FROM fingerprints WHERE client_ip = %s AND is_verified = 0 AND id != %d");
    
    // DELETE orphaned PHP record
    if ($orphaned_record) {
        $wpdb->delete('fingerprints', ['id' => $orphaned_record->id]);
    }
}
```

**Orphaned Record Prevention:**
- **Problem:** Multiple browser sessions (normal + incognito) create duplicate PHP fingerprints
- **Solution:** When JS fingerprint exists, automatically delete competing PHP fingerprints  
- **Logic:** `SELECT id WHERE client_ip = ? AND is_verified = 0 AND id != existing_js_record`
- **Result:** One device = One verified fingerprint record (clean database)

**Expected Database State:**
```
✅ Single verified record per device (regardless of session count)
❌ No orphaned unverified PHP fingerprints  
✅ Clean fingerprint→client mapping
```

### 3. Challenge Setup
```javascript
// Update challenge object
window.arcanovCSRF.challenge = "abc123..."

// CSRF protection activates
CACHED_CSRF = generateCSRFResponse(challenge)
```

### 4. Full Protection Active
User can now submit forms with complete security validation.

---

## 🛡️ Security Layers (Applied to ALL Requests)

### Layer 0: Verification Gatekeeper
- **Unverified clients blocked** (no fingerprint = no access)
- Only fingerprint handshake allowed for unverified

### Layer 1: IP/Fingerprint Blocker 
- **Progressive decay system** with ban ladder
- **6 levels:** 2min → 5min → 15min → 3hrs → 24hrs → 30days → **permanent**
- **Smart escalation:** Security threats (SQL injection, XSS) = immediate Level 7 (permanent)
- **Decay logic:** Security threats = 24h decay, performance issues = 2x ban duration decay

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

### Layer 3: CSRF Protection
- Challenge-response system using SHA-256
- JavaScript execution required
- Blocks simple curl/wget bots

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
DOMAIN   → Domain name (affects all requests from domain)
```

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
Domain Ban → All clients from domain show "🚫 BANNED (Domain: evil.com)"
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
  - ban_scope: 'client' | 'ip' | 'domain'
  - banned_value: fingerprint | IP | domain (what's actually banned)
  - block_type: 'endpoint' | 'full' 
  - client_id: fingerprint | NULL (for IP/domain bans)
  - user_agent: admin/attacker user agent (for analysis)
  - created_by: admin user ID (audit trail)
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

### **Progressive Decay System**
```
Strike → Calculate Level → Apply Ban → Wait → Decay → Lower Level
```

### **Starting Levels by Threat Type**
```php
'rate_limit_exceeded'    => 1  // Performance issues
'csrf_validation_failed' => 1  // Form problems  
'honeypot_filled'        => 2  // Bot detection
'timing_too_fast'        => 1  // Speed violations
'threat_detected'        => 7  // Security attacks → PERMANENT
'sql_injection'          => 7  // Critical threats → PERMANENT
```

### **Ban Ladder** (Single source of truth: Settings Manager)
```
Level 1: 2 minutes
Level 2: 5 minutes  
Level 3: 15 minutes
Level 4: 3 hours
Level 5: 24 hours
Level 6: 30 days
Level 7: PERMANENT (null duration)
```

### **Decay Calculation**
- **Security threats:** Fixed 24-hour decay period
- **Performance issues:** 2x ban duration decay period
- **Rate limits preserved** for banned clients (integrity protection)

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
'rate_limit_grace_period' => 60     // New client allowance
'rate_limit_max' => 30              // Requests per window
'rate_limit_window' => 60           // Window size (seconds)

// Logging
'log_retention_days' => 30          // Configurable noise cleanup
```

### **Fingerprint Cleanup Logic**
```php
// Automatic orphaned record cleanup (during JS fingerprint processing)
if ($is_js_fingerprint) {
    // Find competing unverified PHP fingerprints from same IP
    $client_ip = Arcanov_Security_Client_Identifier::get_client_ip();
    $orphaned_record = $wpdb->get_row($wpdb->prepare(
        "SELECT id FROM {$wpdb->prefix}arcanov_security_fingerprints 
         WHERE client_ip = %s 
         AND is_verified = 0 
         AND id != %d
         AND first_seen > DATE_SUB(NOW(), INTERVAL 10 MINUTE)
         ORDER BY first_seen DESC 
         LIMIT 1",
        $client_ip,
        $exists  // existing JS record ID
    ));
    
    // Clean up orphaned record immediately
    if ($orphaned_record) {
        $deleted = $wpdb->delete(
            $wpdb->prefix . 'arcanov_security_fingerprints',
            ['id' => $orphaned_record->id, 'is_verified' => 0],
            ['%d', '%d']
        );
        
        if ($deleted) {
            error_log("FINGERPRINT CLEANUP - Deleted orphaned PHP record ID: " . $orphaned_record->id . " (JS fingerprint already exists)");
        }
    }
}
```

**Cleanup Triggers:**
- ✅ **JS fingerprint updates** - Immediate orphaned PHP cleanup
- ✅ **Database cleanup job** - Removes old unverified records (24h cycle)
- ✅ **10-minute window** - Only recent PHP fingerprints eligible for cleanup
- ✅ **IP-based matching** - Safe cross-session cleanup without cookie dependency

---

## 🚫 Current Ban System - What Gets Blocked

### **Ban Level Blocking Behavior:**
```
Level 1-2: Light violations
- GET requests: ✅ ALLOWED (page views, assets, API calls)
- POST/REST: ❌ BLOCKED (forms, AJAX, API endpoints)
- Duration: 2-5 minutes

Level 3+: Aggressive abuse  
- GET requests: ❌ BLOCKED (complete site lockout)
- POST/REST: ❌ BLOCKED (all interactive features)
- Duration: 15 minutes → 30 days → PERMANENT

Level 7: Permanent Ban
- ALL requests: ❌ BLOCKED (complete site access denied)
- Duration: No expiry (until manual removal)
```

### **What Each Ban Level Blocks:**

#### **Level 1-2 (Light Punishment):**
- ❌ **Forms** - Contact, comment, login forms blocked
- ❌ **AJAX** - Dynamic content loading blocked  
- ❌ **REST API** - All endpoint access blocked
- ❌ **Admin** - Backend access blocked
- ✅ **Page Views** - Can still browse website content
- ✅ **Assets** - CSS, JS, images still load

#### **Level 3+ (Heavy Punishment):**
- ❌ **Complete Site Lockout** - No access to any content
- ❌ **All HTTP Methods** - GET, POST, PUT, DELETE blocked
- ❌ **Search Engine Impact** - Pages not accessible for indexing
- ❌ **User Experience** - Total site unavailability

### **Ban Triggers by Severity:**
```php
// Instant Level 7 (Permanent):
'threat_detected', 'sql_injection', 'xss_attempt', 'path_traversal'

// Progressive Escalation (Levels 1-6):
'rate_limit_exceeded', 'csrf_failed', 'honeypot_filled', 'timing_too_fast'
'no_user_interaction', 'behavioral_suspicious'
```

### **Search Bot Protection:**
- ✅ **Verified Crawlers** - Complete bypass via reverse DNS verification
- ✅ **Legitimate Traffic** - Google, Bing, Yandex automatically whitelisted
- ❌ **Fake Crawlers** - Spoofed user-agents still get banned if they violate rules
- 🔍 **DNS Verification** - `gethostbyaddr()` + `gethostbyname()` double-check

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
- ✅ **7-Level Progressive Ban System** with smart decay
- ✅ **Two-Tier Log Management** (noise vs security)
- ✅ **Multi-Channel Protection** (REST, AJAX, Forms, Admin, GET)
- ✅ **Smart Whitelist System** (IP, Domain, Fingerprint, Search Bots)
- ✅ **Real-time Client Dashboard** with advanced filtering
- ✅ **Single Configuration Source** (zero conflicts)
- ✅ **Performance Optimized** (lightweight GET tracking)
- ✅ **Future Analytics Ready** (expansion hook prepared)

### **Database Efficiency**
- **Logs:** Smart cleanup based on severity (7-90 days)
- **Bans:** Preserved for decay integrity (90 days post-expiry)  
- **Rate Limits:** Cleaned only for non-banned clients (7 days)
- **Fingerprints:** Permanent record with lightweight updates