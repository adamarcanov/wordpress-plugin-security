# Arcanov Security - Flow & Protection Layers

## 🚀 Initial Flow (Page Load)

### 1. WordPress Loads Scripts
```javascript
window.arcanovCSRF = {
    challenge: null,           // No challenge yet
    fingerprintingEnabled: true
}
```

### 2. JavaScript Fingerprinting
- Generate device fingerprint (Canvas, WebGL, Fonts, Screen, etc.)
- POST to `/wp-json/arcanov-security/v1/secure-handshake`
- Server responds with CSRF challenge token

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

### Layer 1: Fingerprint Blocker
- Ban ladder system (6 levels: 2min → 30 days → permanent)
- Strike escalation for violations

### Layer 2: Rate Limiter
- Grace period: 100 requests for new clients
- Normal limit: 20 requests per 60 seconds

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

### Smart Bypasses
- **Whitelisted IPs** - Skip all validation
- **Search Engine Bots** - Verified crawlers allowed
- **GET Requests** - Allowed but ban checking applies

### Session Management
- **Challenge Updates** - Fresh tokens via handshake
- **Fingerprint Stability** - One per browser session
- **Verification Caching** - 24-hour validity

---

## 🚫 What Gets Blocked

- **Headless browsers** (no user interactions)
- **Simple bots** (curl, wget - no JavaScript)
- **Form spam** (honeypot violations)
- **Rate limit abuse** (too many requests)
- **Malicious payloads** (SQL injection, XSS)
- **Timing anomalies** (too fast/slow submissions)
- **CSRF attacks** (missing/invalid tokens)

---

## ✅ What Gets Allowed

- **Normal users** with JavaScript enabled
- **Mobile browsers** (proper fingerprinting)
- **Privacy tools** (graceful fallbacks)
- **Accessibility tools** (don't interfere)
- **Legitimate crawlers** (Google, Bing, etc.)
- **Whitelisted sources** (trusted IPs/domains)

---

*Security philosophy: "If fingerprint fails, that's the point!"*