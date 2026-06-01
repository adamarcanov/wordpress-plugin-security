to add: init weight of 'Security Plugin Tables' without data is 0.76 MB

## admin actions
* admin_plugin_activated
* admin_plugin_deactivated
* admin_settings_changed
* admin_search_bots_update
* admin_whitelist_added
* admin_whitelist_removed
* admin_manual_unban
* admin_ban_deleted

## clearing admin actions with WP CLI
```
# Cleanup by time
wp arcanov admin-actions cleanup --days=90
wp arcanov admin-actions cleanup --days=30
wp arcanov admin-actions cleanup --days=365

# Targeted deletion
wp arcanov admin-actions delete --id=123
wp arcanov admin-actions delete --user=john_doe
wp arcanov admin-actions delete --type=admin_settings_changed

# Nuclear options
wp arcanov admin-actions purge --yes
wp arcanov admin-actions reset --yes --force

# Info & export
wp arcanov admin-actions stats
wp arcanov admin-actions list --days=7
wp arcanov admin-actions export --format=csv --file=admin_actions.csv

# Safety
wp arcanov admin-actions cleanup --days=30 --dry-run
wp arcanov admin-actions backup --file=backup.sql
```

## client actions
```
# Blocking & Bans
ip_blocked
strike_added

# Rate Limiting  
rate_limit_exceeded
fingerprint_rate_limit_exceeded

# Security Layers
csrf_validation_failed
honeypot_filled
form_too_fast
no_user_interaction

# Threat Detection
threat_detected
sql_injection
xss_attempt
path_traversal
command_injection

# Fingerprinting
fingerprint_established
fingerprint_security_passed
fingerprint_suspicious_ua
fingerprint_duplicate

# System Events
unified_security_passed
unverified_blocked_rest_api
unverified_blocked_direct_post

# Maintenance
database_cleanup
```

## plugin version change after changes
po każdej zmianie trzeba aktualizować ARCANOV_SECURITY_VERSION

szczególnie jak chodzi o .js bo te pliki mają doklejaną tą ?ver=


## security cleaner:
```
DELETE FROM wp_arcanov_security_log;
DELETE FROM wp_arcanov_security_bans; 
DELETE FROM wp_arcanov_security_rate_limits;
DELETE FROM wp_arcanov_security_whitelist;
DELETE FROM wp_arcanov_security_fingerprints;
DELETE FROM wp_arcanov_security_storage;
DELETE FROM wp_arcanov_security_threat_details;

DELETE FROM wp_options WHERE option_name LIKE '_transient_arc_fp_%';
DELETE FROM wp_options WHERE option_name LIKE '_transient_timeout_arc_fp_%';

DELETE FROM wp_options WHERE option_name LIKE '_transient_arc_cleanup_%';
DELETE FROM wp_options WHERE option_name LIKE '_transient_timeout_arc_cleanup_%';

DELETE FROM wp_options WHERE option_name LIKE '_transient_arc_%';
DELETE FROM wp_options WHERE option_name LIKE '_transient_timeout_arc_%';

DELETE FROM wp_options WHERE option_name LIKE 'arcanov_client_cache_%';

ALTER TABLE wp_arcanov_security_log AUTO_INCREMENT = 1;
ALTER TABLE wp_arcanov_security_bans AUTO_INCREMENT = 1;
ALTER TABLE wp_arcanov_security_rate_limits AUTO_INCREMENT = 1;
ALTER TABLE wp_arcanov_security_whitelist AUTO_INCREMENT = 1;
ALTER TABLE wp_arcanov_security_fingerprints AUTO_INCREMENT = 1;
ALTER TABLE wp_arcanov_security_storage AUTO_INCREMENT = 1;
ALTER TABLE wp_arcanov_security_threat_details AUTO_INCREMENT = 1;
```

## security test
```
/wp-json/wp/v2/users
```

```
curl -X POST http://twoja-domena.com/wp-admin/admin-ajax.php \
  -d "action=test" \
  -H "User-Agent: TestBot/1.0"
```

```
curl http://twoja-domena.com/wp-json/wp/v2/posts \
  -H "User-Agent: curl/7.68.0"
```

```
curl -X POST http://twoja-domena.com/wp-json/arcanov-security/v1/secure-handshake \
  -d "action=test" \
  -H "User-Agent: TestBot/1.0"
```

```
curl -X POST http://twoja-domena.com/wp-json/arcanov-security/v1/secure-handshake \
  -H "Content-Type: application/json" \
  -H "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36" \
  -d '{
    "behavioral": {
      "fingerprint": {
        "screen": "1920x1080",
        "availScreen": "1920x1040", 
        "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
        "language": "en-US",
        "platform": "Win32",
        "hardwareConcurrency": 8,
        "deviceMemory": 8,
        "canvas": "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8/5+hHgAHggJ/PchI7wAAAABJRU5ErkJggg==",
        "webgl": {
          "vendor": "Google Inc. (Intel)",
          "renderer": "ANGLE (Intel, Intel(R) UHD Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)"
        },
        "audio": "124.04344968475198",
        "fonts": "Arial,Helvetica,Times New Roman",
        "timezone": "America/New_York", 
        "timezoneOffset": -300,
        "touchSupport": false,
        "maxTouchPoints": 0,
        "cookieEnabled": true,
        "localStorage": true,
        "sessionStorage": true,
        "indexedDB": true
      }
    }
  }'
```

```
node simulate-handshake.js http://twoja-domena.com
```