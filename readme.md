## plugin version change after changes
po każdej zmianie trzeba aktualizować ARCANOV_SECURITY_VERSION

szczególnie jak chodzi o .js bo te pliki mają doklejaną tą ?ver=


## security cleaner:

```
DELETE FROM wp_arcanov_security_bans;
DELETE FROM wp_arcanov_security_fingerprints;

DELETE FROM wp_arcanov_security_log;DELETE FROM wp_arcanov_security_rate_limits;DELETE FROM wp_arcanov_security_storage;DELETE FROM wp_options WHERE option_name LIKE '_transient_arc_fp_%';DELETE FROM wp_options WHERE option_name LIKE '_transient_timeout_arc_fp_%';
```

```
DROP TABLE wp_arcanov_security_storage;
```

## security test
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