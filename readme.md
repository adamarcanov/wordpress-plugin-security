## plugin version change after changes
po każdej zmianie trzeba aktualizować ARCANOV_SECURITY_VERSION

szczególnie jak chodzi o .js bo te pliki mają doklejaną tą ?ver=


## security cleaner:

```
DELETE FROM wp_arcanov_security_log;DELETE FROM wp_arcanov_security_bans;DELETE FROM wp_arcanov_security_rate_limits;DELETE FROM wp_arcanov_security_fingerprints;DELETE FROM wp_arcanov_security_storage;DELETE FROM wp_options WHERE option_name LIKE '_transient_arc_fp_%';DELETE FROM wp_options WHERE option_name LIKE '_transient_timeout_arc_fp_%';
```

```
DROP TABLE wp_arcanov_security_storage;
```

## security test
```
curl -X POST https://twoja-domena.com/wp-admin/admin-ajax.php \
  -d "action=test" \
  -H "User-Agent: TestBot/1.0"
```

```
curl https://twoja-domena.com/wp-json/wp/v2/posts \
  -H "User-Agent: curl/7.68.0"
```

```
curl -X POST https://twoja-domena.com/wp-json/arcanov-security/v1/secure-handshake \
  -d "action=test" \
  -H "User-Agent: TestBot/1.0"
```
