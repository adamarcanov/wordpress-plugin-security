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