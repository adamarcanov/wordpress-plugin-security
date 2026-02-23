<?php
/**
 * Database Manager
 * 
 * Creates and manages all database tables for security plugin
 */
class Arcanov_Security_Database_Manager {
    
    /**
     * Create all security tables
     */
    public static function create_tables() {
        global $wpdb;
        $charset_collate = $wpdb->get_charset_collate();
        
        require_once(ABSPATH . 'wp-admin/includes/upgrade.php');
        
        // Table 1: Security Log
        $table_log = $wpdb->prefix . 'arcanov_security_log';
        $sql_log = "CREATE TABLE {$table_log} (
            id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
            event_type VARCHAR(50) NOT NULL,
            severity ENUM('info','low','medium','high','critical') DEFAULT 'medium',
            message TEXT,
            event_data JSON,
            client_id VARCHAR(64),
            client_ip VARCHAR(45),
            user_agent VARCHAR(255),
            fingerprint_hash VARCHAR(64),
            is_verified BOOLEAN DEFAULT FALSE,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (id),
            INDEX idx_event_type (event_type),
            INDEX idx_severity (severity),
            INDEX idx_client_id (client_id),
            INDEX idx_verified (is_verified),
            INDEX idx_created_at (created_at)
        ) {$charset_collate};";
        dbDelta($sql_log);
        
        // Table 2: Security Bans
        $table_bans = $wpdb->prefix . 'arcanov_security_bans';
        $sql_bans = "CREATE TABLE {$table_bans} (
            id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
            client_id VARCHAR(64),
            client_ip VARCHAR(45),
            fingerprint_hash VARCHAR(64),
            ban_type ENUM('temporary','permanent') DEFAULT 'temporary',
            ban_level TINYINT UNSIGNED DEFAULT 1,
            reason VARCHAR(100),
            ban_reason TEXT,
            action_type VARCHAR(50),
            expires_at DATETIME,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            block_type ENUM('endpoint','full') DEFAULT 'endpoint',
            ban_scope ENUM('client','ip') DEFAULT 'client',
            banned_value VARCHAR(255),
            created_by BIGINT UNSIGNED,
            user_agent VARCHAR(255),
            PRIMARY KEY (id),
            INDEX idx_client_id (client_id),
            INDEX idx_fingerprint (fingerprint_hash),
            INDEX idx_expires (expires_at),
            INDEX idx_active (client_id, expires_at),
            INDEX idx_banned_value (banned_value, ban_scope),
            INDEX idx_block_type (block_type)
        ) {$charset_collate};";
        dbDelta($sql_bans);
        
        // Table 3: Rate Limits
        $table_rate = $wpdb->prefix . 'arcanov_security_rate_limits';
        $sql_rate = "CREATE TABLE {$table_rate} (
            id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
            client_id VARCHAR(64) NOT NULL,
            fingerprint_hash VARCHAR(64),
            action_type VARCHAR(50) NOT NULL,
            endpoint VARCHAR(255),
            request_count INT UNSIGNED DEFAULT 1,
            total_requests_lifetime INT UNSIGNED DEFAULT 1,
            window_start DATETIME NOT NULL,
            last_request DATETIME DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (id),
            UNIQUE KEY unique_client_action (client_id, action_type, window_start),
            INDEX idx_fingerprint (fingerprint_hash),
            INDEX idx_window (window_start)
        ) {$charset_collate};";
        dbDelta($sql_rate);
        
        // Table 4: Whitelist (Multi-type: IP, Domain, Fingerprint)
        $table_whitelist = $wpdb->prefix . 'arcanov_security_whitelist';
        $sql_whitelist = "CREATE TABLE {$table_whitelist} (
            id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
            whitelist_type ENUM('ip','fingerprint') DEFAULT 'ip',
            whitelist_value VARCHAR(255) NOT NULL,
            client_ip VARCHAR(45),
            fingerprint_hash VARCHAR(64),
            reason VARCHAR(255),
            added_by BIGINT UNSIGNED,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (id),
            UNIQUE KEY unique_whitelist_entry (whitelist_type, whitelist_value),
            INDEX idx_type (whitelist_type),
            INDEX idx_fingerprint (fingerprint_hash),
            INDEX idx_ip (client_ip)
        ) {$charset_collate};";
        dbDelta($sql_whitelist);
        
        // Table 5: Fingerprints (detailed storage)
        $table_fingerprints = $wpdb->prefix . 'arcanov_security_fingerprints';
        $sql_fingerprints = "CREATE TABLE {$table_fingerprints} (
            id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
            fingerprint_hash VARCHAR(64) NOT NULL,
            client_id VARCHAR(64) NOT NULL,
            client_ip VARCHAR(45) NOT NULL,
            session_id VARCHAR(255) DEFAULT NULL,
            fingerprint_data JSON,
            first_seen DATETIME DEFAULT CURRENT_TIMESTAMP,
            last_seen DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
            request_count INT UNSIGNED DEFAULT 1,
            is_verified TINYINT(1) DEFAULT 0,
            PRIMARY KEY (id),
            UNIQUE KEY unique_fingerprint (fingerprint_hash),
            INDEX idx_client_id (client_id),
            INDEX idx_ip (client_ip),
            INDEX idx_session (session_id),
            INDEX idx_last_seen (last_seen),
            INDEX idx_verified (is_verified)
        ) {$charset_collate};";
        dbDelta($sql_fingerprints);
        
        // Table 6: Storage (replaces PHP sessions)
        $table_storage = $wpdb->prefix . 'arcanov_security_storage';
        $sql_storage = "CREATE TABLE {$table_storage} (
            id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
            storage_key VARCHAR(255) NOT NULL,
            storage_value LONGTEXT,
            client_id VARCHAR(64) NOT NULL,
            scope VARCHAR(50) NOT NULL DEFAULT 'session',
            expires_at DATETIME NULL,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (id),
            UNIQUE KEY unique_storage_key (storage_key),
            INDEX idx_client_id (client_id),
            INDEX idx_scope (scope)
        ) {$charset_collate};";
        dbDelta($sql_storage);
        
        // Table 7: Threat Details (detailed threat information)
        $table_threat_details = $wpdb->prefix . 'arcanov_security_threat_details';
        $sql_threat_details = "CREATE TABLE {$table_threat_details} (
            id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
            log_id BIGINT UNSIGNED NOT NULL,
            request_method VARCHAR(10),
            request_headers JSON,
            full_payload TEXT,
            matched_patterns JSON,
            parameter_name VARCHAR(255),
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (id),
            INDEX idx_log_id (log_id),
            INDEX idx_created_at (created_at)
        ) {$charset_collate};";
        dbDelta($sql_threat_details);
        
        // Table 6: Search Bots Configuration
        $table_search_bots = $wpdb->prefix . 'arcanov_security_search_bots';
        $sql_search_bots = "CREATE TABLE {$table_search_bots} (
            id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
            bot_name VARCHAR(100) NOT NULL,
            domain VARCHAR(255) NOT NULL,
            description VARCHAR(255),
            is_enabled TINYINT(1) DEFAULT 1,
            is_default TINYINT(1) DEFAULT 1,
            added_by BIGINT UNSIGNED,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            updated_at DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
            PRIMARY KEY (id),
            UNIQUE KEY unique_bot_domain (domain),
            INDEX idx_enabled (is_enabled),
            INDEX idx_default (is_default)
        ) {$charset_collate};";
        dbDelta($sql_search_bots);
        
        // Add optimized indexes for performance
        self::add_performance_indexes();
        
        // Update version
        update_option('arcanov_security_db_version', ARCANOV_SECURITY_VERSION);
    }
    
    /**
     * Add performance indexes for optimized queries
     */
    private static function add_performance_indexes() {
        global $wpdb;
        
        // Performance indexes for 60-day rolling window queries
        $indexes = [
            // Logs table - optimized for client analytics
            "CREATE INDEX IF NOT EXISTS idx_log_client_date ON {$wpdb->prefix}arcanov_security_log(client_id, created_at)",
            "CREATE INDEX IF NOT EXISTS idx_log_date_severity ON {$wpdb->prefix}arcanov_security_log(created_at, severity)",
            
            // Fingerprints table - optimized for last_seen queries  
            "CREATE INDEX IF NOT EXISTS idx_fingerprint_last_seen ON {$wpdb->prefix}arcanov_security_fingerprints(last_seen)",
            
            // Bans table - optimized for active ban lookups
            "CREATE INDEX IF NOT EXISTS idx_ban_client_expires ON {$wpdb->prefix}arcanov_security_bans(client_id, expires_at)",
            "CREATE INDEX IF NOT EXISTS idx_ban_created ON {$wpdb->prefix}arcanov_security_bans(created_at)",
            
            // Rate limits table - optimized for window queries
            "CREATE INDEX IF NOT EXISTS idx_rate_client_window ON {$wpdb->prefix}arcanov_security_rate_limits(client_id, window_start)",
            
            // Storage table - optimized for cleanup
            "CREATE INDEX IF NOT EXISTS idx_storage_expires ON {$wpdb->prefix}arcanov_security_storage(expires_at)",
            
            // Threat details table - optimized for log lookups
            "CREATE INDEX IF NOT EXISTS idx_threat_details_log ON {$wpdb->prefix}arcanov_security_threat_details(log_id, created_at)"
        ];
        
        foreach ($indexes as $index_sql) {
            $wpdb->query($index_sql);
        }
    }
    
    /**
     * Drop all security tables (for complete uninstall)
     */
    public static function drop_tables() {
        global $wpdb;
        
        $tables = [
            $wpdb->prefix . 'arcanov_security_log',
            $wpdb->prefix . 'arcanov_security_bans',
            $wpdb->prefix . 'arcanov_security_rate_limits',
            $wpdb->prefix . 'arcanov_security_whitelist',
            $wpdb->prefix . 'arcanov_security_fingerprints',
            $wpdb->prefix . 'arcanov_security_storage',
            $wpdb->prefix . 'arcanov_security_threat_details'
        ];
        
        foreach ($tables as $table) {
            $wpdb->query("DROP TABLE IF EXISTS {$table}");
        }
        
        delete_option('arcanov_security_db_version');
    }
    
    /**
     * Check and run database migrations if needed
     * Called automatically on plugin load
     */
    public static function maybe_migrate() {
        $db_version = get_option('arcanov_security_db_version', '0.0.0');
        $current_version = ARCANOV_SECURITY_VERSION;

        // error_log( 'db version ' . $db_version . ' | current version ' . $current_version );

        if (version_compare($db_version, $current_version, '<')) {
            // Version changed - run create_tables() to update schema
            self::create_tables();

            // Run specific migrations
            // self::migrate_storage_unique_key();

            // Update database version
            update_option('arcanov_security_db_version', $current_version);

            error_log("Arcanov Security: Database schema updated from {$db_version} to {$current_version}");
        }
    }

    /**
     * Migration: Fix storage table UNIQUE KEY
     *
     * Problem: UNIQUE KEY (storage_key, client_id, scope) allows duplicates
     * because storage_key already contains client_id in the string.
     *
     * Solution: Use UNIQUE KEY (storage_key) only, since storage_key format is:
     * "{scope}:{client_id}:{key}" which is already globally unique.
     */
    // private static function migrate_storage_unique_key() {
    //     global $wpdb;
    //     $table_storage = $wpdb->prefix . 'arcanov_security_storage';

    //     // Check if old unique key exists
    //     $old_key_exists = $wpdb->get_var("
    //         SELECT COUNT(*)
    //         FROM information_schema.statistics
    //         WHERE table_schema = DATABASE()
    //         AND table_name = '{$table_storage}'
    //         AND index_name = 'unique_storage_entry'
    //         AND seq_in_index = 3
    //     ");

    //     if ($old_key_exists > 0) {
    //         // Old 3-column unique key exists - needs migration
    //         error_log("ARCANOV MIGRATION: Fixing storage table UNIQUE KEY...");

    //         // Step 1: Drop old unique key
    //         $wpdb->query("ALTER TABLE {$table_storage} DROP INDEX unique_storage_entry");

    //         // Step 2: Clean up duplicates before adding new constraint
    //         // Keep only the most recent record for each storage_key
    //         $wpdb->query("
    //             DELETE s1 FROM {$table_storage} s1
    //             INNER JOIN {$table_storage} s2
    //             WHERE s1.storage_key = s2.storage_key
    //             AND s1.id < s2.id
    //         ");

    //         // Step 3: Add new unique key (storage_key only)
    //         $wpdb->query("ALTER TABLE {$table_storage} ADD UNIQUE KEY unique_storage_key (storage_key)");

    //         $remaining_records = $wpdb->get_var("SELECT COUNT(*) FROM {$table_storage}");
    //         error_log("ARCANOV MIGRATION: Storage table fixed. Remaining records: {$remaining_records}");
    //     }
    // }
    /**
     * Trim url_stats in all fingerprint records to last 50 URLs
     *
     * @return int Number of records updated
     */
    public static function trim_url_stats() {
        global $wpdb;

        $records = $wpdb->get_results(
            "SELECT fingerprint_hash, fingerprint_data
             FROM {$wpdb->prefix}arcanov_security_fingerprints
             WHERE fingerprint_data IS NOT NULL"
        );

        $updated = 0;

        foreach ($records as $record) {
            $data = json_decode($record->fingerprint_data, true);

            if (empty($data['url_stats']) || count($data['url_stats']) <= 50) {
                continue;
            }

            // Keep first 50 entries (most recent first = chronological order)
            $data['url_stats'] = array_slice($data['url_stats'], 0, 50, true);

            $wpdb->update(
                $wpdb->prefix . 'arcanov_security_fingerprints',
                ['fingerprint_data' => json_encode($data)],
                ['fingerprint_hash' => $record->fingerprint_hash],
                ['%s'],
                ['%s']
            );

            $updated++;
        }

        return $updated;
    }

    /**
     * Purge all storage records with scope 'fingerprint' - no longer used
     *
     * @return int Number of records deleted
     */
    public static function purge_fingerprint_scope() {
        global $wpdb;

        return (int) $wpdb->delete(
            $wpdb->prefix . 'arcanov_security_storage',
            ['scope' => 'fingerprint'],
            ['%s']
        );
    }

    /**
     * Purge unverified fingerprint records that have no active ban
     *
     * @return int Number of records deleted
     */
    public static function purge_unverified_fingerprints() {
        global $wpdb;

        return (int) $wpdb->query(
            "DELETE f FROM {$wpdb->prefix}arcanov_security_fingerprints f
             LEFT JOIN {$wpdb->prefix}arcanov_security_bans b ON f.fingerprint_hash = b.client_id
             WHERE f.is_verified = 0
             AND b.id IS NULL"
        );
    }

    public static function cleanup_old_records() {
        global $wpdb;
        
        // Get log retention setting from panel (default 7 days)
        $log_retention_days = (int) get_option('arcanov_security_log_retention_days', 7);
        $security_retention_days = 90; // Fixed 90 days for security events
        
        // $log_retention_days = 0.000694444; // 1min for testing
        // $security_retention_days = 0.000694444; // 1min for testing
        
        // 1. NOISE CLEANUP - Delete info/low severity logs based on panel setting
        $deleted_noise = $wpdb->query($wpdb->prepare(
            "DELETE FROM {$wpdb->prefix}arcanov_security_log 
             WHERE severity IN ('info', 'low', 'medium') 
             AND created_at < DATE_SUB(NOW(), INTERVAL %d DAY)",
            $log_retention_days
        ));
        
        // 2. SECURITY EVENTS - Delete medium/high/critical after 90 days (fixed)
        $deleted_security = $wpdb->query($wpdb->prepare(
            "DELETE FROM {$wpdb->prefix}arcanov_security_log 
             WHERE severity IN ('high', 'critical') 
             AND created_at < DATE_SUB(NOW(), INTERVAL %d DAY)",
            $security_retention_days
        ));
        
        // 3. SMART RATE LIMITS CLEANUP - Only for non-banned clients
        $deleted_rates = $wpdb->query($wpdb->prepare(
            "DELETE r FROM {$wpdb->prefix}arcanov_security_rate_limits r
             WHERE r.window_start < DATE_SUB(NOW(), INTERVAL %d DAY)
             AND NOT EXISTS (
                 SELECT 1 FROM {$wpdb->prefix}arcanov_security_bans b 
                 WHERE b.client_id = r.client_id 
                 AND (b.expires_at IS NULL OR b.expires_at > NOW())
             )",
            7
        ));
        
        // 4. EXPIRED TEMPORARY BANS - Keep for 90 days after expiry (for history/decay)
        $deleted_bans = $wpdb->query($wpdb->prepare(
            "DELETE FROM {$wpdb->prefix}arcanov_security_bans 
             WHERE ban_type = 'temporary' 
             AND expires_at IS NOT NULL 
             AND expires_at < DATE_SUB(NOW(), INTERVAL %d DAY)",
            $security_retention_days
        ));
        
        // 5. EXPIRED STORAGE ENTRIES - Clean immediately
        $deleted_storage = $wpdb->query(
            "DELETE FROM {$wpdb->prefix}arcanov_security_storage 
             WHERE expires_at IS NOT NULL 
             AND expires_at < NOW()"
        );
        
        // 6. THREAT DETAILS - Follow same policy as security logs (90 days)
        $deleted_threat_details = $wpdb->query($wpdb->prepare(
            "DELETE FROM {$wpdb->prefix}arcanov_security_threat_details 
             WHERE created_at < DATE_SUB(NOW(), INTERVAL %d DAY)",
            $security_retention_days
        ));
        
        // Log cleanup results
        Arcanov_Security_Logger::log(
            'database_cleanup',
            'Smart database cleanup completed',
            'info',
            [
                'noise_logs_deleted' => $deleted_noise,
                'security_logs_deleted' => $deleted_security,
                'rates_deleted' => $deleted_rates,
                'bans_deleted' => $deleted_bans, 
                'storage_deleted' => $deleted_storage,
                'threat_details_deleted' => $deleted_threat_details,
                'log_retention_days' => $log_retention_days,
                'security_retention_days' => $security_retention_days
            ]
        );
        
        return [
            'noise_logs' => $deleted_noise,
            'security_logs' => $deleted_security,
            'rates' => $deleted_rates,
            'bans' => $deleted_bans,
            'storage' => $deleted_storage,
            'threat_details' => $deleted_threat_details
        ];
    }
}