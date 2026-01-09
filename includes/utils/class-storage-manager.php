<?php
/**
 * Storage Manager
 * 
 * Universal storage system to replace PHP sessions
 * Uses database tables for persistent, reliable storage
 */
class Arcanov_Security_Storage_Manager {
    
    /**
     * Storage table name
     */
    private static $table_name = null;
    
    /**
     * Cached client ID for current request
     */
    private static $cached_client_id = null;
    
    /**
     * Initialize storage system
     */
    public static function init() {
        global $wpdb;
        
        if (self::$table_name === null) {
            self::$table_name = $wpdb->prefix . 'arcanov_security_storage';
        }
        
        // Clean expired entries (max once per 24 hours)
        self::cleanup_expired();
    }
    
    /**
     * Get client ID with caching to avoid excessive calls
     */
    private static function get_client_id_cached() {
        if (self::$cached_client_id === null) {
            self::$cached_client_id = Arcanov_Security_Client_Identifier::get_client_id();
        }
        return self::$cached_client_id;
    }
    
    /**
     * Store value
     * 
     * @param string $key Storage key
     * @param mixed $value Value to store
     * @param int $expiry Expiry time in seconds (default: 1 hour)
     * @param string $scope Storage scope (default: 'session')
     * @return bool Success
     */
    public static function set($key, $value, $expiry = 3600, $scope = 'session') {
        global $wpdb;
        self::init();
        
        $client_id = self::get_client_id_cached();
        $full_key = $scope . ':' . $client_id . ':' . $key;
        $expires_at = date('Y-m-d H:i:s', time() + $expiry);
        
        // Delete existing entry
        $wpdb->delete(
            self::$table_name,
            ['storage_key' => $full_key],
            ['%s']
        );
        
        // Insert new entry
        return $wpdb->insert(
            self::$table_name,
            [
                'storage_key' => $full_key,
                'storage_value' => maybe_serialize($value),
                'client_id' => $client_id,
                'scope' => $scope,
                'expires_at' => $expires_at,
                'created_at' => current_time('mysql')
            ],
            ['%s', '%s', '%s', '%s', '%s', '%s']
        ) !== false;
    }
    
    /**
     * Get value
     * 
     * @param string $key Storage key
     * @param mixed $default Default value if not found
     * @param string $scope Storage scope (default: 'session')
     * @return mixed Stored value or default
     */
    public static function get($key, $default = null, $scope = 'session') {
        global $wpdb;
        self::init();
        
        $client_id = self::get_client_id_cached();
        $full_key = $scope . ':' . $client_id . ':' . $key;

        // error_log("Getting storage key: " . $full_key);
        
        $result = $wpdb->get_var($wpdb->prepare(
            "SELECT storage_value FROM " . self::$table_name . "
             WHERE storage_key = %s 
             AND (expires_at IS NULL OR expires_at > NOW())",
            $full_key
        ));
        
        if ($result === null) {
            return $default;
        }
        
        return maybe_unserialize($result);
    }
    
    /**
     * Delete value
     * 
     * @param string $key Storage key
     * @param string $scope Storage scope (default: 'session')
     * @return bool Success
     */
    public static function delete($key, $scope = 'session') {
        global $wpdb;
        self::init();
        
        $client_id = self::get_client_id_cached();
        $full_key = $scope . ':' . $client_id . ':' . $key;
        
        return $wpdb->delete(
            self::$table_name,
            ['storage_key' => $full_key],
            ['%s']
        ) !== false;
    }
    
    /**
     * Check if key exists
     * 
     * @param string $key Storage key
     * @param string $scope Storage scope (default: 'session')
     * @return bool Exists
     */
    public static function exists($key, $scope = 'session') {
        global $wpdb;
        self::init();
        
        $client_id = self::get_client_id_cached();
        $full_key = $scope . ':' . $client_id . ':' . $key;
        
        $count = $wpdb->get_var($wpdb->prepare(
            "SELECT COUNT(*) FROM " . self::$table_name . "
             WHERE storage_key = %s 
             AND (expires_at IS NULL OR expires_at > NOW())",
            $full_key
        ));
        
        return $count > 0;
    }
    
    /**
     * Clear all entries for current client
     * 
     * @param string $scope Optional scope filter
     * @return bool Success
     */
    public static function clear($scope = null) {
        global $wpdb;
        self::init();
        
        $client_id = self::get_client_id_cached();
        
        if ($scope) {
            return $wpdb->delete(
                self::$table_name,
                [
                    'client_id' => $client_id,
                    'scope' => $scope
                ],
                ['%s', '%s']
            ) !== false;
        } else {
            return $wpdb->delete(
                self::$table_name,
                ['client_id' => $client_id],
                ['%s']
            ) !== false;
        }
    }
    
    /**
     * Get all entries for current client
     * 
     * @param string $scope Optional scope filter
     * @return array Entries
     */
    public static function get_all($scope = null) {
        global $wpdb;
        self::init();
        
        $client_id = self::get_client_id_cached();
        
        if ($scope) {
            $results = $wpdb->get_results($wpdb->prepare(
                "SELECT storage_key, storage_value FROM " . self::$table_name . "
                 WHERE client_id = %s 
                 AND scope = %s
                 AND (expires_at IS NULL OR expires_at > NOW())",
                $client_id,
                $scope
            ));
        } else {
            $results = $wpdb->get_results($wpdb->prepare(
                "SELECT storage_key, storage_value FROM " . self::$table_name . "
                 WHERE client_id = %s 
                 AND (expires_at IS NULL OR expires_at > NOW())",
                $client_id
            ));
        }
        
        $data = [];
        foreach ($results as $row) {
            // Extract key from full key (remove scope:client_id: prefix)
            $key_parts = explode(':', $row->storage_key, 3);
            $key = isset($key_parts[2]) ? $key_parts[2] : $row->storage_key;
            $data[$key] = maybe_unserialize($row->storage_value);
        }
        
        return $data;
    }
    
    /**
     * Clean up expired entries (max once per 24 hours)
     */
    private static function cleanup_expired() {
        // Check last cleanup time
        $last_cleanup = get_option('arcanov_security_storage_last_cleanup', 0);
        $now = time();
        
        // Cleanup max once per 6 hours (6 * 60 * 60 seconds)
        if (($now - $last_cleanup) < 6 * 60 * 60) {
            return 0;
        }
        
        global $wpdb;
        self::init_table_name();
        
        $deleted = $wpdb->query(
            "DELETE FROM " . self::$table_name . "
             WHERE expires_at IS NOT NULL 
             AND expires_at < NOW()"
        );
        
        // Update last cleanup time
        update_option('arcanov_security_storage_last_cleanup', $now);
        
        return $deleted;
    }
    
    /**
     * Initialize table name only (to avoid infinite loop)
     */
    private static function init_table_name() {
        global $wpdb;
        
        if (self::$table_name === null) {
            self::$table_name = $wpdb->prefix . 'arcanov_security_storage';
        }
    }
    
    /**
     * Create storage table
     */
    public static function create_table() {
        global $wpdb;
        
        $table_name = $wpdb->prefix . 'arcanov_security_storage';
        $charset_collate = $wpdb->get_charset_collate();
        
        $sql = "CREATE TABLE {$table_name} (
            id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
            storage_key VARCHAR(255) NOT NULL,
            storage_value LONGTEXT,
            client_id VARCHAR(64) NOT NULL,
            scope VARCHAR(50) NOT NULL DEFAULT 'session',
            expires_at DATETIME NULL,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (id),
            UNIQUE KEY unique_key (storage_key),
            INDEX idx_client_scope (client_id, scope),
            INDEX idx_expires (expires_at)
        ) {$charset_collate};";
        
        require_once(ABSPATH . 'wp-admin/includes/upgrade.php');
        dbDelta($sql);
    }
    
    /**
     * Reset cached client ID (when fingerprint updates)
     */
    public static function reset_client_id_cache() {
        self::$cached_client_id = null;
    }
    
    /**
     * Drop storage table
     */
    public static function drop_table() {
        global $wpdb;
        
        $table_name = $wpdb->prefix . 'arcanov_security_storage';
        $wpdb->query("DROP TABLE IF EXISTS {$table_name}");
    }
}