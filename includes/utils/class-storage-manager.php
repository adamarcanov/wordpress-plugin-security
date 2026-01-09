<?php
/**
 * Storage Manager
 * * Universal storage system to replace PHP sessions
 * Uses database tables created by Database_Manager
 */
class Arcanov_Security_Storage_Manager {
    
    private static $table_name = null;
    private static $cached_client_id = null;
    
    /**
     * Initialize storage system (Set table name)
     */
    public static function init() {
        global $wpdb;
        if (self::$table_name === null) {
            self::$table_name = $wpdb->prefix . 'arcanov_security_storage';
        }
    }
    
    /**
     * Get client ID with caching
     */
    private static function get_client_id_cached() {
        if (self::$cached_client_id === null) {
            self::$cached_client_id = Arcanov_Security_Client_Identifier::get_client_id();
        }
        return self::$cached_client_id;
    }
    
    /**
     * Store value
     * Uses REPLACE to handle updates automatically
     */
    public static function set($key, $value, $expiry = 3600, $scope = 'session') {
        global $wpdb;
        self::init();
        
        $client_id = self::get_client_id_cached();
        
        if (empty($client_id)) {
            return false;
        }

        // FIX CZASU: Używamy current_time('timestamp') żeby być zgodnym z czasem WP/MySQL
        $wp_now = current_time('timestamp');
        $expires_at = date('Y-m-d H:i:s', $wp_now + $expiry);
        $created_at = current_time('mysql');
        
        // Budujemy klucz złożony, tak jak w poprzedniej logice
        $full_key = $scope . ':' . $client_id . ':' . $key;

        // Używamy REPLACE - to zadziała zarówno na insert jak i update
        // Wymaga UNIQUE KEY w bazie (storage_key, client_id, scope) lub (storage_key)
        $result = $wpdb->replace(
            self::$table_name,
            [
                'storage_key'   => $full_key,
                'storage_value' => maybe_serialize($value),
                'client_id'     => $client_id,
                'scope'         => $scope,
                'expires_at'    => $expires_at,
                'created_at'    => $created_at
            ],
            ['%s', '%s', '%s', '%s', '%s', '%s']
        );
        
        if ($result === false) {
            error_log("ARCANOV STORAGE ERROR: " . $wpdb->last_error);
        }

        return $result !== false;
    }
    
    /**
     * Get value
     */
    public static function get($key, $default = null, $scope = 'session') {
        global $wpdb;
        self::init();
        
        $client_id = self::get_client_id_cached();
        $full_key = $scope . ':' . $client_id . ':' . $key;
        
        // Pobieramy aktualny czas w formacie MySQL do porównania
        $mysql_now = current_time('mysql');

        $result = $wpdb->get_var($wpdb->prepare(
            "SELECT storage_value FROM " . self::$table_name . "
             WHERE storage_key = %s 
             AND (expires_at IS NULL OR expires_at > %s)
             LIMIT 1",
            $full_key,
            $mysql_now
        ));
        
        if ($result === null) {
            return $default;
        }
        
        return maybe_unserialize($result);
    }
    
    /**
     * Delete value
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
     */
    public static function exists($key, $scope = 'session') {
        global $wpdb;
        self::init();
        
        $client_id = self::get_client_id_cached();
        $full_key = $scope . ':' . $client_id . ':' . $key;
        $mysql_now = current_time('mysql');
        
        $id = $wpdb->get_var($wpdb->prepare(
            "SELECT id FROM " . self::$table_name . "
             WHERE storage_key = %s 
             AND (expires_at IS NULL OR expires_at > %s)
             LIMIT 1",
            $full_key,
            $mysql_now
        ));
        
        return $id !== null;
    }
    
    /**
     * Clear all entries for current client
     */
    public static function clear($scope = null) {
        global $wpdb;
        self::init();
        
        $client_id = self::get_client_id_cached();
        
        $where = ['client_id' => $client_id];
        $where_format = ['%s'];
        
        if ($scope) {
            $where['scope'] = $scope;
            $where_format[] = '%s';
        }
        
        return $wpdb->delete(self::$table_name, $where, $where_format) !== false;
    }
    
    /**
     * Get all entries for current client
     */
    public static function get_all($scope = null) {
        global $wpdb;
        self::init();
        
        $client_id = self::get_client_id_cached();
        $mysql_now = current_time('mysql');
        
        if ($scope) {
            $results = $wpdb->get_results($wpdb->prepare(
                "SELECT storage_key, storage_value FROM " . self::$table_name . "
                 WHERE client_id = %s 
                 AND scope = %s
                 AND (expires_at IS NULL OR expires_at > %s)",
                $client_id,
                $scope,
                $mysql_now
            ));
        } else {
            $results = $wpdb->get_results($wpdb->prepare(
                "SELECT storage_key, storage_value FROM " . self::$table_name . "
                 WHERE client_id = %s 
                 AND (expires_at IS NULL OR expires_at > %s)",
                $client_id,
                $mysql_now
            ));
        }
        
        $data = [];
        foreach ($results as $row) {
            // Próbujemy wyciągnąć czysty klucz z full_key
            $key_parts = explode(':', $row->storage_key, 3);
            $key = isset($key_parts[2]) ? $key_parts[2] : $row->storage_key;
            $data[$key] = maybe_unserialize($row->storage_value);
        }
        
        return $data;
    }
    
    /**
     * Helper to reset internal caches
     */
    public static function reset_client_id_cache() {
        self::$cached_client_id = null;
    }
}