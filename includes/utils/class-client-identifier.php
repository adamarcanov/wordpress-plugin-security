<?php
/**
 * Client Identifier
 * 
 * Client identification using fingerprint instead of IP+UserAgent
 */
class Arcanov_Security_Client_Identifier {
    
    /**
     * Static cache for client_id per PHP execution
     */
    private static $client_id_cache = null;
    
    /**
     * Flag to prevent infinite recursion
     */
    private static $is_calculating = false;
    
    /**
     * Super cache to prevent any repetition
     */
    private static $super_cache_initialized = false;
    
    /**
     * Get client ID (fingerprint hash)
     * 
     * @return string Client ID
     */
    public static function get_client_id() {
        // Super cache - once per request lifecycle
        if (self::$super_cache_initialized && self::$client_id_cache) {
            return self::$client_id_cache;
        }
        
        // Cache check
        if (self::$client_id_cache !== null) {
            return self::$client_id_cache;
        }
        
        // Recursion protection
        if (self::$is_calculating) {
            return self::generate_emergency_fallback_id();
        }
        
        self::$is_calculating = true;
        self::$super_cache_initialized = true;
        
        try {
            // Try full fingerprint first
            $full_fingerprint = self::get_full_fingerprint_from_request();
            
            if ($full_fingerprint) {
                // error_log('Using full fingerprint: ' . $full_fingerprint);

                self::mark_as_verified_internal($full_fingerprint);
                self::$client_id_cache = $full_fingerprint;
                return $full_fingerprint;
            }
            
            // Fallback to PHP-only
            $php_fingerprint = self::get_php_only_fingerprint();
            self::mark_as_unverified($php_fingerprint);
            self::$client_id_cache = $php_fingerprint;

            // error_log('Using PHP-only fingerprint: ' . $php_fingerprint);
            return $php_fingerprint;
            
        } finally {
            self::$is_calculating = false;
        }
    }
    
    /**
     * Get full fingerprint from current request
     */
    private static function get_full_fingerprint_from_request() {
        // Check raw input for JSON data (REST API)
        $raw_input = file_get_contents('php://input');
        if ($raw_input) {
            $json_data = json_decode($raw_input, true);
            if ($json_data && isset($json_data['behavioral']['fingerprint'])) {
                return self::generate_universal_fingerprint($json_data['behavioral']['fingerprint']);
            }
        }
        
        // Check POST/GET for form data
        $behavioral = $_POST['behavioral'] ?? $_GET['behavioral'] ?? null;
        if ($behavioral && is_string($behavioral)) {
            $behavioral = json_decode($behavioral, true);
        }
        
        if ($behavioral && isset($behavioral['fingerprint'])) {
            return self::generate_universal_fingerprint($behavioral['fingerprint']);
        }
        
        return null;
    }
    
    /**
     * Get PHP-only fingerprint (fallback)
     */
    private static function get_php_only_fingerprint() {
        return Arcanov_Security_Client_Fingerprint::generate(null)['hash'];
    }
    
    /**
     * Generate universal fingerprint
     */
    private static function generate_universal_fingerprint($js_fingerprint) {
        return Arcanov_Security_Client_Fingerprint::generate($js_fingerprint)['hash'];
    }
    
    /**
     * Emergency fallback ID
     */
    private static function generate_emergency_fallback_id() {
        return hash('sha256', 'emergency_' . time() . '_' . mt_rand());
    }
    
    /**
     * Force update client ID (when fingerprint changes)
     */
    public static function force_update_client_id($new_client_id) {
        self::$client_id_cache = $new_client_id;
        Arcanov_Security_Storage_Manager::reset_client_id_cache();
    }
    
    /**
     * Mark client as verified (public)
     */
    public static function mark_as_verified($client_id) {
        Arcanov_Security_Storage_Manager::set(
            'verified_' . $client_id,
            true,
            86400,
            'verification'
        );
    }
    
    /**
     * Mark client as verified (internal)
     */
    private static function mark_as_verified_internal($client_id) {
        if (self::$is_calculating) {
            return;
        }
        
        Arcanov_Security_Storage_Manager::set(
            'verified_' . $client_id,
            true,
            86400,
            'verification'
        );
    }
    
    /**
     * Mark client as unverified
     */
    private static function mark_as_unverified($client_id) {
        if (self::$is_calculating) {
            return;
        }
        
        Arcanov_Security_Storage_Manager::set(
            'verified_' . $client_id,
            false,
            3600,
            'verification'
        );
    }
    
    /**
     * Reset all cache for next request cycle
     */
    public static function reset_all_cache() {
        self::$client_id_cache = null;
        self::$super_cache_initialized = false;
        self::$is_calculating = false;
    }
    
    /**
     * Check if client is verified
     */
    public static function is_verified($client_id = null) {
        if (!$client_id) {
            $client_id = self::get_client_id();
        }
        
        return Arcanov_Security_Storage_Manager::get(
            'verified_' . $client_id,
            false,
            'verification'
        );
    }
    
    /**
     * Get client IP address
     */
    public static function get_client_ip() {
        $ip_keys = [
            'HTTP_CF_CONNECTING_IP',
            'HTTP_X_FORWARDED_FOR',
            'HTTP_X_REAL_IP',
            'REMOTE_ADDR'
        ];
        
        foreach ($ip_keys as $key) {
            if (!empty($_SERVER[$key])) {
                $ip = $_SERVER[$key];
                if (strpos($ip, ',') !== false) {
                    $ips = explode(',', $ip);
                    $ip = trim($ips[0]);
                }
                if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
                    return $ip;
                }
            }
        }
        
        return $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
    }
    
    /**
     * Get user agent
     */
    public static function get_user_agent() {
        return $_SERVER['HTTP_USER_AGENT'] ?? '';
    }
    
    /**
     * Get accept language
     */
    public static function get_accept_language() {
        return $_SERVER['HTTP_ACCEPT_LANGUAGE'] ?? '';
    }
    
    /**
     * Get accept encoding
     */
    public static function get_accept_encoding() {
        return $_SERVER['HTTP_ACCEPT_ENCODING'] ?? '';
    }
    
    /**
     * Check if client is whitelisted
     */
    public static function is_whitelisted() {
        global $wpdb;
        
        $ip = self::get_client_ip();
        $count = $wpdb->get_var($wpdb->prepare(
            "SELECT COUNT(*) FROM {$wpdb->prefix}arcanov_security_whitelist 
             WHERE client_ip = %s",
            $ip
        ));
        
        return $count > 0;
    }
}