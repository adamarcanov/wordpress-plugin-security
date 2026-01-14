<?php
/**
 * Client Identifier
 * 
 * Client identification using fingerprint instead of IP+UserAgent
 */
class Arcanov_Security_Client_Identifier {
    /**
     * Flag to prevent infinite recursion
     */
    private static $is_calculating = false;

    /**
     * Get client ID with Cookie-based Transient persistence
     */
    public static function get_client_id() {
        if (self::$is_calculating) {
            return self::generate_emergency_fallback_id();
        }

        self::$is_calculating = true;

        try {
            // 1. Get browser ID from cookie (the anchor)
            $browser_id = $_COOKIE['arc_bid'] ?? 'no_cookie';
            $ip = self::get_client_ip();
            $ua = self::get_user_agent();

            // error_log("Calculating client ID for IP: $ip, UA: $ua, Browser ID: $browser_id");
            
            // 2. Create context key (IP + UA + Cookie)
            $context_key = 'arc_fp_' . md5($ip . $ua . $browser_id);

            // error_log("Context Key: $context_key");
            
            // 3. Check if this specific browser session has a full hash in memory
            $stored_id = get_transient($context_key);
            if ($stored_id) {
                // error_log("Stored ID from transient: " . ($stored_id ? $stored_id : 'none'));
                return $stored_id;
            }

            // 4. If no transient, check current request for JS data
            $full_id = self::get_full_fingerprint_from_request();
            if ($full_id) {
                // error_log("Full ID from request: $full_id");
                set_transient($context_key, $full_id, 12 * HOUR_IN_SECONDS);
                return $full_id;
            }

            // 5. Fallback: PHP-only hash
            $php_id = self::get_php_only_fingerprint();
            // error_log("PHP-only ID: $php_id");
            return $php_id;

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
        require_once ARCANOV_SECURITY_PATH . 'includes/class-whitelist-manager.php';
        
        $ip = self::get_client_ip();
        
        // Get fingerprint if available
        $fingerprint_hash = null;
        if (class_exists('Arcanov_Security_Client_Fingerprint')) {
            $cached_fingerprint = Arcanov_Security_Client_Fingerprint::get_cached_fingerprint();
            if ($cached_fingerprint) {
                $fingerprint_hash = $cached_fingerprint['hash'];
            }
        }
        
        return Arcanov_Security_Whitelist_Manager::is_whitelisted($ip, $fingerprint_hash);
    }
}