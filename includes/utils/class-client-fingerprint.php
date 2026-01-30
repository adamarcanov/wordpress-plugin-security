<?php
/**
 * Client Fingerprint
 * 
 * Universal fingerprinting system (JS + PHP data, without IP)
 */
class Arcanov_Security_Client_Fingerprint {

    /**
     * Centralized cookie helper - DRY approach for browser ID cookie setting
     * 
     * @param bool $force_new Force creation of new cookie even if one exists
     * @return string Browser ID (existing or newly created)
     */
    public static function ensure_browser_cookie($force_new = false) {
        $browser_id = $_COOKIE['arc_bid'] ?? null;
        
        if (!$browser_id || $force_new) {
            $browser_id = bin2hex(random_bytes(16));
            
            $is_secure = is_ssl(); 
            $cookie_domain = $_SERVER['HTTP_HOST'] ?? '';
            if (strpos($cookie_domain, ':') !== false) {
                $cookie_domain = explode(':', $cookie_domain)[0];
            }

            setcookie('arc_bid', $browser_id, [
                'expires' => time() + (30 * DAY_IN_SECONDS), // Long lived
                'path' => '/',
                'domain' => $cookie_domain,
                'secure' => $is_secure,
                'httponly' => true,
                'samesite' => $is_secure ? 'None' : 'Lax',
            ]);
            
            // Set in $_COOKIE for this request
            $_COOKIE['arc_bid'] = $browser_id;
            
            error_log("COOKIE HELPER - " . ($force_new ? "FORCED" : "NEW") . " cookie created: " . substr($browser_id, 0, 8) . "...");
        }
        
        return $browser_id;
    }
    
    /**
     * Pending PHP record ID for post-handshake cleanup
     */
    private static $pending_php_record_id = null;
    
    /**
     * Generate universal fingerprint from request data
     * 
     * @param array $frontend_data Fingerprint data from JavaScript
     * @param bool $auto_store Automatically store in database
     * @return array Fingerprint hash and components
     */
    /**
     * Global cache to prevent multiple generations per request
     */
    private static $global_fingerprint_cache = [];
    
    public static function generate($frontend_data = null, $auto_store = true) {
        // Create cache key based on input data
        $cache_key = $frontend_data ? hash('sha256', json_encode($frontend_data)) : 'php_fallback';
        
        // Check global cache first
        if (isset(self::$global_fingerprint_cache[$cache_key])) {
            return self::$global_fingerprint_cache[$cache_key];
        }
        
        if ($frontend_data) {
            // Use only stable frontend components
            $stable_components = [
                'screen' => $frontend_data['screen'] ?? '',
                'availScreen' => $frontend_data['availScreen'] ?? '',
                'browserName' => $frontend_data['browserName'] ?? '',
                'browserVersion' => $frontend_data['browserVersion'] ?? '',
                'userAgent' => $frontend_data['userAgent'] ?? '',
                'language' => $frontend_data['language'] ?? '',
                'platform' => $frontend_data['platform'] ?? '',
                'hardwareConcurrency' => $frontend_data['hardwareConcurrency'] ?? 0,
                'deviceMemory' => $frontend_data['deviceMemory'] ?? 0,
                'canvas' => $frontend_data['canvas'] ?? '',
                'webgl' => $frontend_data['webgl'] ?? null,
                'audio' => $frontend_data['audio'] ?? '',
                'fonts' => $frontend_data['fonts'] ?? '',
                'timezone' => $frontend_data['timezone'] ?? '',
                'timezoneOffset' => $frontend_data['timezoneOffset'] ?? 0,
                'touchSupport' => $frontend_data['touchSupport'] ?? false,
                'maxTouchPoints' => $frontend_data['maxTouchPoints'] ?? 0,
                'cookieEnabled' => $frontend_data['cookieEnabled'] ?? false,
                'localStorage' => $frontend_data['localStorage'] ?? false,
                'sessionStorage' => $frontend_data['sessionStorage'] ?? false,
                'indexedDB' => $frontend_data['indexedDB'] ?? false
            ];
            
            $components = $stable_components;
        } else {
            // Fallback: Use server-side data (PHP-only fingerprint)
            $components = [
                'user_agent' => Arcanov_Security_Client_Identifier::get_user_agent(),
                'fallback' => 'php_only_fingerprint'
            ];
        }
        
        // Remove empty/null values before hashing
        $components = array_filter($components, function($value) {
            return $value !== null && $value !== '';
        });

        // error_log('Fingerprint components: ' . print_r($components, true));
        
        // Generate hash
        $fingerprint_hash = hash('sha256', json_encode($components));
        
        // Cache the result globally
        $result = [
            'hash' => $fingerprint_hash,
            'components' => $components
        ];
        self::$global_fingerprint_cache[$cache_key] = $result;
        
        // Auto-store if requested
        if ($auto_store) {
            $is_js_fingerprint = $frontend_data !== null;
            self::store($fingerprint_hash, $components, $is_js_fingerprint);
            
            // Cache fingerprint for this session
            self::cache_fingerprint($fingerprint_hash, $result);
        }
        
        return [
            'hash' => $fingerprint_hash,
            'components' => $components
        ];
    }
    
    /**
     * Update URL analytics in fingerprint_data
     *
     * @param array $current_data Current fingerprint_data (decoded)
     * @param string $request_uri Current request URI
     * @param string $request_method Current request method (GET/POST)
     * @return array Updated fingerprint_data
     */
    private static function update_url_analytics($current_data, $request_uri, $request_method) {
        // Initialize url_stats if not exists
        if (!isset($current_data['url_stats']) || !is_array($current_data['url_stats'])) {
            $current_data['url_stats'] = [];
        }

        // Increment count for this URL
        if (!isset($current_data['url_stats'][$request_uri])) {
            $current_data['url_stats'][$request_uri] = 1;
        } else {
            $current_data['url_stats'][$request_uri]++;
        }

        // Update last URL and method
        $current_data['last_url'] = $request_uri;
        $current_data['last_method'] = $request_method;

        return $current_data;
    }

    /**
     * Store fingerprint in database
     *
     * @param string $fingerprint_hash Fingerprint hash
     * @param array $components Fingerprint components
     * @param bool $is_js_fingerprint Whether this is a JS fingerprint (verified)
     * @return bool Success
     */
    public static function store($fingerprint_hash, $components, $is_js_fingerprint = null) {
        global $wpdb;

        $client_id = $fingerprint_hash; // Client ID = fingerprint hash
        $client_ip = Arcanov_Security_Client_Identifier::get_client_ip();
        
        // ENSURE COOKIE EXISTS (identification only)
        self::ensure_browser_cookie();
        
        // SESSION ID STAYS NULL UNTIL HANDSHAKE (true separation)
        $session_id = null;
        
        // Detect fingerprint type if not specified
        if ($is_js_fingerprint === null) {
            $is_js_fingerprint = !isset($components['fallback']) || $components['fallback'] !== 'php_only_fingerprint';
        }
        
        error_log("1.0. FINGERPRINT STORE DEBUG - Hash: " . substr($fingerprint_hash, 0, 16) . "... | Cookie: " . ($_COOKIE['arc_bid'] ? substr($_COOKIE['arc_bid'], 0, 8) . '...' : 'NONE') . " | Session: NULL (until handshake) | JS: " . ($is_js_fingerprint ? 'YES' : 'NO'));
        
        // Check if fingerprint exists
        $exists = $wpdb->get_var($wpdb->prepare(
            "SELECT id FROM {$wpdb->prefix}arcanov_security_fingerprints 
             WHERE fingerprint_hash = %s",
            $fingerprint_hash
        ));
        
        if ($exists) {
            error_log("1.1. FINGERPRINT STORE DEBUG - Fingerprint EXISTS, updating record ID: " . $exists);

            // Get current fingerprint_data for URL analytics update
            $current_fingerprint_data = $wpdb->get_var($wpdb->prepare(
                "SELECT fingerprint_data FROM {$wpdb->prefix}arcanov_security_fingerprints
                 WHERE fingerprint_hash = %s",
                $fingerprint_hash
            ));

            $decoded_data = $current_fingerprint_data ? json_decode($current_fingerprint_data, true) : [];

            // Update URL analytics
            $request_uri = $_SERVER['REQUEST_URI'] ?? '/';
            $request_method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
            $decoded_data = self::update_url_analytics($decoded_data, $request_uri, $request_method);

            // Merge with new components if JS fingerprint
            if ($is_js_fingerprint) {
                $decoded_data = array_merge($decoded_data, $components);
                error_log("1.2. FINGERPRINT STORE DEBUG - Marking existing fingerprint as VERIFIED");
            }

            // Build UPDATE SQL manually to handle request_count increment
            $set_clauses = [
                'last_seen = %s',
                'request_count = request_count + 1',
                'client_ip = %s',
                'fingerprint_data = %s' // Always update fingerprint_data (for URL analytics)
            ];
            $prepare_values = [
                current_time('mysql'),
                $client_ip,
                json_encode($decoded_data)
            ];

            if ($is_js_fingerprint) {
                $set_clauses[] = 'is_verified = %d';
                $prepare_values[] = 1;
            }

            $sql = "UPDATE {$wpdb->prefix}arcanov_security_fingerprints
                    SET " . implode(', ', $set_clauses) . "
                    WHERE fingerprint_hash = %s";
            $prepare_values[] = $fingerprint_hash;

            $result = $wpdb->query($wpdb->prepare($sql, ...$prepare_values));
            error_log("1.3. FINGERPRINT STORE DEBUG - UPDATE result: " . ($result ? 'SUCCESS' : 'FAILED'));
            return $result;
            
        } else {
            // Initialize URL analytics for new fingerprint
            $request_uri = $_SERVER['REQUEST_URI'] ?? '/';
            $request_method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
            $fingerprint_data_with_analytics = array_merge($components, [
                'url_stats' => [$request_uri => 1],
                'last_url' => $request_uri,
                'last_method' => $request_method
            ]);

            $insert_result = $wpdb->insert(
                $wpdb->prefix . 'arcanov_security_fingerprints',
                [
                    'fingerprint_hash' => $fingerprint_hash,
                    'client_id' => $client_id,
                    'client_ip' => $client_ip,
                    'session_id' => null, // NULL until handshake assigns session
                    'fingerprint_data' => json_encode($fingerprint_data_with_analytics),
                    'request_count' => 1,
                    'is_verified' => $is_js_fingerprint ? 1 : 0
                ],
                ['%s', '%s', '%s', '%s', '%s', '%d', '%d']
            );
            
            if ($insert_result) {
                $new_record_id = $wpdb->insert_id;
                error_log("1.1. FINGERPRINT STORE DEBUG - INSERT SUCCESS, new record ID: " . $new_record_id);
                
                // Store PHP record ID for cleanup using COOKIE (session assigned later in handshake)
                if (!$is_js_fingerprint) {
                    $cookie = $_COOKIE['arc_bid'] ?? null;
                    if ($cookie) {
                        $cleanup_key = 'arc_cleanup_' . $cookie;
                        set_transient($cleanup_key, $new_record_id, 10 * MINUTE_IN_SECONDS);
                        error_log("1.2. FINGERPRINT STORE DEBUG - Stored PHP record " . $new_record_id . " for cleanup with cookie key: " . $cleanup_key);
                    } else {
                        error_log("1.2. FINGERPRINT STORE DEBUG - PHP record " . $new_record_id . " stored (no cookie - cleanup not possible)");
                    }
                }
            } else {
                error_log("1.1. FINGERPRINT STORE DEBUG - INSERT FAILED: " . $wpdb->last_error);
            }
            
            return $insert_result;
        }
    }
    
    /**
     * Post-handshake cleanup of orphaned PHP fingerprint with session assignment
     * Called after cookie is promoted to session in handshake endpoint
     * 
     * @param string $session_id The newly assigned session ID
     * @return bool True if cleanup occurred, false if no cleanup needed
     */
    public static function post_handshake_cleanup($session_id = null) {
        global $wpdb;
        
        // If no session_id provided, try to get from cookie (backward compatibility)
        if (!$session_id) {
            $session_id = $_COOKIE['arc_bid'] ?? null;
        }
        
        if (!$session_id) {
            error_log("POST-HANDSHAKE DEBUG - No session ID available, cleanup not possible");
            return false;
        }
        
        // Look for orphaned PHP fingerprint with this cookie/session ID
        $cleanup_key = 'arc_cleanup_' . $session_id;
        $php_record_id = get_transient($cleanup_key);
        
        error_log("POST-HANDSHAKE DEBUG - Checking cleanup key: " . $cleanup_key . " → " . ($php_record_id ? "Found: " . $php_record_id : "Not found"));
        
        if ($php_record_id) {
            // Delete the exact orphaned PHP record by record ID
            $deleted = $wpdb->delete(
                $wpdb->prefix . 'arcanov_security_fingerprints',
                ['id' => $php_record_id, 'is_verified' => 0],
                ['%d', '%d']
            );
            
            if ($deleted) {
                error_log("POST-HANDSHAKE CLEANUP - Deleted orphaned PHP record ID: " . $php_record_id . " (session assigned)");
                
                // Clean up the transient
                delete_transient($cleanup_key);
                
                return true;
            } else {
                error_log("POST-HANDSHAKE CLEANUP FAILED - Could not delete PHP record ID: " . $php_record_id);
                return false;
            }
        }
        
        error_log("POST-HANDSHAKE DEBUG - No orphaned PHP record found for cleanup");
        return false; // No cleanup needed
    }
    
    /**
     * Get fingerprint from database
     * 
     * @param string $fingerprint_hash Fingerprint hash
     * @return object|null Fingerprint data or null
     */
    public static function get($fingerprint_hash) {
        global $wpdb;
        
        return $wpdb->get_row($wpdb->prepare(
            "SELECT * FROM {$wpdb->prefix}arcanov_security_fingerprints 
             WHERE fingerprint_hash = %s",
            $fingerprint_hash
        ));
    }
    
    /**
     * Get cached fingerprint (from storage system)
     * 
     * @param string|null $client_id Client ID (not used anymore, kept for compatibility)
     * @return array|null Fingerprint or null
     */
    public static function get_cached_fingerprint($client_id = null) {
        return Arcanov_Security_Storage_Manager::get('fingerprint_data', null, 'fingerprint');
    }
    
    /**
     * Cache fingerprint in storage system
     * 
     * @param string $fingerprint_hash Fingerprint hash (used as client_id)
     * @param array $fingerprint Fingerprint data
     */
    public static function cache_fingerprint($fingerprint_hash, $fingerprint) {
        Arcanov_Security_Storage_Manager::set(
            'fingerprint_data', 
            $fingerprint, 
            86400, // 24 hours
            'fingerprint'
        );
        
        // Also cache the hash for quick access
        Arcanov_Security_Storage_Manager::set(
            'fingerprint_hash',
            $fingerprint_hash,
            86400, // 24 hours  
            'fingerprint'
        );
    }
    
    /**
     * Get all fingerprints for a client
     * 
     * @param string $client_id Client ID
     * @return array Fingerprints
     */
    public static function get_by_client($client_id) {
        global $wpdb;
        
        return $wpdb->get_results($wpdb->prepare(
            "SELECT * FROM {$wpdb->prefix}arcanov_security_fingerprints 
             WHERE client_id = %s 
             ORDER BY last_seen DESC",
            $client_id
        ));
    }
    
    /**
     * Get all fingerprints for an IP
     * 
     * @param string $ip IP address
     * @return array Fingerprints
     */
    public static function get_by_ip($ip) {
        global $wpdb;
        
        return $wpdb->get_results($wpdb->prepare(
            "SELECT * FROM {$wpdb->prefix}arcanov_security_fingerprints 
             WHERE client_ip = %s 
             ORDER BY last_seen DESC",
            $ip
        ));
    }
    
    /**
     * Check if fingerprint has changed (possible device change or spoofing)
     * 
     * @param string $client_id Client ID
     * @param string $new_fingerprint_hash New fingerprint hash
     * @return bool True if changed
     */
    public static function has_changed($client_id, $new_fingerprint_hash) {
        $cached = self::get_cached_fingerprint($client_id);
        
        if (!$cached) {
            return false; // First time, no change
        }
        
        return $cached['hash'] !== $new_fingerprint_hash;
    }
}