<?php
/**
 * Client Fingerprint
 * 
 * Universal fingerprinting system (JS + PHP data, without IP)
 */
class Arcanov_Security_Client_Fingerprint {
    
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
        $session_id = $_COOKIE['arc_bid'] ?? null;
        
        // Detect fingerprint type if not specified
        if ($is_js_fingerprint === null) {
            $is_js_fingerprint = !isset($components['fallback']) || $components['fallback'] !== 'php_only_fingerprint';
        }
        
        error_log("FINGERPRINT STORE DEBUG - Hash: " . substr($fingerprint_hash, 0, 16) . "... | Session: " . ($session_id ? substr($session_id, 0, 8) . '...' : 'NONE') . " | JS: " . ($is_js_fingerprint ? 'YES' : 'NO'));
        
        // Check if fingerprint exists
        $exists = $wpdb->get_var($wpdb->prepare(
            "SELECT id FROM {$wpdb->prefix}arcanov_security_fingerprints 
             WHERE fingerprint_hash = %s",
            $fingerprint_hash
        ));
        
        if ($exists) {
            error_log("FINGERPRINT STORE DEBUG - Fingerprint EXISTS, updating record ID: " . $exists);
            
            // CLEANUP: If this is a JS fingerprint and we're updating an existing record,
            // clean up any orphaned PHP fingerprints by record ID approach
            if ($is_js_fingerprint) {
                // Look for recent unverified PHP fingerprint from same IP that should be cleaned up
                $client_ip = Arcanov_Security_Client_Identifier::get_client_ip();
                $orphaned_record = $wpdb->get_row($wpdb->prepare(
                    "SELECT id FROM {$wpdb->prefix}arcanov_security_fingerprints 
                     WHERE client_ip = %s 
                     AND is_verified = 0 
                     AND id != %d
                     AND first_seen > DATE_SUB(NOW(), INTERVAL 10 MINUTE)
                     ORDER BY first_seen DESC 
                     LIMIT 1",
                    $client_ip,
                    $exists
                ));
                
                if ($orphaned_record) {
                    // Delete the orphaned PHP fingerprint record
                    $deleted = $wpdb->delete(
                        $wpdb->prefix . 'arcanov_security_fingerprints',
                        ['id' => $orphaned_record->id, 'is_verified' => 0],
                        ['%d', '%d']
                    );
                    
                    if ($deleted) {
                        error_log("FINGERPRINT CLEANUP - Deleted orphaned PHP record ID: " . $orphaned_record->id . " (JS fingerprint already exists)");
                    }
                }
            }
            
            // Update existing fingerprint
            $update_data = [
                'last_seen' => current_time('mysql'),
                'request_count' => new stdClass(), // Will be incremented in SQL
                'client_ip' => $client_ip
            ];
            
            $update_format = ['%s', '%s', '%s'];
            
            // If this is a JS fingerprint, mark as verified
            if ($is_js_fingerprint) {
                $update_data['is_verified'] = 1;
                $update_data['fingerprint_data'] = json_encode($components);
                $update_format[] = '%d';
                $update_format[] = '%s';
                error_log("FINGERPRINT STORE DEBUG - Marking existing fingerprint as VERIFIED");
            }
            
            // Build UPDATE SQL manually to handle request_count increment
            $set_clauses = [
                'last_seen = %s',
                'request_count = request_count + 1',
                'client_ip = %s'
            ];
            $prepare_values = [$update_data['last_seen'], $client_ip];
            
            if ($is_js_fingerprint) {
                $set_clauses[] = 'is_verified = %d';
                $set_clauses[] = 'fingerprint_data = %s';
                $prepare_values[] = 1;
                $prepare_values[] = json_encode($components);
            }
            
            $sql = "UPDATE {$wpdb->prefix}arcanov_security_fingerprints 
                    SET " . implode(', ', $set_clauses) . "
                    WHERE fingerprint_hash = %s";
            $prepare_values[] = $fingerprint_hash;
            
            $result = $wpdb->query($wpdb->prepare($sql, ...$prepare_values));
            error_log("FINGERPRINT STORE DEBUG - UPDATE result: " . ($result ? 'SUCCESS' : 'FAILED'));
            return $result;
            
        } else {
            error_log("FINGERPRINT STORE DEBUG - Fingerprint does NOT exist");
            
            // Check if we should UPDATE an existing PHP fingerprint instead of INSERT
            // NOTE: This is now handled by the cleanup logic in the JS fingerprint EXISTS section above
            
            // Insert new fingerprint
            error_log("FINGERPRINT STORE DEBUG - Inserting NEW fingerprint record");
            
            $insert_result = $wpdb->insert(
                $wpdb->prefix . 'arcanov_security_fingerprints',
                [
                    'fingerprint_hash' => $fingerprint_hash,
                    'client_id' => $client_id,
                    'client_ip' => $client_ip,
                    'session_id' => $session_id,
                    'fingerprint_data' => json_encode($components),
                    'request_count' => 1,
                    'is_verified' => $is_js_fingerprint ? 1 : 0
                ],
                ['%s', '%s', '%s', '%s', '%s', '%d', '%d']
            );
            
            if ($insert_result) {
                $new_record_id = $wpdb->insert_id;
                error_log("FINGERPRINT STORE DEBUG - INSERT SUCCESS, new record ID: " . $new_record_id);
            } else {
                error_log("FINGERPRINT STORE DEBUG - INSERT FAILED: " . $wpdb->last_error);
            }
            
            return $insert_result;
        }
    }
    
    /**
     * Try to update existing PHP fingerprint with JS fingerprint
     * Uses hybrid matching: session_id first, then IP+time fallback
     * 
     * @param string $js_fingerprint_hash New JS fingerprint hash
     * @param array $js_components JS fingerprint components  
     * @param string $client_ip Client IP
     * @return bool True if updated existing record, false if no match found
     */
    private static function try_update_php_fingerprint($js_fingerprint_hash, $js_components, $client_ip) {
        global $wpdb;
        
        $session_id = $_COOKIE['arc_bid'] ?? null;
        if (!$session_id) {
            error_log("FINGERPRINT UPGRADE FAILED - No arc_bid cookie found");
            return false;
        }
        
        // Get record ID from transient
        $upgrade_key = 'arc_upgrade_' . $session_id;
        $record_id = get_transient($upgrade_key);
        
        if (!$record_id) {
            error_log("FINGERPRINT UPGRADE FAILED - No record ID found for session: " . substr($session_id, 0, 8) . "...");
            return false;
        }
        
        error_log("FINGERPRINT UPGRADE ATTEMPT - Record ID: " . $record_id . " | Session: " . substr($session_id, 0, 8) . "... | New JS Hash: " . substr($js_fingerprint_hash, 0, 16) . "...");
        
        // Direct UPDATE by primary key - fastest and most reliable
        $result = $wpdb->query($wpdb->prepare(
            "UPDATE {$wpdb->prefix}arcanov_security_fingerprints 
             SET fingerprint_hash = %s,
                 client_id = %s,
                 fingerprint_data = %s,
                 is_verified = 1,
                 last_seen = NOW(),
                 client_ip = %s
             WHERE id = %d AND is_verified = 0",
            $js_fingerprint_hash,
            $js_fingerprint_hash,
            json_encode($js_components),
            $client_ip,
            $record_id
        ));
        
        if ($result) {
            error_log("FINGERPRINT UPGRADE SUCCESS - Record ID: " . $record_id . " upgraded to: " . substr($js_fingerprint_hash, 0, 16) . "...");
            
            // Clean up transient since upgrade is complete
            delete_transient($upgrade_key);
            
            return true;
        } else {
            error_log("FINGERPRINT UPGRADE FAILED - Record ID: " . $record_id . " | SQL error: " . $wpdb->last_error);
            return false;
        }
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