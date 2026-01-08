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
    public static function generate($frontend_data = null, $auto_store = true) {
        $components = [
            // Server-side data (NO IP - changes too often)
            'user_agent' => Arcanov_Security_Client_Identifier::get_user_agent(),
            'accept_language' => Arcanov_Security_Client_Identifier::get_accept_language(),
            'accept_encoding' => Arcanov_Security_Client_Identifier::get_accept_encoding(),
            
            // Frontend fingerprint (from JS)
            'frontend' => $frontend_data
        ];
        
        // Remove empty/null values before hashing
        $components = array_filter($components, function($value) {
            return !empty($value);
        });
        
        // Generate hash
        $fingerprint_hash = hash('sha256', json_encode($components));
        
        // Auto-store if requested
        if ($auto_store) {
            self::store($fingerprint_hash, $components);
            
            // Cache fingerprint for this session
            self::cache_fingerprint($fingerprint_hash, [
                'hash' => $fingerprint_hash,
                'components' => $components
            ]);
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
     * @return bool Success
     */
    public static function store($fingerprint_hash, $components) {
        global $wpdb;
        
        $client_id = $fingerprint_hash; // Client ID = fingerprint hash
        $client_ip = Arcanov_Security_Client_Identifier::get_client_ip();
        
        // Check if fingerprint exists
        $exists = $wpdb->get_var($wpdb->prepare(
            "SELECT id FROM {$wpdb->prefix}arcanov_security_fingerprints 
             WHERE fingerprint_hash = %s",
            $fingerprint_hash
        ));
        
        if ($exists) {
            // Update last_seen and increment request_count
            return $wpdb->query($wpdb->prepare(
                "UPDATE {$wpdb->prefix}arcanov_security_fingerprints 
                 SET last_seen = NOW(), 
                     request_count = request_count + 1,
                     client_ip = %s
                 WHERE fingerprint_hash = %s",
                $client_ip,
                $fingerprint_hash
            ));
        } else {
            // Insert new fingerprint
            return $wpdb->insert(
                $wpdb->prefix . 'arcanov_security_fingerprints',
                [
                    'fingerprint_hash' => $fingerprint_hash,
                    'client_id' => $client_id,
                    'client_ip' => $client_ip,
                    'fingerprint_data' => json_encode($components),
                    'request_count' => 1
                ],
                ['%s', '%s', '%s', '%s', '%d']
            );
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