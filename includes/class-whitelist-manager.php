<?php
/**
 * Whitelist Manager
 * 
 * Handles IP, Domain, and Fingerprint whitelisting
 */
class Arcanov_Security_Whitelist_Manager {
    
    const TYPE_IP = 'ip';
    const TYPE_DOMAIN = 'domain';
    const TYPE_FINGERPRINT = 'fingerprint';
    
    /**
     * Default search engine domains
     */
    const DEFAULT_SEARCH_ENGINES = [
        'googlebot.com' => 'Google Search Bot',
        'google.com' => 'Google Services',
        'bingbot.com' => 'Bing Search Bot',
        'search.msn.com' => 'Microsoft Search',
        'yandex.ru' => 'Yandex Search Bot',
        'baidu.com' => 'Baidu Search Bot',
        'yahoo.net' => 'Yahoo Search Bot',
        'duckduckbot.com' => 'DuckDuckGo Bot',
        'facebookexternalhit.com' => 'Facebook Crawler',
        'twitterbot.com' => 'Twitter Bot'
    ];
    
    /**
     * Add entry to whitelist
     * 
     * @param string $type Type: 'ip', 'domain', or 'fingerprint'
     * @param string $value The value to whitelist
     * @param string $reason Optional reason
     * @param array $metadata Optional metadata (client_ip, fingerprint_hash)
     * @return bool|WP_Error Success or error
     */
    public static function add($type, $value, $reason = '', $metadata = []) {
        global $wpdb;
        
        // Validate type
        if (!in_array($type, [self::TYPE_IP, self::TYPE_DOMAIN, self::TYPE_FINGERPRINT])) {
            return new WP_Error('invalid_type', 'Invalid whitelist type');
        }
        
        // Validate value
        if (empty($value)) {
            return new WP_Error('empty_value', 'Whitelist value cannot be empty');
        }
        
        // Type-specific validation
        switch ($type) {
            case self::TYPE_IP:
                if (!filter_var($value, FILTER_VALIDATE_IP)) {
                    return new WP_Error('invalid_ip', 'Invalid IP address');
                }
                break;
                
            case self::TYPE_DOMAIN:
                // Basic domain validation
                if (!preg_match('/^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/', $value)) {
                    return new WP_Error('invalid_domain', 'Invalid domain format');
                }
                break;
                
            case self::TYPE_FINGERPRINT:
                // Fingerprint should be 64-char hash
                if (!preg_match('/^[a-f0-9]{64}$/i', $value)) {
                    return new WP_Error('invalid_fingerprint', 'Invalid fingerprint hash');
                }
                break;
        }
        
        // Insert into database
        $result = $wpdb->insert(
            $wpdb->prefix . 'arcanov_security_whitelist',
            [
                'whitelist_type' => $type,
                'whitelist_value' => $value,
                'client_ip' => $metadata['client_ip'] ?? null,
                'fingerprint_hash' => $metadata['fingerprint_hash'] ?? null,
                'reason' => $reason,
                'added_by' => get_current_user_id()
            ],
            ['%s', '%s', '%s', '%s', '%s', '%d']
        );
        
        if ($result === false) {
            return new WP_Error('db_error', 'Database error: ' . $wpdb->last_error);
        }
        
        return $wpdb->insert_id;
    }
    
    /**
     * Remove entry from whitelist
     * 
     * @param int $id Whitelist entry ID
     * @return bool Success
     */
    public static function remove($id) {
        global $wpdb;
        
        return $wpdb->delete(
            $wpdb->prefix . 'arcanov_security_whitelist',
            ['id' => $id],
            ['%d']
        ) !== false;
    }
    
    /**
     * Check if IP is whitelisted (legacy method for backwards compatibility)
     * 
     * @param string $ip IP address
     * @return bool True if whitelisted
     */
    public static function is_ip_whitelisted($ip) {
        global $wpdb;
        
        $count = $wpdb->get_var($wpdb->prepare(
            "SELECT COUNT(*) FROM {$wpdb->prefix}arcanov_security_whitelist 
             WHERE whitelist_type = 'ip' AND whitelist_value = %s",
            $ip
        ));
        
        return $count > 0;
    }
    
    /**
     * Check if fingerprint is whitelisted
     * 
     * @param string $fingerprint_hash Fingerprint hash
     * @return bool True if whitelisted
     */
    public static function is_fingerprint_whitelisted($fingerprint_hash) {
        global $wpdb;
        
        $count = $wpdb->get_var($wpdb->prepare(
            "SELECT COUNT(*) FROM {$wpdb->prefix}arcanov_security_whitelist 
             WHERE whitelist_type = 'fingerprint' AND whitelist_value = %s",
            $fingerprint_hash
        ));
        
        return $count > 0;
    }
    
    /**
     * Check if domain is whitelisted (for reverse DNS verification)
     * 
     * @param string $domain Domain name
     * @return bool True if whitelisted
     */
    public static function is_domain_whitelisted($domain) {
        global $wpdb;
        
        // Check manual domain whitelist (existing functionality)
        $count = $wpdb->get_var($wpdb->prepare(
            "SELECT COUNT(*) FROM {$wpdb->prefix}arcanov_security_whitelist 
             WHERE whitelist_type = 'domain' AND whitelist_value = %s",
            $domain
        ));
        
        if ($count > 0) {
            return true;
        }
        
        // Check subdomain matches (existing functionality)
        $domains = $wpdb->get_col(
            "SELECT whitelist_value FROM {$wpdb->prefix}arcanov_security_whitelist 
             WHERE whitelist_type = 'domain'"
        );
        
        foreach ($domains as $whitelisted_domain) {
            if (strpos($domain, $whitelisted_domain) !== false) {
                return true;
            }
        }
        
        // Check enabled search bots
        if (class_exists('Arcanov_Security_Search_Bots_Manager')) {
            if (Arcanov_Security_Search_Bots_Manager::is_bot_domain_whitelisted($domain)) {
                return true;
            }
        }
        
        return false;
    }
    
    /**
     * Universal whitelist check
     * 
     * @param string $ip IP address
     * @param string $fingerprint_hash Fingerprint hash
     * @return bool True if whitelisted
     */
    public static function is_whitelisted($ip, $fingerprint_hash = null) {
        // Check IP whitelist
        if (self::is_ip_whitelisted($ip)) {
            return true;
        }
        
        // Check fingerprint whitelist
        if ($fingerprint_hash && self::is_fingerprint_whitelisted($fingerprint_hash)) {
            return true;
        }
        
        // Check domain whitelist (reverse DNS)
        $domain = gethostbyaddr($ip);
        if ($domain !== $ip && self::is_domain_whitelisted($domain)) {
            // Verify reverse DNS
            $verified_ip = gethostbyname($domain);
            if ($verified_ip === $ip) {
                return true;
            }
        }
        
        return false;
    }
    
    /**
     * Get all whitelist entries
     * 
     * @param string $type Optional type filter
     * @return array Whitelist entries
     */
    public static function get_all($type = null) {
        global $wpdb;
        
        $sql = "SELECT w.*, u.display_name as added_by_name
                FROM {$wpdb->prefix}arcanov_security_whitelist w
                LEFT JOIN {$wpdb->users} u ON w.added_by = u.ID";
        
        if ($type) {
            $sql .= $wpdb->prepare(" WHERE w.whitelist_type = %s", $type);
        }
        
        $sql .= " ORDER BY w.created_at DESC";
        
        return $wpdb->get_results($sql);
    }
    
    /**
     * Install default search engine domains
     * 
     * @return int Number of domains added
     */
    public static function install_default_search_engines() {
        global $wpdb;
        $added = 0;
        
        foreach (self::DEFAULT_SEARCH_ENGINES as $domain => $description) {
            // Check if domain already exists
            $exists = $wpdb->get_var($wpdb->prepare(
                "SELECT id FROM {$wpdb->prefix}arcanov_security_whitelist 
                 WHERE whitelist_type = 'domain' AND whitelist_value = %s",
                $domain
            ));
            
            if (!$exists) {
                $result = self::add(
                    self::TYPE_DOMAIN,
                    $domain,
                    "Default search engine: {$description}"
                );
                
                if (!is_wp_error($result)) {
                    $added++;
                }
            }
        }
        
        return $added;
    }
    
    /**
     * Get search engine domain suggestions
     * 
     * @return array Domain suggestions
     */
    public static function get_search_engine_suggestions() {
        return self::DEFAULT_SEARCH_ENGINES;
    }
}