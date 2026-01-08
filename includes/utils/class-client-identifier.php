<?php
/**
 * Client Identifier
 * 
 * Basic client identification (IP + User Agent)
 */
class Arcanov_Security_Client_Identifier {
    
    /**
     * Get client IP address (proxy-aware)
     * 
     * @return string IP address
     */
    public static function get_client_ip() {
        $ip_keys = [
            'HTTP_CF_CONNECTING_IP', // Cloudflare
            'HTTP_X_FORWARDED_FOR',  // Proxy
            'HTTP_X_REAL_IP',        // Nginx proxy
            'REMOTE_ADDR'            // Direct connection
        ];
        
        foreach ($ip_keys as $key) {
            if (!empty($_SERVER[$key])) {
                $ip = $_SERVER[$key];
                
                // Handle comma-separated list (X-Forwarded-For)
                if (strpos($ip, ',') !== false) {
                    $ips = explode(',', $ip);
                    $ip = trim($ips[0]);
                }
                
                // Validate IP
                if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
                    return $ip;
                }
            }
        }
        
        // Fallback to REMOTE_ADDR even if private/reserved
        return $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
    }
    
    /**
     * Get user agent
     * 
     * @return string User agent string
     */
    public static function get_user_agent() {
        return $_SERVER['HTTP_USER_AGENT'] ?? '';
    }
    
    /**
     * Get client ID (hash of IP + User Agent)
     * 
     * @return string Client ID hash
     */
    public static function get_client_id() {
        $ip = self::get_client_ip();
        $user_agent = self::get_user_agent();
        
        return hash('sha256', $ip . '|' . $user_agent);
    }
    
    /**
     * Get accept language
     * 
     * @return string Accept-Language header
     */
    public static function get_accept_language() {
        return $_SERVER['HTTP_ACCEPT_LANGUAGE'] ?? '';
    }
    
    /**
     * Get accept encoding
     * 
     * @return string Accept-Encoding header
     */
    public static function get_accept_encoding() {
        return $_SERVER['HTTP_ACCEPT_ENCODING'] ?? '';
    }
    
    /**
     * Check if client is whitelisted
     * 
     * @return bool True if whitelisted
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