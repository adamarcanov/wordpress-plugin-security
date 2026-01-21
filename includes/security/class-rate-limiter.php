<?php
/**
 * Rate Limiter - Layer 2
 * 
 * Limits request frequency per client
 */
class Arcanov_Security_Rate_Limiter {
    
    /**
     * Check rate limit for request
     * 
     * @param WP_REST_Request $request Request object
     * @return WP_Error|true WP_Error if exceeded, true if allowed
     */
    public static function check($request) {
        $client_id = Arcanov_Security_Client_Identifier::get_client_id();
        
        error_log("RATE LIMIT DEBUG - Client ID: " . substr($client_id, 0, 16) . "...");
        
        // Get settings
        $grace_period = (int) get_option('arcanov_security_rate_limit_grace_period', 60);
        $max_requests = (int) get_option('arcanov_security_rate_limit_max', 30);
        $window_seconds = (int) get_option('arcanov_security_rate_limit_window', 60);
        
        // Determine action type
        $action_type = $request->get_method() . '_' . sanitize_key($request->get_route());
        
        // Get lifetime requests for this client
        $lifetime_requests = self::get_lifetime_requests($client_id);
        
        // Check if still in grace period
        if ($lifetime_requests < $grace_period) {
            // Still in grace period - allow request
            self::increment_count($client_id, $action_type, $window_seconds);
            return true;
        }
        
        // Grace period exceeded - apply normal rate limiting
        $current_count = self::get_current_count($client_id, $action_type, $window_seconds);
        
        if ($current_count >= $max_requests) {
            // DEBUG: Log rate limit details
            error_log("RATE LIMIT EXCEEDED - Count: $current_count/$max_requests, Action: $action_type");
            error_log("RATE LIMIT EXCEEDED - Lifetime requests: $lifetime_requests, Grace: $grace_period");
            error_log("RATE LIMITER: About to call add_strike('rate_limit_exceeded')");
            
            // Exceeded - add strike TO THE CORRECT CLIENT
            $strike_level = Arcanov_Security_IP_Blocker::add_strike('rate_limit_exceeded', $client_id);
            error_log("RATE LIMITER: Strike added, new level: $strike_level");
            
            // Log
            Arcanov_Security_Logger::log(
                'rate_limit_exceeded',
                'Rate limit exceeded',
                'medium',
                [
                    'action_type' => $action_type,
                    'count' => $current_count,
                    'max' => $max_requests,
                    'window' => $window_seconds,
                    'lifetime_requests' => $lifetime_requests,
                    'grace_period' => $grace_period
                ],
                $client_id
            );
            
            return new WP_Error(
                'rate_limit_exceeded',
                'Too many requests. Please try again later.',
                [
                    'status' => 429,
                    'retry_after' => $window_seconds
                ]
            );
        }
        
        // Increment count
        self::increment_count($client_id, $action_type, $window_seconds);
        
        return true;
    }
    
    /**
     * Get current request count in window
     * 
     * @param string $client_id Client ID
     * @param string $action_type Action type
     * @param int $window_seconds Window size in seconds
     * @return int Current count
     */
    private static function get_current_count($client_id, $action_type, $window_seconds) {
        global $wpdb;
        
        $window_start = date('Y-m-d H:i:s', time() - $window_seconds);
        
        $row = $wpdb->get_row($wpdb->prepare(
            "SELECT request_count FROM {$wpdb->prefix}arcanov_security_rate_limits
             WHERE client_id = %s 
             AND action_type = %s
             AND window_start > %s
             ORDER BY window_start DESC
             LIMIT 1",
            $client_id,
            $action_type,
            $window_start
        ));
        
        return $row ? (int) $row->request_count : 0;
    }
    
    /**
     * Get lifetime requests count for client
     * 
     * @param string $client_id Client ID
     * @return int Lifetime requests count
     */
    private static function get_lifetime_requests($client_id) {
        global $wpdb;
        
        // Sum all lifetime requests across all action types for this client
        $total = $wpdb->get_var($wpdb->prepare(
            "SELECT SUM(total_requests_lifetime) FROM {$wpdb->prefix}arcanov_security_rate_limits
             WHERE client_id = %s",
            $client_id
        ));
        
        return (int) $total;
    }
    
    /**
     * Increment request count
     * 
     * @param string $client_id Client ID
     * @param string $action_type Action type
     * @param int $window_seconds Window size
     */
    private static function increment_count($client_id, $action_type, $window_seconds) {
        global $wpdb;
        
        // Get fingerprint if available
        $fingerprint_hash = null;
        $cached_fingerprint = Arcanov_Security_Client_Fingerprint::get_cached_fingerprint($client_id);
        if ($cached_fingerprint) {
            $fingerprint_hash = $cached_fingerprint['hash'];
        }
        
        // Calculate current window start (rounded to window size)
        $current_time = time();
        $window_start_time = floor($current_time / $window_seconds) * $window_seconds;
        $window_start = date('Y-m-d H:i:s', $window_start_time);
        
        // Try to update existing record
        $updated = $wpdb->query($wpdb->prepare(
            "UPDATE {$wpdb->prefix}arcanov_security_rate_limits 
             SET request_count = request_count + 1,
                 total_requests_lifetime = total_requests_lifetime + 1,
                 last_request = NOW()
             WHERE client_id = %s 
             AND action_type = %s
             AND window_start = %s",
            $client_id,
            $action_type,
            $window_start
        ));
        
        // If no record updated, insert new one
        if (!$updated) {
            $wpdb->insert(
                $wpdb->prefix . 'arcanov_security_rate_limits',
                [
                    'client_id' => $client_id,
                    'fingerprint_hash' => $fingerprint_hash,
                    'action_type' => $action_type,
                    'request_count' => 1,
                    'total_requests_lifetime' => 1,
                    'window_start' => $window_start
                ],
                ['%s', '%s', '%s', '%d', '%d', '%s']
            );
        }
    }
    
    /**
     * Get rate limit stats for client
     * 
     * @param string $client_id Client ID
     * @return array Stats
     */
    public static function get_client_stats($client_id) {
        global $wpdb;
        
        $window_seconds = (int) get_option('arcanov_security_rate_limit_window', 60);
        $window_start = date('Y-m-d H:i:s', time() - $window_seconds);
        
        return $wpdb->get_results($wpdb->prepare(
            "SELECT action_type, SUM(request_count) as total_requests
             FROM {$wpdb->prefix}arcanov_security_rate_limits
             WHERE client_id = %s
             AND window_start > %s
             GROUP BY action_type",
            $client_id,
            $window_start
        ));
    }
}