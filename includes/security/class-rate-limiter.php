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
        
        // Get settings
        $grace_period = (int) get_option('arcanov_security_rate_limit_grace_period', 60);
        $max_requests = (int) get_option('arcanov_security_rate_limit_max', 30); // 30 per minute (150 per 5 min)
        $window_seconds = (int) get_option('arcanov_security_rate_limit_window', 60); // 60 seconds window
        
        // Determine action type
        $action_type = $request->get_method() . '_' . sanitize_key($request->get_route());
        
        // Get lifetime requests for this client
        $lifetime_requests = self::get_lifetime_requests($client_id);

        // This ensures banned clients still have their activity tracked
        self::increment_count($client_id, $action_type, $window_seconds);
        
        // Check if still in grace period
        if ($lifetime_requests < $grace_period) {
            // Still in grace period - allow request
            return true;
        }
        
        // Grace period exceeded - apply normal rate limiting
        $current_count = self::get_current_count($client_id, $action_type, $window_seconds);
        
        if ($current_count >= $max_requests) {
            // Extract endpoint info
            $method = $request->get_method();
            $route = $request->get_route();
            $endpoint = "$method $route";

            // DEBUG: Log rate limit details
            // error_log("RATE LIMIT EXCEEDED - Count: $current_count/$max_requests, Endpoint: $endpoint");
            // error_log("RATE LIMIT EXCEEDED - Lifetime requests: $lifetime_requests, Grace: $grace_period");
            // error_log("RATE LIMITER: About to call add_strike('rate_limit_exceeded')");

            // Exceeded - add strike
            $strike_level = Arcanov_Security_IP_Blocker::add_strike('rate_limit_exceeded', $client_id);
            // error_log("RATE LIMITER: Strike added, new level: $strike_level");

            // Log with detailed endpoint information
            Arcanov_Security_Logger::log(
                'rate_limit_exceeded',
                "Rate limit exceeded on endpoint: $endpoint",
                'medium',
                [
                    'endpoint' => $endpoint,
                    'method' => $method,
                    'route' => $route,
                    'action_type' => $action_type,
                    'count' => $current_count,
                    'max' => $max_requests,
                    'window' => $window_seconds,
                    'lifetime_requests' => $lifetime_requests,
                    'grace_period' => $grace_period,
                    'strike_level' => $strike_level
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
        
        // client_id is the fingerprint hash
        $fingerprint_hash = $client_id;
        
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