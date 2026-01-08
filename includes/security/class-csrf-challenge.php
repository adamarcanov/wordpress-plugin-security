<?php
/**
 * CSRF Challenge - Layer 3
 * 
 * Challenge-response system using SHA256
 * Requires JavaScript execution to generate valid response
 */
class Arcanov_Security_CSRF_Challenge {
    
    /**
     * Generate challenge for session
     * 
     * @return string Challenge token
     */
    public static function generate() {
        if (!session_id()) {
            session_start();
        }
        
        $challenge = bin2hex(random_bytes(32));
        $_SESSION['arcanov_csrf_challenge'] = $challenge;
        $_SESSION['arcanov_csrf_generated_at'] = time();
        
        return $challenge;
    }
    
    /**
     * Validate CSRF response from request
     * 
     * @param WP_REST_Request $request Request object
     * @return WP_Error|true WP_Error if invalid, true if valid
     */
    public static function validate_request($request) {
        $params = $request->get_json_params();
        
        if (!$params) {
            $params = $request->get_body_params();
        }
        
        $csrf_response = $params['csrf_response'] ?? '';
        $csrf_timestamp = $params['csrf_timestamp'] ?? 0;
        
        $result = self::validate($csrf_response, $csrf_timestamp);
        
        if (!$result) {
            // Invalid CSRF - add strike
            Arcanov_Security_IP_Blocker::add_strike('csrf_validation_failed');
            
            // Log
            Arcanov_Security_Logger::log(
                'csrf_failed',
                'CSRF validation failed',
                'high',
                [
                    'has_response' => !empty($csrf_response),
                    'has_timestamp' => !empty($csrf_timestamp)
                ]
            );
            
            return new WP_Error(
                'csrf_invalid',
                'Invalid security token',
                ['status' => 403]
            );
        }
        
        return true;
    }
    
    /**
     * Validate CSRF response
     * 
     * @param string $response CSRF response (hash)
     * @param int $timestamp Timestamp from client
     * @return bool Valid or not
     */
    public static function validate($response, $timestamp) {
        if (!session_id()) {
            session_start();
        }
        
        // Check if challenge exists
        if (!isset($_SESSION['arcanov_csrf_challenge'])) {
            return false;
        }
        
        $challenge = $_SESSION['arcanov_csrf_challenge'];
        $generated_at = $_SESSION['arcanov_csrf_generated_at'] ?? 0;
        
        // Check challenge age (max 1 hour)
        $max_age = (int) get_option('arcanov_security_csrf_max_age', 3600);
        if (time() - $generated_at > $max_age) {
            // Challenge expired
            unset($_SESSION['arcanov_csrf_challenge']);
            unset($_SESSION['arcanov_csrf_generated_at']);
            return false;
        }
        
        // Check timestamp age (should be recent, within 5 minutes)
        $timestamp_diff = abs(time() - ($timestamp / 1000)); // JS timestamp is in milliseconds
        if ($timestamp_diff > 300) { // 5 minutes
            return false;
        }
        
        // Calculate expected hash
        $expected = hash('sha256', $challenge . $timestamp);
        
        // Compare hashes (timing-safe)
        $valid = hash_equals($expected, $response);
        
        // One-time use - clear challenge
        unset($_SESSION['arcanov_csrf_challenge']);
        unset($_SESSION['arcanov_csrf_generated_at']);
        
        return $valid;
    }
    
    /**
     * Check if challenge exists in session
     * 
     * @return bool True if exists
     */
    public static function has_challenge() {
        if (!session_id()) {
            session_start();
        }
        
        return isset($_SESSION['arcanov_csrf_challenge']);
    }
    
    /**
     * Clear challenge from session
     */
    public static function clear() {
        if (!session_id()) {
            session_start();
        }
        
        unset($_SESSION['arcanov_csrf_challenge']);
        unset($_SESSION['arcanov_csrf_generated_at']);
    }
}