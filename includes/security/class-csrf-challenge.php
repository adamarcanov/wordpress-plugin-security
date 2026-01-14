<?php
/**
 * CSRF Challenge - Layer 3
 * 
 * Challenge-response system using SHA256
 * Requires JavaScript execution to generate valid response
 */
class Arcanov_Security_CSRF_Challenge {
    
    /**
     * Generate challenge for client
     * 
     * @return string Challenge token
     */
    public static function generate() {
        // Sprawdź czy już mamy challenge dla tej sesji
        $existing_challenge = Arcanov_Security_Storage_Manager::get('csrf_challenge', null, 'csrf');
        if ($existing_challenge) {
            return $existing_challenge;
        }
        
        // Generuj nowy challenge tylko jeśli nie ma
        $challenge = bin2hex(random_bytes(32));
        $time = time();
        
        // Store in storage system
        Arcanov_Security_Storage_Manager::set(
            'csrf_challenge', 
            $challenge, 
            3600, // 1 hour expiry
            'csrf'
        );
        
        Arcanov_Security_Storage_Manager::set(
            'csrf_generated_at', 
            $time, 
            3600,
            'csrf'
        );
        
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

        error_log('CSRF rest api: ' . $csrf_response . ' / ' . $csrf_timestamp . ' => ' . $result);
        
        if (!$result) {
            // Log CSRF failure details (but don't add strike - this is usually session expiry)
            $failure_reason = 'unknown';
            if (empty($csrf_response)) {
                $failure_reason = 'missing_token';
            } elseif (empty($csrf_timestamp)) {
                $failure_reason = 'missing_timestamp';
            } else {
                // Check if challenge expired
                $challenge = Arcanov_Security_Storage_Manager::get('csrf_challenge', null, 'csrf');
                $generated_at = Arcanov_Security_Storage_Manager::get('csrf_generated_at', 0, 'csrf');
                
                if (!$challenge) {
                    $failure_reason = 'no_challenge';
                } else {
                    $max_age = (int) get_option('arcanov_security_csrf_max_age', 3600);
                    $challenge_age = time() - $generated_at;
                    if ($challenge_age > $max_age) {
                        $failure_reason = 'challenge_expired';
                    } else {
                        $failure_reason = 'invalid_response';
                    }
                }
            }
            
            // Log for monitoring (medium priority - not high since it's usually session expiry)
            Arcanov_Security_Logger::log(
                'csrf_failed',
                'CSRF validation failed: ' . $failure_reason,
                'medium',
                [
                    'reason' => $failure_reason,
                    'has_response' => !empty($csrf_response),
                    'has_timestamp' => !empty($csrf_timestamp)
                ]
            );
            
            // User-friendly error message suggesting refresh
            $message = ($failure_reason === 'challenge_expired' || $failure_reason === 'no_challenge') 
                ? 'Your session has expired. Please refresh the page and try again.'
                : 'Security verification failed. Please refresh the page and try again.';
            
            return new WP_Error(
                'csrf_invalid',
                $message,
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
        // Check if challenge exists
        $challenge = Arcanov_Security_Storage_Manager::get('csrf_challenge', null, 'csrf');
        $generated_at = Arcanov_Security_Storage_Manager::get('csrf_generated_at', 0, 'csrf');

        error_log('CSRF validate: ' . $challenge . ' / ' . $generated_at);
        
        if (!$challenge) {
            return false;
        }
        
        // Check challenge age (max 1 hour)
        $max_age = (int) get_option('arcanov_security_csrf_max_age', 3600);
        $challenge_age = time() - $generated_at;
        
        if ($challenge_age > $max_age) {
            // Challenge expired
            self::clear();
            return false;
        }
        
        // Check timestamp age (should be recent, within 5 minutes)
        $timestamp_diff = abs(time() - ($timestamp / 1000)); // JS timestamp is in milliseconds
        
        if ($timestamp_diff > 300) { // 5 minutes
            return false;
        }
        
        // Calculate expected hash - try both algorithms
        $expected_sha256 = hash('sha256', $challenge . $timestamp);
        $expected_simple = self::simple_hash($challenge . $timestamp);
        
        // Compare hashes (timing-safe) - accept either algorithm
        $valid = hash_equals($expected_sha256, $response) || hash_equals($expected_simple, $response);

        error_log("CSRF Validation: expected_sha256=$expected_sha256, expected_simple=$expected_simple, response=$response, valid=" . ($valid ? 'true' : 'false'));
        
        if ($valid) {
            // One-time use - clear challenge after successful validation
            // self::clear();
            return true;
        }
        
        return $valid;
    }
    
    /**
     * Simple hash function (same as JS fallback)
     */
    private static function simple_hash($str) {
        $hash = 0;
        for ($i = 0; $i < strlen($str); $i++) {
            $char = ord($str[$i]);
            $hash = (($hash << 5) - $hash) + $char;
            $hash = intval($hash); // Force to integer, handles overflow
        }
        return dechex(abs($hash));
    }
    
    /**
     * Check if challenge exists
     * 
     * @return bool True if exists
     */
    public static function has_challenge() {
        return Arcanov_Security_Storage_Manager::exists('csrf_challenge', 'csrf');
    }
    
    /**
     * Clear challenge
     */
    public static function clear() {
        Arcanov_Security_Storage_Manager::delete('csrf_challenge', 'csrf');
        Arcanov_Security_Storage_Manager::delete('csrf_generated_at', 'csrf');
    }
}