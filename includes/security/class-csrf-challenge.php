<?php
/**
 * CSRF Challenge - Layer 3
 *
 * Challenge-response system using SHA256
 * Requires JavaScript execution to generate valid response
 */

// Load Settings Manager for TTL configuration
if (!class_exists('Arcanov_Security_Settings_Manager')) {
    require_once ARCANOV_SECURITY_PATH . 'admin/class-settings-manager.php';
}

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
        // Use UTC time for CSRF (JavaScript Date.now() is also UTC)
        $time = time();

        // Store in storage system (TTL from admin settings)
        $ttl = (int) Arcanov_Security_Settings_Manager::get('csrf_max_age');

        Arcanov_Security_Storage_Manager::set(
            'csrf_challenge',
            $challenge,
            $ttl,
            'csrf'
        );

        Arcanov_Security_Storage_Manager::set(
            'csrf_generated_at',
            $time,
            $ttl,
            'csrf'
        );

        return $challenge;
    }
    
    /**
     * Validate CSRF response from request
     *
     * A verified client gets the challenge that is valid now in the 403 data
     * (new_csrf_challenge) - security-interceptor.js makes a token from it and
     * repeats the request, so a save in the editor does not need a page refresh.
     *
     * @param WP_REST_Request $request Request object
     * @return WP_Error|true WP_Error if invalid (with new_csrf_challenge for a verified client), true if valid
     */
    public static function validate_request($request) {
        $params = $request->get_json_params();

        if (!$params) {
            $params = $request->get_body_params();
        }

        $csrf_response = $params['csrf_response'] ?? '';
        $csrf_timestamp = $params['csrf_timestamp'] ?? 0;

        $result = self::validate($csrf_response, $csrf_timestamp);

        error_log('CSRF rest api: ' . $csrf_response . ' / ' . $csrf_timestamp . ' => ' . ($result ? 'true' : 'false'));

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
                    $max_age = (int) Arcanov_Security_Settings_Manager::get('csrf_max_age');
                    // Use UTC time for CSRF timestamp comparisons
                    $challenge_age = time() - $generated_at;
                    if ($challenge_age > $max_age) {
                        $failure_reason = 'challenge_expired';
                    } else {
                        $failure_reason = 'invalid_response';
                    }
                }
            }

            // Get client info
            $client_id = Arcanov_Security_Client_Identifier::get_client_id();
            $is_verified = Arcanov_Security_Client_Identifier::is_verified($client_id);

            // Auto-regenerate token only for verified clients when token expired
            if ($is_verified && ($failure_reason === 'challenge_expired' || $failure_reason === 'no_challenge')) {
                // Generate new token (no rate limit - token expiry IS the rate limit)
                self::clear();
                $new_challenge = self::generate();

                // Log for audit
                Arcanov_Security_Logger::log(
                    'csrf_auto_regenerated',
                    'CSRF token auto-regenerated for verified client',
                    'low',
                    [
                        'client_id' => substr($client_id, 0, 16) . '...',
                        'reason' => $failure_reason
                    ]
                );

                error_log('CSRF auto-regenerated for verified client: ' . substr($client_id, 0, 16));

                // The request itself is not carried out - the interceptor repeats it with
                // a token from the new challenge. (A 200 with only the new challenge made
                // the editor take a save that never happened as done.)
                return new WP_Error(
                    'csrf_invalid',
                    'Your session has expired. Please refresh the page and try again.',
                    ['status' => 403, 'new_csrf_challenge' => $new_challenge]
                );
            }

            // Extract endpoint info from request
            $method = $request->get_method();
            $route = $request->get_route();
            $endpoint = "$method $route";

            // Log for monitoring (medium priority - not high since it's usually session expiry)
            Arcanov_Security_Logger::log(
                'csrf_failed',
                "CSRF validation failed on endpoint: $endpoint",
                'medium',
                [
                    'endpoint' => $endpoint,
                    'method' => $method,
                    'route' => $route,
                    'reason' => $failure_reason,
                    'has_response' => !empty($csrf_response),
                    'has_timestamp' => !empty($csrf_timestamp),
                    'is_verified' => $is_verified
                ],
                $client_id
            );

            // User-friendly error message suggesting refresh
            $message = ($failure_reason === 'challenge_expired' || $failure_reason === 'no_challenge')
                ? 'Your session has expired. Please refresh the page and try again.'
                : 'Security verification failed. Please refresh the page and try again.';

            // A verified client with a token from an older challenge - the challenge is
            // shared by all tabs and another tab got a new one - gets the current one;
            // without it every retry sent the same token until a page refresh
            $data = ['status' => 403];
            $current_challenge = $is_verified ? Arcanov_Security_Storage_Manager::get('csrf_challenge', null, 'csrf') : null;
            if ($current_challenge) {
                $data['new_csrf_challenge'] = $current_challenge;
            }

            return new WP_Error(
                'csrf_invalid',
                $message,
                $data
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

        error_log('CSRF validate START: challenge=' . ($challenge ? substr($challenge, 0, 16) . '...' : 'NULL') . ', generated_at=' . $generated_at . ', response=' . substr($response, 0, 16) . '..., timestamp=' . $timestamp);

        if (!$challenge) {
            error_log('CSRF validate FAIL: no challenge in storage');
            return false;
        }
        
        // Check challenge age
        $max_age = (int) Arcanov_Security_Settings_Manager::get('csrf_max_age');
        // Use UTC time for CSRF timestamp comparisons (JavaScript Date.now() is UTC)
        $challenge_age = time() - $generated_at;

        if ($challenge_age > $max_age) {
            // Challenge expired
            self::clear();
            return false;
        }
        
        // Check timestamp age (should be recent, within CSRF TTL from admin settings)
        // ALWAYS expect milliseconds from frontend (standard: Date.now() in JS)
        // IMPORTANT: JavaScript Date.now() returns UTC timestamp, so we must compare with time() (UTC), NOT current_time()
        $timestamp_seconds = $timestamp / 1000;
        $timestamp_diff = abs(time() - $timestamp_seconds);

        if ($timestamp_diff > $max_age) {
            error_log("CSRF Validation FAIL: timestamp too old - diff: {$timestamp_diff}s, max_age: {$max_age}s (timestamp_ms: $timestamp, timestamp_s: $timestamp_seconds, server_time_utc: " . time() . ")");
            return false;
        }
        
        // Calculate expected hash - try both algorithms
        $expected_sha256 = hash('sha256', $challenge . $timestamp);
        $expected_simple = self::simple_hash($challenge . $timestamp);
        
        // Compare hashes (timing-safe) - accept either algorithm
        $valid = hash_equals($expected_sha256, $response) || hash_equals($expected_simple, $response);

        error_log("CSRF Validation: expected_sha256=$expected_sha256, expected_simple=$expected_simple, response=$response, valid=" . ($valid ? 'true' : 'false'));

        if ($valid) {
            // One-time use - clear challenge after successful validation (if enabled in settings)
            $one_time_use = Arcanov_Security_Settings_Manager::get('csrf_one_time_use', false);
            if ($one_time_use) {
                self::clear();
                error_log("CSRF: Token cleared (one-time use enabled)");
            }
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