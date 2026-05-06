<?php
/**
 * reCAPTCHA Manager - Layer 7
 * 
 * Google reCAPTCHA v3 integration
 */
class Arcanov_Security_Recaptcha_Manager {
    
    const VERIFY_URL = 'https://www.google.com/recaptcha/api/siteverify';
    
    /**
     * Validate reCAPTCHA token from request
     * 
     * @param WP_REST_Request $request Request object
     * @return WP_Error|true WP_Error if failed, true if passed
     */
    public static function validate($request) {
        // Check if reCAPTCHA is enabled and configured
        if (!self::is_configured()) {
            return true; // Skip if not configured
        }
        
        $params = $request->get_json_params();
        
        if (!$params) {
            $params = $request->get_body_params();
        }
        
        // Get reCAPTCHA token
        $recaptcha_token = $params['recaptcha_token'] ?? '';

        error_log("Received reCAPTCHA token: " . ($recaptcha_token ? 'present' : 'missing'));

        if (empty($recaptcha_token)) {
            // reCAPTCHA token missing - this is OK (fail gracefully)
            // Could be due to: JS not loaded, timeout, network error, etc.
            // CSRF should be sufficient protection, reCAPTCHA is an extra layer
            error_log("reCAPTCHA token missing - allowing request to proceed (CSRF should be present)");

            // Optional: log for monitoring (low severity since it's expected sometimes)
            // Arcanov_Security_Logger::log(
            //     'recaptcha_token_missing',
            //     'reCAPTCHA token missing from request (not blocking)',
            //     'low'
            // );

            return true; // Allow request to proceed
        }
        
        // Verify with Google
        $result = self::verify_token($recaptcha_token);
        
        if (is_wp_error($result)) {
            return $result;
        }
        
        // Check score
        $threshold = (float) get_option('arcanov_security_recaptcha_threshold', 0.5);

        error_log("reCAPTCHA score: {$result['score']} (threshold: {$threshold})");

        Arcanov_Security_Logger::log(
            'recaptcha_verification_result',
            'reCAPTCHA ' . $result['score'] . ' score received',
            'medium'
        );
        
        if ($result['score'] < $threshold) {
            // Low score - likely bot
            Arcanov_Security_IP_Blocker::add_strike('recaptcha_low_score');
            
            Arcanov_Security_Logger::log(
                'recaptcha_failed',
                'reCAPTCHA score below threshold',
                'high',
                [
                    'score' => $result['score'],
                    'threshold' => $threshold,
                    'action' => $result['action']
                ]
            );
            
            return new WP_Error(
                'recaptcha_failed',
                'Security verification failed',
                [
                    'status' => 403,
                    'score' => $result['score']
                ]
            );
        }
        
        // Passed
        // Arcanov_Security_Logger::log(
        //     'recaptcha_passed',
        //     'reCAPTCHA verification passed',
        //     'info',
        //     [
        //         'score' => $result['score'],
        //         'action' => $result['action']
        //     ]
        // );
        
        return true;
    }
    
    /**
     * Verify reCAPTCHA token with Google
     * 
     * @param string $token reCAPTCHA token
     * @return array|WP_Error Verification result or error
     */
    private static function verify_token($token) {
        $secret_key = get_option('arcanov_security_recaptcha_secret_key', '');
        
        if (empty($secret_key)) {
            return new WP_Error(
                'recaptcha_not_configured',
                'reCAPTCHA secret key not configured'
            );
        }
        
        // Make request to Google
        $response = wp_remote_post(self::VERIFY_URL, [
            'body' => [
                'secret' => $secret_key,
                'response' => $token,
                'remoteip' => Arcanov_Security_Client_Identifier::get_client_ip()
            ],
            'timeout' => 10
        ]);
        
        if (is_wp_error($response)) {
            Arcanov_Security_Logger::log(
                'recaptcha_api_error',
                'Failed to connect to reCAPTCHA API',
                'high',
                ['error' => $response->get_error_message()]
            );
            
            return new WP_Error(
                'recaptcha_api_error',
                'Failed to verify security token'
            );
        }
        
        $body = wp_remote_retrieve_body($response);
        $data = json_decode($body, true);
        
        if (!$data || !isset($data['success'])) {
            return new WP_Error(
                'recaptcha_invalid_response',
                'Invalid response from reCAPTCHA API'
            );
        }
        
        if (!$data['success']) {
            $error_codes = $data['error-codes'] ?? [];
            
            Arcanov_Security_Logger::log(
                'recaptcha_verification_failed',
                'reCAPTCHA verification failed',
                'medium',
                ['error_codes' => $error_codes]
            );
            
            return new WP_Error(
                'recaptcha_verification_failed',
                'Security verification failed',
                ['error_codes' => $error_codes]
            );
        }
        
        return [
            'success' => true,
            'score' => $data['score'] ?? 0,
            'action' => $data['action'] ?? '',
            'challenge_ts' => $data['challenge_ts'] ?? '',
            'hostname' => $data['hostname'] ?? ''
        ];
    }
    
    /**
     * Check if reCAPTCHA is configured
     * 
     * @return bool True if configured
     */
    public static function is_configured() {
        $site_key = get_option('arcanov_security_recaptcha_site_key', '');
        $secret_key = get_option('arcanov_security_recaptcha_secret_key', '');
        
        return !empty($site_key) && !empty($secret_key);
    }
    
    /**
     * Get site key for frontend
     * 
     * @return string Site key
     */
    public static function get_site_key() {
        return get_option('arcanov_security_recaptcha_site_key', '');
    }
    
    /**
     * Enqueue reCAPTCHA script
     */
    public static function enqueue_script() {
        if (!self::is_configured()) {
            return;
        }
        
        $site_key = self::get_site_key();
        
        wp_enqueue_script(
            'google-recaptcha',
            "https://www.google.com/recaptcha/api.js?render={$site_key}",
            [],
            null,
            true
        );
    }
}