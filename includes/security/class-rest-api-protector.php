<?php
/**
 * REST API Protector
 * 
 * Main orchestrator - runs all security layers in order
 * Priority 1 on rest_pre_dispatch hook
 */
class Arcanov_Security_REST_API_Protector {
    
    /**
     * Initialize protection
     */
    public static function init() {
        // Hook into REST API with HIGHEST priority (1)
        add_filter('rest_pre_dispatch', [__CLASS__, 'protect'], 1, 3);
        
        // Register fingerprint endpoint
        add_action('rest_api_init', [__CLASS__, 'register_endpoints']);
    }
    
    /**
     * Protect REST API request
     * 
     * Runs all security layers in order
     * Returns WP_Error if any layer fails, null if all pass
     * 
     * @param mixed $result Response to replace the requested version with
     * @param WP_REST_Server $server Server instance
     * @param WP_REST_Request $request Request object
     * @return mixed WP_Error if blocked, null if allowed
     */
    public static function protect($result, $server, $request) {
        
        // Skip if already has error
        if (is_wp_error($result)) {
            return $result;
        }
        
        // Skip if plugin disabled
        if (!get_option('arcanov_security_enabled', true)) {
            return $result;
        }
        
        // Process fingerprint early to establish proper client_id
        self::process_fingerprint($request);
        
        // Get client info
        $client_id = Arcanov_Security_Client_Identifier::get_client_id();
        $client_ip = Arcanov_Security_Client_Identifier::get_client_ip();
        $is_verified = Arcanov_Security_Client_Identifier::is_verified($client_id);
        
        // Check whitelist first
        if (Arcanov_Security_Client_Identifier::is_whitelisted()) {
            Arcanov_Security_Logger::log(
                'whitelisted_access',
                'Whitelisted client allowed',
                'info',
                ['ip' => $client_ip],
                $client_id,
                $is_verified
            );
            return $result;
        }
        
        // GET requests are always allowed (reading)
        if ($request->get_method() === 'GET') {
            return $result;
        }
        
        // Skip fingerprint establishment endpoint (needed for initial verification)
        if ($request->get_route() === '/arcanov-security/v1/fingerprint-ready') {
            return $result;
        }
        
        // POST/PUT/DELETE/PATCH - check verification first
        if (!$is_verified) {
            // Log detailed attempt for unverified clients
            $attempt_data = [
                'method' => $request->get_method(),
                'route' => $request->get_route(),
                'params' => $request->get_params(),
                'user_agent' => $_SERVER['HTTP_USER_AGENT'] ?? '',
                'referer' => $_SERVER['HTTP_REFERER'] ?? '',
                'content_length' => $_SERVER['CONTENT_LENGTH'] ?? 0
            ];
            
            Arcanov_Security_Logger::log(
                'unverified_communication_attempt',
                'Unverified client attempted communication',
                'medium',
                $attempt_data,
                $client_id,
                false // is_verified = false
            );
            
            return new WP_Error(
                'verification_required',
                'Browser verification required',
                ['status' => 403]
            );
        }
        
        // Client is verified - continue with full security layers
        
        // LAYER 1: IP Blocker
        if (get_option('arcanov_security_ip_blocker_enabled', true)) {
            $block_result = Arcanov_Security_IP_Blocker::check($client_id);
            if (is_wp_error($block_result)) {
                return $block_result;
            }
        }
        
        // LAYER 2: Rate Limiter
        if (get_option('arcanov_security_rate_limit_enabled', true)) {
            $rate_result = Arcanov_Security_Rate_Limiter::check($request);
            if (is_wp_error($rate_result)) {
                return $rate_result;
            }
        }
        
        // LAYER 3: CSRF Challenge (only for POST/PUT/DELETE)
        if (get_option('arcanov_security_csrf_enabled', true)) {
            if (in_array($request->get_method(), ['POST', 'PUT', 'DELETE', 'PATCH'])) {
                $csrf_result = Arcanov_Security_CSRF_Challenge::validate_request($request);
                if (is_wp_error($csrf_result)) {
                    return $csrf_result;
                }
            }
        }
        
        // LAYER 4: Honeypot
        if (get_option('arcanov_security_honeypot_enabled', true)) {
            $honeypot_result = Arcanov_Security_Honeypot_Validator::validate($request);
            if (is_wp_error($honeypot_result)) {
                return $honeypot_result;
            }
        }
        
        // LAYER 5: Timing Analysis
        if (get_option('arcanov_security_timing_enabled', true)) {
            $timing_result = Arcanov_Security_Timing_Analyzer::validate($request);
            if (is_wp_error($timing_result)) {
                return $timing_result;
            }
        }
        
        // LAYER 6: Behavioral Validation
        if (get_option('arcanov_security_behavioral_enabled', true)) {
            $behavioral_result = Arcanov_Security_Behavioral_Validator::validate($request);
            if (is_wp_error($behavioral_result)) {
                return $behavioral_result;
            }
        }
        
        // LAYER 7: reCAPTCHA (if enabled and configured)
        if (get_option('arcanov_security_recaptcha_enabled', false)) {
            $recaptcha_result = Arcanov_Security_Recaptcha_Manager::validate($request);
            if (is_wp_error($recaptcha_result)) {
                return $recaptcha_result;
            }
        }
        
        // LAYER 8: Threat Detection (SQL/XSS)
        if (get_option('arcanov_security_threat_detection_enabled', true)) {
            $threat_result = Arcanov_Security_Threat_Detector::scan($request);
            if (is_wp_error($threat_result)) {
                return $threat_result;
            }
        }
        
        // All layers passed
        Arcanov_Security_Logger::log(
            'request_allowed',
            'Verified request passed all security layers',
            'info',
            [
                'method' => $request->get_method(),
                'route' => $request->get_route()
            ],
            $client_id,
            true // is_verified = true
        );
        
        return $result; // null = continue to route callback
    }
    
    /**
     * Process fingerprint early to establish proper client_id
     * 
     * @param WP_REST_Request $request Request object
     */
    private static function process_fingerprint($request) {
        $params = $request->get_json_params();
        if (!$params) {
            $params = $request->get_body_params();
        }
        
        $behavioral = $params['behavioral'] ?? null;
        if ($behavioral && isset($behavioral['fingerprint'])) {
            // Generate and store fingerprint, marking client as verified
            $fingerprint_data = Arcanov_Security_Client_Fingerprint::generate($behavioral['fingerprint'], true);
            
            // Explicitly mark this client as verified
            Arcanov_Security_Client_Identifier::mark_as_verified($fingerprint_data['hash']);
            
            // Force update the client_id cache to use the full fingerprint
            Arcanov_Security_Client_Identifier::force_update_client_id($fingerprint_data['hash']);
        }
    }
    
    /**
     * Register REST API endpoints
     */
    public static function register_endpoints() {
        register_rest_route('arcanov-security/v1', '/fingerprint-ready', [
            'methods' => 'POST',
            'callback' => [__CLASS__, 'handle_fingerprint_ready'],
            'permission_callback' => '__return_true', // Public endpoint
            'args' => [
                'behavioral' => [
                    'required' => true,
                    'type' => 'object',
                ],
            ],
        ]);
    }
    
    /**
     * Handle fingerprint ready notification
     * 
     * @param WP_REST_Request $request Request object
     * @return WP_REST_Response Response
     */
    public static function handle_fingerprint_ready($request) {
        // error_log('=== FINGERPRINT ENDPOINT CALLED ===');
        // error_log('Request method: ' . $request->get_method());
        
        // Basic security checks
        $client_ip = Arcanov_Security_Client_Identifier::get_client_ip();
        
        // Rate limiting for this specific endpoint (max 5 per minute per IP)
        $rate_limit_key = 'fingerprint_ready_' . $client_ip;
        $current_count = get_transient($rate_limit_key) ?: 0;
        
        if ($current_count > 5) {
            error_log('RATE LIMIT: Too many fingerprint attempts from IP: ' . $client_ip);
            return new WP_Error(
                'rate_limit_exceeded',
                'Too many fingerprint attempts. Please wait.',
                ['status' => 429]
            );
        }
        
        // Increment counter
        set_transient($rate_limit_key, $current_count + 1, 60); // 1 minute
        
        $behavioral = $request->get_param('behavioral');
        // error_log('Behavioral data: ' . json_encode($behavioral));
        
        if (!$behavioral || !isset($behavioral['fingerprint'])) {
            error_log('ERROR: Invalid fingerprint data');
            return new WP_Error(
                'invalid_fingerprint',
                'Invalid fingerprint data',
                ['status' => 400]
            );
        }
        
        // Basic validation of fingerprint structure
        $fingerprint = $behavioral['fingerprint'];
        $required_fields = ['userAgent', 'screen', 'language'];
        
        foreach ($required_fields as $field) {
            if (empty($fingerprint[$field])) {
                error_log('ERROR: Missing fingerprint field: ' . $field);
                return new WP_Error(
                    'invalid_fingerprint',
                    'Incomplete fingerprint data',
                    ['status' => 400]
                );
            }
        }
        
        // error_log('SUCCESS: Processing fingerprint...');
        
        // Generate and store full fingerprint
        $fingerprint_data = Arcanov_Security_Client_Fingerprint::generate($behavioral['fingerprint'], true);
        
        // Update client to verified status
        Arcanov_Security_Client_Identifier::mark_as_verified($fingerprint_data['hash']);
        
        // error_log('Fingerprint processed: ' . $fingerprint_data['hash']);
        
        // Log successful fingerprint establishment
        Arcanov_Security_Logger::log(
            'fingerprint_ready',
            'Client fingerprint established',
            'info',
            [
                'fingerprint_hash' => $fingerprint_data['hash'],
                'components_count' => count($fingerprint_data['components']),
                'has_canvas' => !empty($behavioral['fingerprint']['canvas']),
                'has_webgl' => !empty($behavioral['fingerprint']['webgl']),
                'has_audio' => !empty($behavioral['fingerprint']['audio']),
                'client_ip' => $client_ip
            ],
            $fingerprint_data['hash'], // Use fingerprint as client_id
            true // Now verified
        );
        
        return rest_ensure_response([
            'success' => true,
            'message' => 'Fingerprint established',
            'fingerprint_hash' => substr($fingerprint_data['hash'], 0, 16) . '...' // Partial hash for security
        ]);
    }
}