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
        
        // Skip for GET requests (read-only, less risky)
        if ($request->get_method() === 'GET') {
            return $result;
        }
        
        // Get client info
        $client_id = Arcanov_Security_Client_Identifier::get_client_id();
        $client_ip = Arcanov_Security_Client_Identifier::get_client_ip();
        
        // Check whitelist first
        if (Arcanov_Security_Client_Identifier::is_whitelisted()) {
            Arcanov_Security_Logger::log(
                'whitelisted_access',
                'Whitelisted client allowed',
                'info',
                ['ip' => $client_ip]
            );
            return $result;
        }
        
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
            'Request passed all security layers',
            'info',
            [
                'method' => $request->get_method(),
                'route' => $request->get_route()
            ]
        );
        
        return $result; // null = continue to route callback
    }
}