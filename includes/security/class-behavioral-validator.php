<?php
/**
 * Behavioral Validator - Layer 6
 * 
 * Validates user interaction data (mouse, touch, keyboard)
 * Headless browsers typically have no real user interactions
 */
class Arcanov_Security_Behavioral_Validator {
    
    /**
     * Validate behavioral data from request
     * 
     * @param WP_REST_Request $request Request object
     * @return WP_Error|true WP_Error if suspicious, true if valid
     */
    public static function validate($request) {
        $params = $request->get_json_params();
        
        if (!$params) {
            $params = $request->get_body_params();
        }
        
        // Get behavioral data
        $behavioral = $params['behavioral'] ?? null;
        
        if (!$behavioral || !is_array($behavioral)) {
            // No behavioral data - suspicious
            Arcanov_Security_Logger::log(
                'behavioral_missing',
                'No behavioral data in request',
                'medium'
            );
            
            // Don't hard block, but flag as suspicious
            return true;
        }
        
        // Extract interaction flags
        $has_mouse = $behavioral['hasMouse'] ?? false;
        $has_touch = $behavioral['hasTouch'] ?? false;
        $has_keyboard = $behavioral['hasKeyboard'] ?? false;
        $interaction_count = $behavioral['interactionCount'] ?? 0;
        $timespan = $behavioral['timespan'] ?? 0;
        
        // Get fingerprint data if available
        $fingerprint = $behavioral['fingerprint'] ?? null;
        
        // Store/update fingerprint
        if ($fingerprint && get_option('arcanov_security_fingerprinting_enabled', true)) {
            $client_id = Arcanov_Security_Client_Identifier::get_client_id();
            $fingerprint_data = Arcanov_Security_Client_Fingerprint::generate($fingerprint);
            
            // Store in database
            Arcanov_Security_Client_Fingerprint::store(
                $fingerprint_data['hash'],
                $fingerprint_data['components']
            );
            
            // Cache in session
            Arcanov_Security_Client_Fingerprint::cache_fingerprint($client_id, $fingerprint_data);
            
            // Check if fingerprint changed (possible device switch or spoofing)
            if (Arcanov_Security_Client_Fingerprint::has_changed($client_id, $fingerprint_data['hash'])) {
                Arcanov_Security_Logger::log(
                    'fingerprint_changed',
                    'Client fingerprint changed',
                    'medium',
                    [
                        'old_hash' => Arcanov_Security_Client_Fingerprint::get_cached_fingerprint($client_id)['hash'] ?? 'none',
                        'new_hash' => $fingerprint_data['hash']
                    ]
                );
            }
        }
        
        // Check for ANY interaction
        if (!$has_mouse && !$has_touch && !$has_keyboard) {
            // No interaction at all - headless browser
            Arcanov_Security_IP_Blocker::add_strike('no_user_interaction');
            
            Arcanov_Security_Logger::log(
                'behavioral_no_interaction',
                'No user interaction detected - possible bot',
                'critical',
                [
                    'has_mouse' => $has_mouse,
                    'has_touch' => $has_touch,
                    'has_keyboard' => $has_keyboard
                ]
            );
            
            return new WP_Error(
                'bot_detected',
                'Request validation failed',
                ['status' => 403]
            );
        }
        
        // Get minimum interaction requirements
        $min_interactions = (int) get_option('arcanov_security_behavioral_min_interactions', 3);
        $min_timespan = (int) get_option('arcanov_security_behavioral_min_timespan', 1000); // 1 second
        
        // Check interaction count
        if ($interaction_count < $min_interactions) {
            Arcanov_Security_Logger::log(
                'behavioral_too_few_interactions',
                'Too few user interactions',
                'high',
                [
                    'interaction_count' => $interaction_count,
                    'min_required' => $min_interactions
                ]
            );
            
            return new WP_Error(
                'insufficient_interaction',
                'Request validation failed',
                ['status' => 403]
            );
        }
        
        // Check timespan (interactions should span some time)
        if ($timespan < $min_timespan) {
            Arcanov_Security_Logger::log(
                'behavioral_timespan_too_short',
                'Interaction timespan too short',
                'medium',
                [
                    'timespan' => $timespan,
                    'min_required' => $min_timespan
                ]
            );
            
            return new WP_Error(
                'suspicious_interaction',
                'Request validation failed',
                ['status' => 403]
            );
        }
        
        // All checks passed
        Arcanov_Security_Logger::log(
            'behavioral_valid',
            'Behavioral validation passed',
            'info',
            [
                'has_mouse' => $has_mouse,
                'has_touch' => $has_touch,
                'has_keyboard' => $has_keyboard,
                'interaction_count' => $interaction_count,
                'timespan' => $timespan
            ]
        );
        
        return true;
    }
    
    /**
     * Analyze behavioral patterns for client
     * 
     * @param string $client_id Client ID
     * @return array Analysis results
     */
    public static function analyze_client_behavior($client_id) {
        global $wpdb;
        
        // Get recent behavioral logs
        $logs = $wpdb->get_results($wpdb->prepare(
            "SELECT event_data FROM {$wpdb->prefix}arcanov_security_log
             WHERE client_id = %s
             AND event_type IN ('behavioral_valid', 'behavioral_no_interaction', 'behavioral_too_few_interactions')
             AND created_at > DATE_SUB(NOW(), INTERVAL 24 HOUR)
             ORDER BY created_at DESC
             LIMIT 50",
            $client_id
        ));
        
        if (empty($logs)) {
            return [
                'total_requests' => 0,
                'mouse_percentage' => 0,
                'touch_percentage' => 0,
                'keyboard_percentage' => 0,
                'avg_interactions' => 0,
                'suspicious_count' => 0
            ];
        }
        
        $mouse_count = 0;
        $touch_count = 0;
        $keyboard_count = 0;
        $total_interactions = 0;
        $suspicious_count = 0;
        
        foreach ($logs as $log) {
            $data = json_decode($log->event_data, true);
            
            if (isset($data['has_mouse']) && $data['has_mouse']) {
                $mouse_count++;
            }
            if (isset($data['has_touch']) && $data['has_touch']) {
                $touch_count++;
            }
            if (isset($data['has_keyboard']) && $data['has_keyboard']) {
                $keyboard_count++;
            }
            if (isset($data['interaction_count'])) {
                $total_interactions += $data['interaction_count'];
            }
            if (!isset($data['has_mouse']) || (!$data['has_mouse'] && !$data['has_touch'] && !$data['has_keyboard'])) {
                $suspicious_count++;
            }
        }
        
        $total = count($logs);
        
        return [
            'total_requests' => $total,
            'mouse_percentage' => round(($mouse_count / $total) * 100, 2),
            'touch_percentage' => round(($touch_count / $total) * 100, 2),
            'keyboard_percentage' => round(($keyboard_count / $total) * 100, 2),
            'avg_interactions' => round($total_interactions / $total, 2),
            'suspicious_count' => $suspicious_count
        ];
    }
    
    /**
     * Detect device type from behavioral data
     * 
     * @param array $behavioral Behavioral data
     * @return string Device type (desktop, mobile, tablet, unknown)
     */
    public static function detect_device_type($behavioral) {
        $has_mouse = $behavioral['hasMouse'] ?? false;
        $has_touch = $behavioral['hasTouch'] ?? false;
        $has_keyboard = $behavioral['hasKeyboard'] ?? false;
        
        if ($has_touch && !$has_mouse && !$has_keyboard) {
            return 'mobile';
        }
        
        if ($has_mouse && $has_keyboard && !$has_touch) {
            return 'desktop';
        }
        
        if ($has_touch && ($has_mouse || $has_keyboard)) {
            return 'tablet';
        }
        
        return 'unknown';
    }
}