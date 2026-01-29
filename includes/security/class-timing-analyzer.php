<?php
/**
 * Timing Analyzer - Layer 5
 * 
 * Analyzes form fill time to detect bots
 * Bots are typically too fast (<2s) or suspiciously consistent
 */
class Arcanov_Security_Timing_Analyzer {
    
    /**
     * Validate timing data from request
     * 
     * @param WP_REST_Request $request Request object
     * @return WP_Error|true WP_Error if suspicious, true if valid
     */
    public static function validate($request) {
        $params = $request->get_json_params();
        
        if (!$params) {
            $params = $request->get_body_params();
        }
        
        // Get timing data
        $form_loaded_at = $params['form_loaded_at'] ?? 0;
        $form_submitted_at = $params['form_submitted_at'] ?? 0;
        
        if (!$form_loaded_at || !$form_submitted_at) {
            // No timing data - let it pass but log
            // Arcanov_Security_Logger::log(
            //     'timing_data_missing',
            //     'No timing data in request',
            //     'low'
            // );
            return true;
        }
        
        // Calculate time taken (in seconds)
        $time_taken = ($form_submitted_at - $form_loaded_at) / 1000; // Convert ms to seconds
        
        // Get thresholds
        $min_time = (int) get_option('arcanov_security_timing_min', 2); // 2 seconds
        $max_time = (int) get_option('arcanov_security_timing_max', 300); // 5 minutes
        
        // Check if too fast
        if ($time_taken < $min_time) {
            Arcanov_Security_IP_Blocker::add_strike('form_too_fast');
            
            Arcanov_Security_Logger::log(
                'timing_too_fast',
                'Form submitted too quickly',
                'high',
                [
                    'time_taken' => $time_taken,
                    'min_time' => $min_time
                ]
            );
            
            return new WP_Error(
                'timing_invalid',
                'Request validation failed',
                ['status' => 403]
            );
        }
        
        // Check if too slow (possible abandoned form resubmit)
        // if ($time_taken > $max_time) {
        //     Arcanov_Security_Logger::log(
        //         'timing_too_slow',
        //         'Form took too long to submit',
        //         'low',
        //         [
        //             'time_taken' => $time_taken,
        //             'max_time' => $max_time
        //         ]
        //     );
            
        //     return new WP_Error(
        //         'session_expired',
        //         'Session expired. Please refresh and try again.',
        //         ['status' => 403]
        //     );
        // }
        
        // Check for suspiciously consistent timing (advanced bot detection)
        if (self::is_timing_suspicious($time_taken)) {
            Arcanov_Security_Logger::log(
                'timing_suspicious',
                'Suspicious timing pattern detected',
                'medium',
                ['time_taken' => $time_taken]
            );
            
            // Don't block, but increase scrutiny on other layers
            // This is logged for pattern analysis
        }
        
        return true;
    }
    
    /**
     * Check if timing is suspiciously consistent
     * 
     * Bots often submit with very similar timing across requests
     * 
     * @param float $time_taken Time taken in seconds
     * @return bool True if suspicious
     */
    private static function is_timing_suspicious($time_taken) {
        global $wpdb;
        
        $client_id = Arcanov_Security_Client_Identifier::get_client_id();
        
        // Get recent timing data for this client from logs
        $recent_logs = $wpdb->get_results($wpdb->prepare(
            "SELECT event_data FROM {$wpdb->prefix}arcanov_security_log
             WHERE client_id = %s
             AND event_type IN ('timing_too_fast', 'timing_too_slow', 'request_allowed')
             AND created_at > DATE_SUB(NOW(), INTERVAL 1 HOUR)
             ORDER BY created_at DESC
             LIMIT 10",
            $client_id
        ));
        
        if (count($recent_logs) < 3) {
            return false; // Not enough data
        }
        
        // Extract timing values
        $timings = [];
        foreach ($recent_logs as $log) {
            $data = json_decode($log->event_data, true);
            if (isset($data['time_taken'])) {
                $timings[] = (float) $data['time_taken'];
            }
        }
        
        if (count($timings) < 3) {
            return false;
        }
        
        // Calculate standard deviation
        $mean = array_sum($timings) / count($timings);
        $variance = 0;
        foreach ($timings as $timing) {
            $variance += pow($timing - $mean, 2);
        }
        $stddev = sqrt($variance / count($timings));
        
        // If standard deviation is very low (< 0.5 seconds), timing is suspiciously consistent
        if ($stddev < 0.5) {
            return true;
        }
        
        return false;
    }
    
    /**
     * Get timing statistics for client
     * 
     * @param string $client_id Client ID
     * @return array Statistics
     */
    public static function get_client_timing_stats($client_id) {
        global $wpdb;
        
        $logs = $wpdb->get_results($wpdb->prepare(
            "SELECT event_data FROM {$wpdb->prefix}arcanov_security_log
             WHERE client_id = %s
             AND event_type IN ('timing_too_fast', 'timing_too_slow', 'request_allowed')
             AND created_at > DATE_SUB(NOW(), INTERVAL 24 HOUR)
             ORDER BY created_at DESC",
            $client_id
        ));
        
        $timings = [];
        foreach ($logs as $log) {
            $data = json_decode($log->event_data, true);
            if (isset($data['time_taken'])) {
                $timings[] = (float) $data['time_taken'];
            }
        }
        
        if (empty($timings)) {
            return [
                'count' => 0,
                'avg' => 0,
                'min' => 0,
                'max' => 0,
                'stddev' => 0
            ];
        }
        
        $mean = array_sum($timings) / count($timings);
        $variance = 0;
        foreach ($timings as $timing) {
            $variance += pow($timing - $mean, 2);
        }
        $stddev = sqrt($variance / count($timings));
        
        return [
            'count' => count($timings),
            'avg' => round($mean, 2),
            'min' => round(min($timings), 2),
            'max' => round(max($timings), 2),
            'stddev' => round($stddev, 2)
        ];
    }
}