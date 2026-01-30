<?php

/**
 * AJAX handler for client details
 */
add_action('wp_ajax_arcanov_get_client_details', 'handle_arcanov_get_client_details');

function handle_arcanov_get_client_details() {
    // Verify nonce
    if (!wp_verify_nonce($_POST['nonce'], 'arcanov_client_details')) {
        wp_die('Security check failed');
    }
    
    // Check permissions
    if (!current_user_can('manage_options')) {
        wp_die('Insufficient permissions');
    }
    
    $client_id = sanitize_text_field($_POST['client_id']);
    
    global $wpdb;
    
    try {
        // Get client basic information
        $fingerprint_data = $wpdb->get_row($wpdb->prepare(
            "SELECT * FROM {$wpdb->prefix}arcanov_security_fingerprints 
             WHERE fingerprint_hash = %s",
            $client_id
        ));
        
        if (!$fingerprint_data) {
            wp_send_json_error('Client not found');
        }
        
        // Get total unique IPs count
        $total_unique_ips = $wpdb->get_var($wpdb->prepare(
            "SELECT COUNT(DISTINCT client_ip)
             FROM {$wpdb->prefix}arcanov_security_log
             WHERE client_id = %s AND client_ip IS NOT NULL",
            $client_id
        ));

        // Get IP history (last 20)
        $ip_history = $wpdb->get_results($wpdb->prepare(
            "SELECT DISTINCT client_ip as ip,
                    MIN(created_at) as first_seen,
                    MAX(created_at) as last_seen
             FROM {$wpdb->prefix}arcanov_security_log
             WHERE client_id = %s AND client_ip IS NOT NULL
             GROUP BY client_ip
             ORDER BY last_seen DESC
             LIMIT 20",
            $client_id
        ));

        // Format IP history
        $formatted_ip_history = [];
        foreach ($ip_history as $ip) {
            $formatted_ip_history[] = [
                'ip' => $ip->ip,
                'first_seen' => date('Y-m-d H:i:s', strtotime($ip->first_seen)),
                'last_seen' => date('Y-m-d H:i:s', strtotime($ip->last_seen))
            ];
        }
        
        // Get security events with pagination (last 20 for now)
        $security_events = $wpdb->get_results($wpdb->prepare(
            "SELECT l.*, td.request_method, td.request_headers, td.full_payload, 
                    td.matched_patterns, td.parameter_name
             FROM {$wpdb->prefix}arcanov_security_log l
             LEFT JOIN {$wpdb->prefix}arcanov_security_threat_details td ON l.id = td.log_id
             WHERE l.client_id = %s
             ORDER BY l.created_at DESC",
            $client_id
        ));
        
        // Format security events
        $formatted_events = [];
        foreach ($security_events as $event) {
            $event_data = [
                'event_type' => $event->event_type,
                'event_type_display' => ucwords(str_replace('_', ' ', $event->event_type)),
                'severity' => $event->severity,
                'message' => $event->message,
                'created_at' => date('Y-m-d H:i:s', strtotime($event->created_at)),
                'threat_details' => null
            ];
            
            // Add threat details if available
            if ($event->full_payload) {
                $event_data['threat_details'] = [
                    'parameter_name' => $event->parameter_name,
                    'request_method' => $event->request_method,
                    'full_payload' => $event->full_payload,
                    'matched_patterns' => json_decode($event->matched_patterns, true),
                    'request_headers' => json_decode($event->request_headers, true)
                ];
            }
            
            $formatted_events[] = $event_data;
        }
        
        // Parse fingerprint_data for URL stats
        $decoded_fingerprint = $fingerprint_data->fingerprint_data ? json_decode($fingerprint_data->fingerprint_data, true) : [];
        $url_stats = $decoded_fingerprint['url_stats'] ?? [];

        // Sort URL stats by count (descending) and get top 20
        arsort($url_stats);
        $top_urls = array_slice($url_stats, 0, 20, true);

        // Prepare response data
        $response_data = [
            'fingerprint_hash' => $fingerprint_data->fingerprint_hash,
            'current_ip' => $fingerprint_data->client_ip,
            'first_seen' => date('Y-m-d H:i:s', strtotime($fingerprint_data->first_seen)),
            'last_seen' => date('Y-m-d H:i:s', strtotime($fingerprint_data->last_seen)),
            'request_count' => $fingerprint_data->request_count,
            'ip_history' => $formatted_ip_history,
            'total_unique_ips' => (int) $total_unique_ips,
            'url_stats' => $top_urls,
            'total_urls' => count($url_stats),
            'security_events' => $formatted_events
        ];
        
        wp_send_json_success($response_data);
        
    } catch (Exception $e) {
        wp_send_json_error('Database error: ' . $e->getMessage());
    }
}

/**
 * AJAX handler for async DNS lookups
 */
add_action('wp_ajax_arcanov_dns_lookup', 'handle_arcanov_dns_lookup');

function handle_arcanov_dns_lookup() {
    // Security check
    if (!check_ajax_referer('arcanov_dns_lookup', 'nonce', false)) {
        wp_send_json_error('Security check failed');
    }
    
    // Admin capability check
    if (!current_user_can('manage_options')) {
        wp_send_json_error('Insufficient permissions');
    }
    
    $ip = sanitize_text_field($_POST['ip']);
    
    if (!filter_var($ip, FILTER_VALIDATE_IP)) {
        wp_send_json_error('Invalid IP address');
    }
    
    // Perform DNS lookup with error handling
    $domain = gethostbyaddr($ip);
    
    if ($domain !== $ip) {
        wp_send_json_success(['domain' => $domain]);
    } else {
        wp_send_json_error('No DNS resolution');
    }
}