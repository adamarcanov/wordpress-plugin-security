<?php
/**
 * Security Logger
 * 
 * Handles all security event logging to database
 */
class Arcanov_Security_Logger {
    
    /**
     * Log security event
     * 
     * @param string $event_type Event type (e.g., 'ip_blocked', 'rate_limit_exceeded')
     * @param string $message Human-readable message
     * @param string $severity Severity level (info, low, medium, high, critical)
     * @param array|null $data Additional event data
     * @param string|null $client_id Optional client ID (auto-detected if null)
     * @param bool|null $is_verified Whether client is verified (auto-detect if null)
     * @return int|false Insert ID or false on failure
     */
    public static function log($event_type, $message, $severity = 'medium', $data = null, $client_id = null, $is_verified = null) {
        global $wpdb;
        
        // Get client info
        if (!$client_id) {
            $client_id = Arcanov_Security_Client_Identifier::get_client_id();
        }
        
        // Auto-detect verification status if not provided
        if ($is_verified === null) {
            $is_verified = Arcanov_Security_Client_Identifier::is_verified($client_id);
        }
        
        $client_ip = Arcanov_Security_Client_Identifier::get_client_ip();
        $user_agent = Arcanov_Security_Client_Identifier::get_user_agent();
        
        // Get fingerprint if available
        $fingerprint_hash = null;
        if (class_exists('Arcanov_Security_Client_Fingerprint')) {
            $fingerprint = Arcanov_Security_Client_Fingerprint::get_cached_fingerprint();
            if ($fingerprint) {
                $fingerprint_hash = $fingerprint['hash'];
            }
        }
        
        // Insert log
        $result = $wpdb->insert(
            $wpdb->prefix . 'arcanov_security_log',
            [
                'event_type' => $event_type,
                'severity' => $severity,
                'message' => $message,
                'event_data' => $data ? json_encode($data) : null,
                'client_id' => $client_id,
                'client_ip' => $client_ip,
                'user_agent' => $user_agent,
                'fingerprint_hash' => $fingerprint_hash,
                'is_verified' => $is_verified ? 1 : 0
            ],
            [
                '%s', // event_type
                '%s', // severity
                '%s', // message
                '%s', // event_data
                '%s', // client_id
                '%s', // client_ip
                '%s', // user_agent
                '%s', // fingerprint_hash
                '%d'  // is_verified
            ]
        );
        
        return $result ? $wpdb->insert_id : false;
    }
    
    /**
     * Get logs with filters
     * 
     * @param array $args Query arguments
     * @return array Log entries
     */
    public static function get_logs($args = []) {
        global $wpdb;
        
        $defaults = [
            'event_type' => null,
            'severity' => null,
            'client_id' => null,
            'client_ip' => null,
            'fingerprint_hash' => null,
            'date_from' => null,
            'date_to' => null,
            'limit' => 100,
            'offset' => 0,
            'order_by' => 'created_at',
            'order' => 'DESC'
        ];
        
        $args = wp_parse_args($args, $defaults);
        
        // Build WHERE clause
        $where = ['1=1'];
        $prepare_args = [];
        
        if ($args['event_type']) {
            $where[] = 'event_type = %s';
            $prepare_args[] = $args['event_type'];
        }
        
        if ($args['severity']) {
            $where[] = 'severity = %s';
            $prepare_args[] = $args['severity'];
        }
        
        if ($args['client_id']) {
            $where[] = 'client_id = %s';
            $prepare_args[] = $args['client_id'];
        }
        
        if ($args['client_ip']) {
            $where[] = 'client_ip = %s';
            $prepare_args[] = $args['client_ip'];
        }
        
        if ($args['fingerprint_hash']) {
            $where[] = 'fingerprint_hash = %s';
            $prepare_args[] = $args['fingerprint_hash'];
        }
        
        if ($args['date_from']) {
            $where[] = 'created_at >= %s';
            $prepare_args[] = $args['date_from'];
        }
        
        if ($args['date_to']) {
            $where[] = 'created_at <= %s';
            $prepare_args[] = $args['date_to'];
        }
        
        $where_sql = implode(' AND ', $where);
        
        // Build ORDER BY
        $order_by = esc_sql($args['order_by']);
        $order = esc_sql($args['order']);
        
        // Build LIMIT
        $limit = absint($args['limit']);
        $offset = absint($args['offset']);
        
        // Query
        $sql = "SELECT * FROM {$wpdb->prefix}arcanov_security_log 
                WHERE {$where_sql} 
                ORDER BY {$order_by} {$order} 
                LIMIT {$limit} OFFSET {$offset}";
        
        if (!empty($prepare_args)) {
            $sql = $wpdb->prepare($sql, $prepare_args);
        }
        
        return $wpdb->get_results($sql);
    }
    
    /**
     * Get log count with filters
     * 
     * @param array $args Query arguments
     * @return int Count
     */
    public static function get_logs_count($args = []) {
        global $wpdb;
        
        $where = ['1=1'];
        $prepare_args = [];
        
        if (!empty($args['event_type'])) {
            $where[] = 'event_type = %s';
            $prepare_args[] = $args['event_type'];
        }
        
        if (!empty($args['severity'])) {
            $where[] = 'severity = %s';
            $prepare_args[] = $args['severity'];
        }
        
        if (!empty($args['client_id'])) {
            $where[] = 'client_id = %s';
            $prepare_args[] = $args['client_id'];
        }
        
        $where_sql = implode(' AND ', $where);
        
        $sql = "SELECT COUNT(*) FROM {$wpdb->prefix}arcanov_security_log WHERE {$where_sql}";
        
        if (!empty($prepare_args)) {
            $sql = $wpdb->prepare($sql, $prepare_args);
        }
        
        return (int) $wpdb->get_var($sql);
    }
    
    /**
     * Delete old logs
     * 
     * @param int $days Delete logs older than X days
     * @return int Number of deleted rows
     */
    public static function delete_old_logs($days = 30) {
        global $wpdb;
        
        return $wpdb->query($wpdb->prepare(
            "DELETE FROM {$wpdb->prefix}arcanov_security_log 
             WHERE created_at < DATE_SUB(NOW(), INTERVAL %d DAY)",
            $days
        ));
    }
}