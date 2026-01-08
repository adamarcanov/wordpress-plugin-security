<?php
/**
 * Dashboard Statistics
 * 
 * Calculates and provides statistics for admin dashboard
 */
class Arcanov_Security_Dashboard_Stats {
    
    /**
     * Get dashboard statistics
     * 
     * @return array Statistics
     */
    public static function get_stats() {
        return [
            'blocked_today' => self::get_blocked_today(),
            'blocked_week' => self::get_blocked_week(),
            'total_bans' => self::get_total_bans(),
            'active_bans' => self::get_active_bans_count(),
            'top_threat' => self::get_top_threat(),
            'requests_today' => self::get_requests_today(),
            'timeline' => self::get_events_timeline(),
            'threat_breakdown' => self::get_threat_breakdown()
        ];
    }
    
    /**
     * Get blocked requests today
     * 
     * @return int Count
     */
    private static function get_blocked_today() {
        global $wpdb;
        
        return (int) $wpdb->get_var(
            "SELECT COUNT(*) FROM {$wpdb->prefix}arcanov_security_log
             WHERE severity IN ('high', 'critical')
             AND DATE(created_at) = CURDATE()"
        );
    }
    
    /**
     * Get blocked requests this week
     * 
     * @return int Count
     */
    private static function get_blocked_week() {
        global $wpdb;
        
        return (int) $wpdb->get_var(
            "SELECT COUNT(*) FROM {$wpdb->prefix}arcanov_security_log
             WHERE severity IN ('high', 'critical')
             AND created_at > DATE_SUB(NOW(), INTERVAL 7 DAY)"
        );
    }
    
    /**
     * Get total bans (all time)
     * 
     * @return int Count
     */
    private static function get_total_bans() {
        global $wpdb;
        
        return (int) $wpdb->get_var(
            "SELECT COUNT(*) FROM {$wpdb->prefix}arcanov_security_bans"
        );
    }
    
    /**
     * Get active bans count
     * 
     * @return int Count
     */
    private static function get_active_bans_count() {
        global $wpdb;
        
        return (int) $wpdb->get_var(
            "SELECT COUNT(*) FROM {$wpdb->prefix}arcanov_security_bans
             WHERE (expires_at IS NULL OR expires_at > NOW())"
        );
    }
    
    /**
     * Get top threat type
     * 
     * @return string Threat type
     */
    private static function get_top_threat() {
        global $wpdb;
        
        $result = $wpdb->get_var(
            "SELECT event_type FROM {$wpdb->prefix}arcanov_security_log
             WHERE severity IN ('high', 'critical')
             AND created_at > DATE_SUB(NOW(), INTERVAL 7 DAY)
             GROUP BY event_type
             ORDER BY COUNT(*) DESC
             LIMIT 1"
        );
        
        return $result ? ucwords(str_replace('_', ' ', $result)) : 'None';
    }
    
    /**
     * Get total requests today
     * 
     * @return int Count
     */
    private static function get_requests_today() {
        global $wpdb;
        
        return (int) $wpdb->get_var(
            "SELECT COUNT(*) FROM {$wpdb->prefix}arcanov_security_log
             WHERE DATE(created_at) = CURDATE()"
        );
    }
    
    /**
     * Get events timeline (last 7 days)
     * 
     * @return array Timeline data
     */
    public static function get_events_timeline() {
        global $wpdb;
        
        $results = $wpdb->get_results(
            "SELECT 
                DATE(created_at) as date,
                severity,
                COUNT(*) as count
             FROM {$wpdb->prefix}arcanov_security_log
             WHERE created_at > DATE_SUB(NOW(), INTERVAL 7 DAY)
             GROUP BY DATE(created_at), severity
             ORDER BY date ASC"
        );
        
        // Format for charting
        $timeline = [];
        foreach ($results as $row) {
            if (!isset($timeline[$row->date])) {
                $timeline[$row->date] = [
                    'date' => $row->date,
                    'info' => 0,
                    'low' => 0,
                    'medium' => 0,
                    'high' => 0,
                    'critical' => 0
                ];
            }
            $timeline[$row->date][$row->severity] = (int) $row->count;
        }
        
        return array_values($timeline);
    }
    
    /**
     * Get threat type breakdown
     * 
     * @param int $days Number of days to analyze
     * @return array Threat breakdown
     */
    public static function get_threat_breakdown($days = 7) {
        global $wpdb;
        
        return $wpdb->get_results($wpdb->prepare(
            "SELECT 
                event_type,
                COUNT(*) as count,
                severity
             FROM {$wpdb->prefix}arcanov_security_log
             WHERE severity IN ('high', 'critical')
             AND created_at > DATE_SUB(NOW(), INTERVAL %d DAY)
             GROUP BY event_type, severity
             ORDER BY count DESC
             LIMIT 10",
            $days
        ));
    }
    
    /**
     * Get recent high-severity events
     * 
     * @param int $limit Number of events
     * @return array Events
     */
    public static function get_recent_threats($limit = 10) {
        return Arcanov_Security_Logger::get_logs([
            'severity' => ['high', 'critical'],
            'limit' => $limit,
            'order_by' => 'created_at',
            'order' => 'DESC'
        ]);
    }
    
    /**
     * Get most targeted endpoints
     * 
     * @param int $days Days to analyze
     * @return array Endpoints
     */
    public static function get_most_targeted_endpoints($days = 7) {
        global $wpdb;
        
        return $wpdb->get_results($wpdb->prepare(
            "SELECT 
                JSON_UNQUOTE(JSON_EXTRACT(event_data, '$.route')) as endpoint,
                COUNT(*) as count
             FROM {$wpdb->prefix}arcanov_security_log
             WHERE severity IN ('high', 'critical')
             AND created_at > DATE_SUB(NOW(), INTERVAL %d DAY)
             AND event_data IS NOT NULL
             GROUP BY endpoint
             ORDER BY count DESC
             LIMIT 10",
            $days
        ));
    }
}