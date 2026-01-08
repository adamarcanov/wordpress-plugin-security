<?php
/**
 * IP Blocker - Layer 1
 * 
 * Blocks banned IPs and manages ban ladder system
 */
class Arcanov_Security_IP_Blocker {
    
    /**
     * Ban ladder configuration (level => duration in seconds)
     */
    const BAN_LADDER = [
        1 => 120,      // 2 minutes
        2 => 300,      // 5 minutes
        3 => 900,      // 15 minutes
        4 => 10800,    // 3 hours
        5 => 86400,    // 24 hours
        6 => 2592000   // 30 days (permanent)
    ];
    
    /**
     * Check if client is blocked
     * 
     * @param string $client_id Client ID
     * @return WP_Error|true WP_Error if blocked, true if allowed
     */
    public static function check($client_id) {
        $ban = self::get_active_ban($client_id);
        
        if ($ban) {
            // Client is banned
            Arcanov_Security_Logger::log(
                'ip_blocked',
                'Blocked IP attempted access',
                'high',
                [
                    'ban_level' => $ban->ban_level,
                    'reason' => $ban->reason,
                    'expires_at' => $ban->expires_at
                ],
                $client_id
            );
            
            return new WP_Error(
                'access_denied',
                'Access denied',
                [
                    'status' => 403,
                    'ban_level' => $ban->ban_level,
                    'expires_at' => $ban->expires_at
                ]
            );
        }
        
        return true;
    }
    
    /**
     * Get active ban for client
     * 
     * @param string $client_id Client ID
     * @return object|null Ban object or null
     */
    public static function get_active_ban($client_id) {
        global $wpdb;
        
        $ban = $wpdb->get_row($wpdb->prepare(
            "SELECT * FROM {$wpdb->prefix}arcanov_security_bans 
             WHERE client_id = %s 
             AND (expires_at IS NULL OR expires_at > NOW())
             ORDER BY created_at DESC 
             LIMIT 1",
            $client_id
        ));
        
        return $ban;
    }
    
    /**
     * Add strike (escalate ban level)
     * 
     * @param string $reason Ban reason
     * @param string|null $client_id Client ID (auto-detect if null)
     * @return int New ban level
     */
    public static function add_strike($reason, $client_id = null) {
        global $wpdb;
        
        if (!$client_id) {
            $client_id = Arcanov_Security_Client_Identifier::get_client_id();
        }
        
        $client_ip = Arcanov_Security_Client_Identifier::get_client_ip();
        
        // Get fingerprint if available
        $fingerprint_hash = null;
        $cached_fingerprint = Arcanov_Security_Client_Fingerprint::get_cached_fingerprint($client_id);
        if ($cached_fingerprint) {
            $fingerprint_hash = $cached_fingerprint['hash'];
        }
        
        // Get last ban within 7 days
        $last_ban = $wpdb->get_row($wpdb->prepare(
            "SELECT * FROM {$wpdb->prefix}arcanov_security_bans 
             WHERE client_id = %s 
             AND created_at > DATE_SUB(NOW(), INTERVAL 7 DAY)
             ORDER BY created_at DESC 
             LIMIT 1",
            $client_id
        ));
        
        // Calculate new ban level
        if ($last_ban) {
            $new_level = min($last_ban->ban_level + 1, 6); // Max level 6
        } else {
            $new_level = 1; // First strike
        }
        
        // Calculate expiry
        $duration = self::BAN_LADDER[$new_level];
        $expires_at = null;
        $ban_type = 'temporary';
        
        if ($new_level >= 6) {
            // Permanent ban
            $ban_type = 'permanent';
            $expires_at = null;
        } else {
            $expires_at = date('Y-m-d H:i:s', time() + $duration);
        }
        
        // Insert new ban
        $wpdb->insert(
            $wpdb->prefix . 'arcanov_security_bans',
            [
                'client_id' => $client_id,
                'client_ip' => $client_ip,
                'fingerprint_hash' => $fingerprint_hash,
                'ban_type' => $ban_type,
                'ban_level' => $new_level,
                'reason' => $reason,
                'expires_at' => $expires_at
            ],
            ['%s', '%s', '%s', '%s', '%d', '%s', '%s']
        );
        
        // Log
        Arcanov_Security_Logger::log(
            'strike_added',
            "Strike added - Ban level {$new_level}",
            'high',
            [
                'ban_level' => $new_level,
                'reason' => $reason,
                'expires_at' => $expires_at,
                'ban_type' => $ban_type
            ],
            $client_id
        );
        
        return $new_level;
    }
    
    /**
     * Manually unban client
     * 
     * @param string $client_id Client ID
     * @return bool Success
     */
    public static function unban($client_id) {
        global $wpdb;
        
        $result = $wpdb->query($wpdb->prepare(
            "DELETE FROM {$wpdb->prefix}arcanov_security_bans 
             WHERE client_id = %s",
            $client_id
        ));
        
        if ($result) {
            Arcanov_Security_Logger::log(
                'manual_unban',
                'Client manually unbanned',
                'info',
                ['client_id' => $client_id]
            );
        }
        
        return $result !== false;
    }
    
    /**
     * Get all active bans
     * 
     * @return array Ban records
     */
    public static function get_all_active_bans() {
        global $wpdb;
        
        return $wpdb->get_results(
            "SELECT * FROM {$wpdb->prefix}arcanov_security_bans 
             WHERE (expires_at IS NULL OR expires_at > NOW())
             ORDER BY created_at DESC"
        );
    }
}