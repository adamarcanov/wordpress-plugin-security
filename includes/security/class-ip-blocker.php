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
        
        // Use WordPress current time for consistent timezone handling
        $current_wp_mysql_time = current_time('mysql');
        
        $ban = $wpdb->get_row($wpdb->prepare(
            "SELECT * FROM {$wpdb->prefix}arcanov_security_bans 
             WHERE client_id = %s 
             AND (expires_at IS NULL OR expires_at > %s)
             ORDER BY created_at DESC 
             LIMIT 1",
            $client_id,
            $current_wp_mysql_time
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
        
        // FORCE DEBUG - zawsze loguj
        error_log("=== STRIKE DEBUG START ===");
        error_log("STRIKE: Reason = $reason");
        
        if (!$client_id) {
            $client_id = Arcanov_Security_Client_Identifier::get_client_id();
        }
        
        error_log("STRIKE: Client ID = " . substr($client_id, 0, 16) . "...");
        
        $client_ip = Arcanov_Security_Client_Identifier::get_client_ip();
        error_log("STRIKE: Client IP = $client_ip");
        error_log("STRIKE: About to get fingerprint...");
        
        // Get fingerprint if available
        error_log("STRIKE: Getting fingerprint...");
        $fingerprint_hash = null;
        $cached_fingerprint = Arcanov_Security_Client_Fingerprint::get_cached_fingerprint($client_id);
        if ($cached_fingerprint) {
            $fingerprint_hash = $cached_fingerprint['hash'];
            error_log("STRIKE: Got fingerprint hash = " . substr($fingerprint_hash, 0, 16) . "...");
        } else {
            error_log("STRIKE: No cached fingerprint found");
        }
        
        // Get last ban within 1 hour, BUT ignore bans from last 60 seconds (cooldown period)
        // Use WordPress time for consistency
        error_log("STRIKE: Querying for last ban...");
        
        $current_wp_mysql_time = current_time('mysql');
        $one_hour_ago = date('Y-m-d H:i:s', current_time('timestamp') - 3600);
        $sixty_seconds_ago = date('Y-m-d H:i:s', current_time('timestamp') - 60);
        
        $last_ban = $wpdb->get_row($wpdb->prepare(
            "SELECT * FROM {$wpdb->prefix}arcanov_security_bans 
             WHERE client_id = %s 
             AND created_at > %s
             AND created_at < %s
             ORDER BY created_at DESC 
             LIMIT 1",
            $client_id,
            $one_hour_ago,
            $sixty_seconds_ago
        ));
        
        error_log("STRIKE: Last ban query completed");
        error_log("STRIKE DEBUG - Cooldown active: ignoring bans from last 60 seconds");
        
        // DEBUG: Log ban escalation logic
        error_log("STRIKE DEBUG - Client ID: " . substr($client_id, 0, 16) . "...");
        error_log("STRIKE DEBUG - Last ban found: " . ($last_ban ? 'YES' : 'NO'));
        if ($last_ban) {
            error_log("STRIKE DEBUG - Last ban level: " . $last_ban->ban_level);
            error_log("STRIKE DEBUG - Last ban reason: " . $last_ban->reason);
            error_log("STRIKE DEBUG - Last ban created: " . $last_ban->created_at);
        } else {
            error_log("STRIKE DEBUG - No qualifying ban found (either no bans or within 60s cooldown)");
        }
        
        // Calculate new ban level
        if ($last_ban) {
            $new_level = min($last_ban->ban_level + 1, 6); // Max level 6
        } else {
            $new_level = 1; // First strike
        }
        
        error_log("STRIKE DEBUG - New ban level: $new_level");
        error_log("STRIKE DEBUG - Ban duration: " . self::BAN_LADDER[$new_level] . " seconds");
        
        // Calculate expiry
        $duration = self::BAN_LADDER[$new_level];
        $expires_at = null;
        $ban_type = 'temporary';
        
        if ($new_level >= 6) {
            // Permanent ban
            $ban_type = 'permanent';
            $expires_at = null;
        } else {
            // Use WordPress timezone-aware time
            $current_wp_timestamp = current_time('timestamp');
            $expires_at = date('Y-m-d H:i:s', $current_wp_timestamp + $duration);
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
        
        // Use WordPress current time for consistent timezone handling
        $current_wp_mysql_time = current_time('mysql');
        
        return $wpdb->get_results($wpdb->prepare(
            "SELECT * FROM {$wpdb->prefix}arcanov_security_bans 
             WHERE (expires_at IS NULL OR expires_at > %s)
             ORDER BY created_at DESC",
            $current_wp_mysql_time
        ));
    }
}