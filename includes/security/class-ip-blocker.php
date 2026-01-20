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
        1 => 120,        // 2 minutes
        2 => 300,        // 5 minutes
        3 => 900,        // 15 minutes
        4 => 10800,      // 3 hours
        5 => 86400,      // 24 hours
        6 => 2592000,    // 30 days (1 month)
        7 => 'permanent' // BLACKLIST - Permanent ban
    ];
    
    /**
     * Get maximum ban level from BAN_LADDER
     */
    private static function get_max_level() {
        return max(array_keys(self::BAN_LADDER));
    }
    
    /**
     * Starting ban levels per threat type (for first offense)
     */
    const STARTING_LEVELS = [
        // Minor violations start at Level 1
        'rate_limit_exceeded' => 1,
        'csrf_validation_failed' => 1,
        'form_too_fast' => 1,
        'timing_suspicious' => 1,
        'recaptcha_low_score' => 1,
        
        // Moderate violations start at Level 2
        'honeypot_filled' => 2,          // Bots
        'no_user_interaction' => 2,      // Headless browsers
        
        // Security threats start at Level 3-5 (aggressive!)
        'sql_injection' => 3,            // Serious attack â†’ 15 minutes
        'xss_attempt' => 3,              // Serious attack â†’ 15 minutes
        'path_traversal' => 4,           // Very serious â†’ 3 hours
        'command_injection' => 5,        // Extremely serious â†’ 24 hours
        'threat_detected' => 3,          // Generic security threat
        
        // Default
        'default' => 1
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
            
            // Calculate remaining time for user-friendly message
            $remaining_time = '';
            $remaining_seconds = 0;
            
            if ($ban->expires_at) {
                $expires = strtotime($ban->expires_at);
                $now = current_time('timestamp');
                $remaining_seconds = max(0, $expires - $now);
                
                if ($remaining_seconds > 0) {
                    if ($remaining_seconds < 60) {
                        $remaining_time = $remaining_seconds . ' seconds';
                    } elseif ($remaining_seconds < 3600) {
                        $minutes = ceil($remaining_seconds / 60);
                        $remaining_time = $minutes . ' minutes';
                    } else {
                        $hours = ceil($remaining_seconds / 3600);
                        $remaining_time = $hours . ' hours';
                    }
                } else {
                    $remaining_time = 'expired (cleaning up...)';
                }
            } else {
                $remaining_time = 'permanent';
            }
            
            // Create user-friendly message based on ban reason and level
            $user_message = self::generate_ban_message($ban, $remaining_time);
            
            Arcanov_Security_Logger::log(
                'ip_blocked',
                'Blocked IP attempted access',
                'high',
                [
                    'ban_level' => $ban->ban_level,
                    'reason' => $ban->reason,
                    'expires_at' => $ban->expires_at,
                    'remaining_seconds' => $remaining_seconds
                ],
                $client_id
            );
            
            return new WP_Error(
                'access_denied',
                $user_message,
                [
                    'status' => 403,
                    'ban_level' => $ban->ban_level,
                    'expires_at' => $ban->expires_at,
                    'remaining_time' => $remaining_time,
                    'remaining_seconds' => $remaining_seconds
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
        
        // Get last ban for progressive decay calculation
        error_log("STRIKE: Querying for last ban...");
        
        $current_wp_mysql_time = current_time('mysql');
        $current_wp_timestamp = current_time('timestamp');
        
        // Get last ban regardless of time (for decay calculation)
        $last_ban = $wpdb->get_row($wpdb->prepare(
            "SELECT * FROM {$wpdb->prefix}arcanov_security_bans 
             WHERE client_id = %s 
             ORDER BY created_at DESC 
             LIMIT 1",
            $client_id
        ));
        
        error_log("STRIKE: Last ban query completed");
        error_log("STRIKE DEBUG - Progressive Decay System Active");
        
        // DEBUG: Log ban escalation logic
        error_log("STRIKE DEBUG - Client ID: " . substr($client_id, 0, 16) . "...");
        error_log("STRIKE DEBUG - Last ban found: " . ($last_ban ? 'YES' : 'NO'));
        
        // Get starting level for this threat type
        $starting_level = self::STARTING_LEVELS[$reason] ?? self::STARTING_LEVELS['default'];
        $new_level = $starting_level; // Will be overridden by logic below
        
        if ($last_ban) {
            $ban_created_timestamp = strtotime($last_ban->created_at);
            $time_since_last_ban = $current_wp_timestamp - $ban_created_timestamp;
            $last_ban_duration = self::BAN_LADDER[$last_ban->ban_level] ?? 0;
            
            // Get decay timeout based on threat type
            $threat_specific_timeouts = [
                'sql_injection' => 86400,      // 24 hours for security threats
                'xss_attempt' => 86400,        // 24 hours
                'path_traversal' => 86400,     // 24 hours
                'command_injection' => 86400,  // 24 hours
                'threat_detected' => 86400     // 24 hours
            ];
            
            // For security threats, use fixed 24h decay. For others, use ban duration based decay
            if (isset($threat_specific_timeouts[$reason])) {
                $total_decay_time = $threat_specific_timeouts[$reason]; // 24 hours for security threats
                error_log("STRIKE DEBUG - Security threat: using fixed 24h decay time");
            } else {
                $total_decay_time = $last_ban_duration * 2; // Double the ban time for performance issues
                error_log("STRIKE DEBUG - Performance issue: using 2x ban duration decay time");
            }
            
            error_log("STRIKE DEBUG - Last ban level: " . $last_ban->ban_level);
            error_log("STRIKE DEBUG - Last ban reason: " . $last_ban->reason);
            error_log("STRIKE DEBUG - Current threat: " . $reason);
            error_log("STRIKE DEBUG - Starting level for '{$reason}': {$starting_level}");
            error_log("STRIKE DEBUG - Last ban created: " . $last_ban->created_at);
            error_log("STRIKE DEBUG - Last ban duration: {$last_ban_duration}s");
            error_log("STRIKE DEBUG - Total decay time: {$total_decay_time}s");
            error_log("STRIKE DEBUG - Time since last ban: {$time_since_last_ban}s");
            
            // STEP 1: Calculate current level (with decay applied)
            $current_level = $last_ban->ban_level;
            $max_level = self::get_max_level();
            
            if ($time_since_last_ban >= $total_decay_time) {
                $current_level = max(1, $last_ban->ban_level - 1); // Absolute minimum is 1
                $current_level = min($current_level, $max_level); // Safety: max is dynamic
                error_log("STRIKE DEBUG - Decay applied to current level: {$last_ban->ban_level} â†’ {$current_level} (waited {$time_since_last_ban}s >= {$total_decay_time}s)");
            } else {
                $current_level = min($current_level, $max_level); // Safety check
                error_log("STRIKE DEBUG - No decay applied: {$current_level} (waited only {$time_since_last_ban}s < {$total_decay_time}s)");
            }
            
            // STEP 2: Apply escalation based on timing and threat type
            if ($time_since_last_ban < 60) {
                // Cooldown period - no escalation, same level
                $new_level = $current_level;
                error_log("STRIKE DEBUG - Within 60s cooldown, keeping current level: {$new_level}");
            } else {
                // Different escalation based on threat type
                $max_level = self::get_max_level();
                $max_escalation_level = $max_level - 1; // Level 6 - never escalate directly to permanent
                
                if ($starting_level > 1) {
                    // Security threats: add the starting level (but cap at Level 6)
                    $new_level = min($current_level + $starting_level, $max_escalation_level);
                    error_log("STRIKE DEBUG - Security threat escalation: {$current_level} + {$starting_level} = {$new_level} (capped at {$max_escalation_level})");
                } else {
                    // Normal threats: add 1 level (cap at Level 6)
                    $new_level = min($current_level + 1, $max_escalation_level);
                    error_log("STRIKE DEBUG - Normal escalation: {$current_level} + 1 = {$new_level} (capped at {$max_escalation_level})");
                }
                
                // SPECIAL CASE: Only Level 6 can go to Level 7 (permanent)
                if ($current_level >= ($max_level - 1)) { // Level 6 or higher
                    $new_level = min($current_level + 1, $max_level); // Allow Level 6 â†’ Level 7
                    error_log("STRIKE DEBUG - Level 6+ escalation: {$current_level} + 1 = {$new_level} (permanent path)");
                }
                
                // Extra safety: ensure we never exceed max level
                if ($new_level > $max_level) {
                    error_log("STRIKE DEBUG - WARNING: Level {$new_level} exceeded maximum! Capping at {$max_level}.");
                    $new_level = $max_level;
                }
            }
        } else {
            error_log("STRIKE DEBUG - No previous bans found, starting at Level {$starting_level} for '{$reason}'");
        }
        
        // Final safety check - ensure level is within bounds
        $max_level = self::get_max_level();
        $new_level = max(1, min($new_level, $max_level)); // Force between 1 and max
        
        error_log("STRIKE DEBUG - Final ban level (safety checked): $new_level");
        error_log("STRIKE DEBUG - Ban duration: " . (self::BAN_LADDER[$new_level] ?? 'undefined!') . " seconds");
        
        // Calculate expiry with safety check
        $fallback_level = $max_level - 1; // Level 6 (30 days) as fallback, not Level 7 (permanent)
        $duration = self::BAN_LADDER[$new_level] ?? self::BAN_LADDER[$fallback_level];
        
        // Handle permanent bans (Level 7)
        if ($new_level >= $max_level) {
            $duration = 'permanent';
            error_log("STRIKE DEBUG - Level {$new_level} - PERMANENT BAN (Blacklist)");
        } else {
            error_log("STRIKE DEBUG - Ban duration: {$duration} seconds");
        }
        $expires_at = null;
        $ban_type = 'temporary';
        
        if ($duration === 'permanent') {
            // Level 7 - Permanent blacklist ban
            $ban_type = 'permanent';
            $expires_at = null;
        } else {
            // Levels 1-6 - Temporary bans with durations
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
        
        // Get ban info before deletion for logging
        $ban_info = $wpdb->get_row($wpdb->prepare(
            "SELECT * FROM {$wpdb->prefix}arcanov_security_bans 
             WHERE client_id = %s 
             ORDER BY created_at DESC 
             LIMIT 1",
            $client_id
        ));
        
        $result = $wpdb->query($wpdb->prepare(
            "DELETE FROM {$wpdb->prefix}arcanov_security_bans 
             WHERE client_id = %s",
            $client_id
        ));
        
        if ($result) {
            // Enhanced admin logging
            Arcanov_Security_Logger::log(
                'admin_manual_unban',
                'Client manually unbanned by admin',
                'info',
                [
                    'admin_user_id' => get_current_user_id(),
                    'admin_username' => wp_get_current_user()->user_login,
                    'admin_display_name' => wp_get_current_user()->display_name,
                    'unbanned_client_id' => $client_id,
                    'previous_ban_level' => $ban_info ? $ban_info->ban_level : null,
                    'previous_ban_reason' => $ban_info ? $ban_info->reason : null,
                    'ban_created_at' => $ban_info ? $ban_info->created_at : null
                ]
            );
        }
        
        return $result !== false;
    }
    
    /**
     * Generate user-friendly ban message
     * 
     * @param object $ban Ban object
     * @param string $remaining_time Remaining time string
     * @return string User-friendly message
     */
    private static function generate_ban_message($ban, $remaining_time) {
        $reason_messages = [
            'rate_limit_exceeded' => [
                1 => "Too many requests detected. Please slow down and try again in {$remaining_time}.",
                2 => "Multiple rapid requests blocked. Access suspended for {$remaining_time}.",
                3 => "Repeated rate limit violations. Access blocked for {$remaining_time}.",
                'default' => "Excessive request frequency detected. Access denied for {$remaining_time}."
            ],
            'csrf_validation_failed' => [
                1 => "Security token expired. Please refresh the page and try again in {$remaining_time}.",
                2 => "Multiple security violations detected. Access suspended for {$remaining_time}.",
                'default' => "Security validation failed. Access denied for {$remaining_time}."
            ],
            'honeypot_filled' => [
                1 => "Suspicious activity detected. Please wait {$remaining_time} before trying again.",
                'default' => "Bot activity detected. Access denied for {$remaining_time}."
            ],
            'no_user_interaction' => [
                1 => "Browser verification required. Please enable JavaScript and wait {$remaining_time}.",
                'default' => "Automated access detected. Access denied for {$remaining_time}."
            ],
            'form_too_fast' => [
                1 => "Form submitted too quickly. Please wait {$remaining_time} before trying again.",
                'default' => "Suspicious form submission speed. Access denied for {$remaining_time}."
            ],
            'threat_detected' => [
                'default' => "Security threat detected. Access permanently denied."
            ],
            'sql_injection' => [
                'default' => "Malicious request blocked. Access permanently denied."
            ],
            'xss_attempt' => [
                'default' => "Cross-site scripting attempt blocked. Access permanently denied."
            ],
            'recaptcha_low_score' => [
                1 => "Security verification failed. Please try again in {$remaining_time}.",
                'default' => "Bot behavior detected. Access denied for {$remaining_time}."
            ]
        ];
        
        $reason = $ban->reason;
        $level = (int) $ban->ban_level;
        
        // Get message template for this reason and level
        if (isset($reason_messages[$reason])) {
            $templates = $reason_messages[$reason];
            
            if (isset($templates[$level])) {
                $message = $templates[$level];
            } elseif (isset($templates['default'])) {
                $message = $templates['default'];
            } else {
                $message = "Access temporarily restricted. Please try again in {$remaining_time}.";
            }
        } else {
            // Generic fallback message
            if ($remaining_time === 'permanent') {
                $message = "Access permanently denied due to security violations.";
            } else {
                $message = "Access temporarily restricted. Please try again in {$remaining_time}.";
            }
        }
        
        return $message;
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