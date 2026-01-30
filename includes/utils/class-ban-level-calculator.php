<?php
/**
 * Ban Level Calculator
 *
 * Handles dynamic calculation of current ban levels with decay applied.
 * This allows the system to determine the actual ban level at any point in time
 * without requiring a cron job to update the database.
 *
 * @package ArcanovSecurity
 */

if (!defined('ABSPATH')) {
    exit;
}

class Arcanov_Security_Ban_Level_Calculator {

    /**
     * Calculate current effective ban level with decay applied
     * Returns the actual ban level at this moment in time, considering decay
     *
     * @param object|array $ban_data Ban data with ban_level, created_at, reason
     * @return int Current ban level (0 if fully decayed, 1-7 otherwise)
     */
    public static function get_current_level($ban_data) {
        // Convert array to object for consistent access
        if (is_array($ban_data)) {
            $ban_data = (object) $ban_data;
        }

        // Check for required fields (support both naming conventions)
        $ban_level = $ban_data->ban_level ?? null;
        $created_at = $ban_data->ban_created_at ?? $ban_data->created_at ?? null;
        $reason = $ban_data->ban_reason ?? $ban_data->reason ?? null;

        if (!$ban_level || !$created_at) {
            return 0; // No ban or no data
        }

        // Use Settings Manager BAN_LADDER (SINGLE SOURCE OF TRUTH)
        require_once ARCANOV_SECURITY_PATH . 'admin/class-settings-manager.php';
        $ban_ladder = Arcanov_Security_Settings_Manager::DEFAULTS['ban_ladder'];

        $original_ban_level = (int) $ban_level;

        // Level 7 (permanent) never decays
        $max_level = max(array_keys($ban_ladder));
        if ($original_ban_level >= $max_level) {
            return $max_level; // Permanent ban - no decay
        }
        $ban_created = strtotime($created_at);
        $current_time = current_time('timestamp');
        $time_since_ban = $current_time - $ban_created;

        // Security threats = 24h decay per level
        $security_threats = ['sql_injection', 'xss_attempt', 'path_traversal', 'command_injection', 'threat_detected'];
        $is_security_threat = in_array($reason, $security_threats);

        // Calculate decay by stepping through each level
        $current_level = $original_ban_level;
        $time_accumulated = 0;

        // Start from original level and work down to 0
        for ($level = $original_ban_level; $level > 0; $level--) {
            // Calculate decay time for this specific level
            if ($is_security_threat) {
                $decay_time_for_level = 86400; // 24 hours for security threats
            } else {
                $ban_duration = $ban_ladder[$level] ?? 120;
                $decay_time_for_level = $ban_duration * 2; // 2x ban duration for this level
            }

            // Check if enough time has passed to decay from this level
            if ($time_since_ban >= ($time_accumulated + $decay_time_for_level)) {
                $time_accumulated += $decay_time_for_level;
                $current_level--; // Decay one level
            } else {
                // Not enough time to decay further
                break;
            }
        }

        return max(0, (int) $current_level);
    }

    /**
     * Calculate time until ban level decays to next lower level
     * Returns seconds until next decay step occurs
     *
     * @param object|array $ban_data Ban data with ban_level, created_at, reason
     * @return int|null Seconds until next decay (0 if ready to decay, null if no ban)
     */
    public static function get_time_to_next_decay($ban_data) {
        // Convert array to object for consistent access
        if (is_array($ban_data)) {
            $ban_data = (object) $ban_data;
        }

        // Get current effective ban level
        $current_level = self::get_current_level($ban_data);

        // Check for required fields (support both naming conventions)
        $ban_level = $ban_data->ban_level ?? null;
        $created_at = $ban_data->ban_created_at ?? $ban_data->created_at ?? null;
        $reason = $ban_data->ban_reason ?? $ban_data->reason ?? null;

        if ($current_level === 0 || !$ban_level || !$created_at) {
            return null; // Already fully decayed or no ban
        }

        // Use Settings Manager BAN_LADDER (SINGLE SOURCE OF TRUTH)
        require_once ARCANOV_SECURITY_PATH . 'admin/class-settings-manager.php';
        $ban_ladder = Arcanov_Security_Settings_Manager::DEFAULTS['ban_ladder'];

        // Level 7 (permanent) never decays - return null
        $max_level = max(array_keys($ban_ladder));
        if ($current_level >= $max_level) {
            return null; // Permanent ban - no decay time
        }

        $original_ban_level = (int) $ban_level;
        $ban_created = strtotime($created_at);
        $current_time = current_time('timestamp');
        $time_since_ban = $current_time - $ban_created;

        // Security threats = 24h decay per level
        $security_threats = ['sql_injection', 'xss_attempt', 'path_traversal', 'command_injection', 'threat_detected'];
        $is_security_threat = in_array($reason, $security_threats);

        // Calculate accumulated time by stepping through levels
        $time_accumulated = 0;

        // Step through from original level down to current level
        for ($level = $original_ban_level; $level > $current_level; $level--) {
            // Calculate decay time for this specific level
            if ($is_security_threat) {
                $decay_time_for_level = 86400; // 24 hours
            } else {
                $ban_duration = $ban_ladder[$level] ?? 120;
                $decay_time_for_level = $ban_duration * 2;
            }

            $time_accumulated += $decay_time_for_level;
        }

        // Now calculate decay time for the CURRENT level (to go to next lower level)
        if ($is_security_threat) {
            $decay_time_for_current_level = 86400; // 24 hours
        } else {
            $ban_duration = $ban_ladder[$current_level] ?? 120;
            $decay_time_for_current_level = $ban_duration * 2;
        }

        // Time remaining until next decay = (accumulated + current level decay time) - time since ban
        $total_time_to_next_decay = $time_accumulated + $decay_time_for_current_level;
        $time_remaining = $total_time_to_next_decay - $time_since_ban;

        return max(0, (int) $time_remaining);
    }

    /**
     * Check if a ban has fully decayed
     *
     * @param object|array $ban_data Ban data with ban_level, created_at, reason
     * @return bool True if ban has fully decayed to level 0
     */
    public static function is_fully_decayed($ban_data) {
        return self::get_current_level($ban_data) === 0;
    }
}
