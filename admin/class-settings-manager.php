<?php
/**
 * Settings Manager
 * 
 * Handles all plugin settings (get, update, defaults)
 */
class Arcanov_Security_Settings_Manager {
    
    /**
     * Settings prefix
     */
    const PREFIX = 'arcanov_security_';
    
    /**
     * Default settings
     */
    const DEFAULTS = [
        'enabled' => true,
        
        // IP Blocker
        'ip_blocker_enabled' => true,
        'ban_ladder' => [
            1 => 120,      // 2 minutes
            2 => 300,      // 5 minutes
            3 => 900,      // 15 minutes
            4 => 10800,    // 3 hours
            5 => 86400,    // 24 hours
            6 => 2592000,   // 30 days
            7 => null      // Permanent
        ],
        
        // Rate Limiting
        'rate_limit_enabled' => true,
        'rate_limit_grace_period' => 20,
        'rate_limit_max' => 10,
        'rate_limit_window' => 60, // time in seconds
        
        // CSRF
        'csrf_enabled' => true,
        'csrf_max_age' => 900, // 15 minutes (default)
        'csrf_one_time_use' => false, // If true, token cleared after first use (max security)
        
        // Honeypot
        'honeypot_enabled' => true,
        
        // Timing
        'timing_enabled' => false,
        'timing_min' => 2, // seconds
        
        // Behavioral (disabled)
        'behavioral_enabled' => false,
        'behavioral_min_interactions' => 3,
        'behavioral_min_timespan' => 1000,
        
        // reCAPTCHA
        'recaptcha_enabled' => false,
        'recaptcha_site_key' => '',
        'recaptcha_secret_key' => '',
        'recaptcha_threshold' => 0.5,
        
        // Threat Detection (disabled)
        'threat_detection_enabled' => false,
        
        // Logging
        'log_retention_days' => 7
    ];
    
    /**
     * Get setting value
     * 
     * @param string $key Setting key (without prefix)
     * @param mixed $default Default value if not set
     * @return mixed Setting value
     */
    public static function get($key, $default = null) {
        $option_name = self::PREFIX . $key;
        $value = get_option($option_name);
        
        if ($value === false) {
            // Not set, return default
            return $default !== null ? $default : (self::DEFAULTS[$key] ?? null);
        }
        
        // Convert string boolean fields back to actual booleans
        $boolean_fields = [
            'enabled', 'ip_blocker_enabled', 'rate_limit_enabled',
            'csrf_enabled', 'csrf_one_time_use', 'honeypot_enabled', 'timing_enabled',
            'behavioral_enabled', 'recaptcha_enabled', 'threat_detection_enabled'
        ];
        
        if (in_array($key, $boolean_fields)) {
            // Convert '1' to true, '' or '0' to false
            return $value === '1' || $value === 1 || $value === true;
        }
        
        return $value;
    }
    
    /**
     * Update single setting value
     * 
     * Used for programmatic/internal updates only:
     * - Plugin activation (setting defaults)
     * - Background processes (auto-updates)
     * - API calls (single setting changes)
     * - Maintenance scripts (targeted updates)
     * 
     * For admin panel form saves, use update_multiple() instead
     * 
     * @param string $key Setting key (without prefix)
     * @param mixed $value New value
     * @return bool Success
     */
    public static function update($key, $value) {
        $option_name = self::PREFIX . $key;
        $current_value = get_option($option_name);
        
        // Normalize values for proper comparison (fix type mismatch)
        $normalized_current = self::normalize_value($current_value);
        $normalized_new = self::normalize_value($value);
        
        // WordPress update_option returns false if value hasn't changed
        // So we need to check if the normalized values are actually different
        if ($normalized_current === $normalized_new) {
            // Value hasn't changed, this is success
            return true;
        }
        
        // Value is different, attempt update
        $result = update_option($option_name, $value);
        
        // Debug logging for failed updates
        if (!$result) {
            error_log("Arcanov Security: update_option failed for '$option_name'. Current: " . var_export($current_value, true) . ", New: " . var_export($value, true));
        }
        
        return $result;
    }
    
    /**
     * Normalize values for comparison
     * 
     * @param mixed $value Value to normalize
     * @return mixed Normalized value
     */
    private static function normalize_value($value) {
        // Convert boolean-like values to actual booleans
        if ($value === '1' || $value === 1 || $value === true) {
            return true;
        }
        
        if ($value === '' || $value === '0' || $value === 0 || $value === false || $value === null) {
            return false;
        }
        
        // For numeric values, ensure same type
        if (is_numeric($value)) {
            return (string)$value;
        }
        
        // For strings, ensure consistent type
        return (string)$value;
    }
    
    /**
     * Delete setting
     * 
     * @param string $key Setting key (without prefix)
     * @return bool Success
     */
    public static function delete($key) {
        $option_name = self::PREFIX . $key;
        return delete_option($option_name);
    }
    
    /**
     * Get all settings
     * 
     * @return array All settings
     */
    public static function get_all() {
        $settings = [];
        
        foreach (self::DEFAULTS as $key => $default) {
            $settings[$key] = self::get($key, $default);
        }
        
        return $settings;
    }
    
    /**
     * Update multiple settings
     * 
     * @param array $settings Associative array of settings
     * @return array Result with statistics
     */
    public static function update_multiple($settings) {
        $attempted = 0;
        $actually_changed = 0;
        $changed_keys = [];
        
        foreach ($settings as $key => $value) {
            $attempted++;
            $option_name = self::PREFIX . $key;
            $current_value = get_option($option_name);
            
            // Use normalization for proper comparison (fix type mismatch)
            $normalized_current = self::normalize_value($current_value);
            $normalized_new = self::normalize_value($value);
            
            // Check if normalized values actually changed
            if ($normalized_current !== $normalized_new) {
                $update_result = update_option($option_name, $value);
                if ($update_result) {
                    $actually_changed++;
                    $changed_keys[] = $key;
                } else {
                    error_log("Arcanov Security: Failed to update '$key' from " . var_export($current_value, true) . " to " . var_export($value, true));
                }
            }
        }
        
        return [
            'success' => true, // Always success - no changes is not an error
            'attempted' => $attempted,
            'changed' => $actually_changed,
            'changed_keys' => $changed_keys
        ];
    }
    
    /**
     * Reset to defaults
     * 
     * @return bool Success
     */
    public static function reset_to_defaults() {
        return self::update_multiple(self::DEFAULTS);
    }
    
    /**
     * Sanitize settings before saving
     * 
     * @param array $settings Raw settings from form
     * @return array Sanitized settings
     */
    public static function sanitize($settings) {
        $sanitized = [];
        
        foreach ($settings as $key => $value) {
            switch ($key) {
                case 'enabled':
                case 'ip_blocker_enabled':
                case 'rate_limit_enabled':
                case 'csrf_enabled':
                case 'honeypot_enabled':
                case 'timing_enabled':
                case 'behavioral_enabled':
                case 'recaptcha_enabled':
                case 'threat_detection_enabled':
                    // Convert to string for consistent database storage
                    $sanitized[$key] = $value ? '1' : '';
                    break;
                
                case 'rate_limit_grace_period':
                case 'rate_limit_max':
                case 'rate_limit_window':
                case 'csrf_max_age':
                case 'timing_min':
                case 'behavioral_min_interactions':
                case 'behavioral_min_timespan':
                case 'log_retention_days':
                    $sanitized[$key] = absint($value);
                    break;
                
                case 'recaptcha_threshold':
                    $sanitized[$key] = floatval($value);
                    break;
                
                case 'recaptcha_site_key':
                case 'recaptcha_secret_key':
                    $sanitized[$key] = sanitize_text_field($value);
                    break;
                
                case 'ban_ladder':
                    if (is_array($value)) {
                        $sanitized[$key] = array_map('absint', $value);
                    }
                    break;
                
                default:
                    $sanitized[$key] = sanitize_text_field($value);
            }
        }
        
        return $sanitized;
    }
}