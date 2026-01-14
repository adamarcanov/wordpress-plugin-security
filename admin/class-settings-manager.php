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
        'rate_limit_grace_period' => 100,
        'rate_limit_max' => 20,
        'rate_limit_window' => 60,
        
        // CSRF
        'csrf_enabled' => true,
        'csrf_max_age' => 3600,
        
        // Honeypot
        'honeypot_enabled' => true,
        
        // Timing
        'timing_enabled' => true,
        'timing_min' => 2,
        'timing_max' => 300,
        
        // Behavioral
        'behavioral_enabled' => true,
        'behavioral_min_interactions' => 3,
        'behavioral_min_timespan' => 1000,
        
        // Fingerprinting
        'fingerprinting_enabled' => true,
        
        // reCAPTCHA
        'recaptcha_enabled' => false,
        'recaptcha_site_key' => '',
        'recaptcha_secret_key' => '',
        'recaptcha_threshold' => 0.5,
        
        // Threat Detection
        'threat_detection_enabled' => true,
        
        // Logging
        'log_retention_days' => 30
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
        
        return $value;
    }
    
    /**
     * Update setting value
     * 
     * @param string $key Setting key (without prefix)
     * @param mixed $value New value
     * @return bool Success
     */
    public static function update($key, $value) {
        $option_name = self::PREFIX . $key;
        return update_option($option_name, $value);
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
     * @return bool Success
     */
    public static function update_multiple($settings) {
        $success = true;
        
        foreach ($settings as $key => $value) {
            if (!self::update($key, $value)) {
                $success = false;
            }
        }
        
        return $success;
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
                case 'fingerprinting_enabled':
                case 'recaptcha_enabled':
                case 'threat_detection_enabled':
                    $sanitized[$key] = (bool) $value;
                    break;
                
                case 'rate_limit_grace_period':
                case 'rate_limit_max':
                case 'rate_limit_window':
                case 'csrf_max_age':
                case 'timing_min':
                case 'timing_max':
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