<?php
/**
 * Fired during plugin activation
 */
class Arcanov_Security_Activator {
    
    public static function activate() {
        require_once ARCANOV_SECURITY_PATH . 'includes/class-database-manager.php';
        require_once ARCANOV_SECURITY_PATH . 'includes/class-search-bots-manager.php';
        
        // Create database tables (includes new search bots table)
        Arcanov_Security_Database_Manager::create_tables();
        
        // Initialize cleanup timestamp  
        if (!get_option('arcanov_security_last_cleanup')) {
            add_option('arcanov_security_last_cleanup', time());
        }
        
        // Install default search bots (persistent settings)
        $search_bots = Arcanov_Security_Search_Bots_Manager::install_default_bots();
        
        // Set default options
        self::set_default_options();
        
        // Flush rewrite rules
        flush_rewrite_rules();
        
        // Log activation
        require_once ARCANOV_SECURITY_PATH . 'includes/utils/class-logger.php';
        require_once ARCANOV_SECURITY_PATH . 'includes/utils/class-client-identifier.php';
        require_once ARCANOV_SECURITY_PATH . 'includes/utils/class-storage-manager.php';
        
        Arcanov_Security_Logger::log(
            'admin_plugin_activated',
            "Arcanov Security plugin activated by admin",
            'info',
            [
                'admin_user_id' => get_current_user_id(),
                'admin_username' => wp_get_current_user()->user_login,
                'admin_display_name' => wp_get_current_user()->display_name,
                'search_bots_installed' => $search_bots,
                'plugin_version' => ARCANOV_SECURITY_VERSION
            ]
        );
    }
    
    private static function set_default_options() {
        $defaults = [
            'arcanov_security_version' => ARCANOV_SECURITY_VERSION,
            'arcanov_security_enabled' => true,
            'arcanov_security_rate_limit_enabled' => true,
            'arcanov_security_rate_limit_grace_period' => 60,
            'arcanov_security_rate_limit_max' => 30,
            'arcanov_security_rate_limit_window' => 60, // 60 seconds
            'arcanov_security_csrf_enabled' => true,
            'arcanov_security_honeypot_enabled' => true,
            'arcanov_security_timing_enabled' => true,
            'arcanov_security_behavioral_enabled' => true,
            'arcanov_security_recaptcha_enabled' => false,
            'arcanov_security_recaptcha_site_key' => '',
            'arcanov_security_recaptcha_secret_key' => '',
            'arcanov_security_recaptcha_threshold' => 0.5,
            'arcanov_security_threat_detection_enabled' => true,
            'arcanov_security_fingerprinting_enabled' => true,
            'arcanov_security_log_retention_days' => 7, // Default 7 days for noise logs
        ];
        
        foreach ($defaults as $key => $value) {
            if (get_option($key) === false) {
                add_option($key, $value);
            }
        }
    }
}