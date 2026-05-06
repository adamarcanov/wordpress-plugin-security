<?php
/**
 * Fired during plugin activation
 */
class Arcanov_Security_Activator {
    
    public static function activate() {
        require_once ARCANOV_SECURITY_PATH . 'includes/class-database-manager.php';
        require_once ARCANOV_SECURITY_PATH . 'includes/class-search-bots-manager.php';
        require_once ARCANOV_SECURITY_PATH . 'admin/class-settings-manager.php';
        
        // Create database tables (includes new search bots table)
        Arcanov_Security_Database_Manager::create_tables();
        
        // Initialize cleanup timestamp
        if (!get_option('arcanov_security_last_cleanup')) {
            add_option('arcanov_security_last_cleanup', current_time('timestamp'));
        }
        
        // Install default search bots (persistent settings)
        $search_bots = Arcanov_Security_Search_Bots_Manager::install_default_bots();
        
        // Set default options using Settings Manager (SINGLE SOURCE OF TRUTH)
        self::set_default_options();
        
        // Flush rewrite rules
        flush_rewrite_rules();
        
        // Log activation
        require_once ARCANOV_SECURITY_PATH . 'includes/utils/class-client-fingerprint.php';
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
        // Use Settings Manager defaults - SINGLE SOURCE OF TRUTH
        foreach (Arcanov_Security_Settings_Manager::DEFAULTS as $key => $value) {
            $option_name = Arcanov_Security_Settings_Manager::PREFIX . $key;
            if (get_option($option_name) === false) {
                add_option($option_name, $value);
            }
        }
        
        // Plugin version (not in Settings Manager - it's meta)
        if (get_option('arcanov_security_version') === false) {
            add_option('arcanov_security_version', ARCANOV_SECURITY_VERSION);
        }
    }
}