<?php
/**
 * Fired during plugin deactivation
 */
class Arcanov_Security_Deactivator {
    
    public static function deactivate() {
        // Flush rewrite rules
        flush_rewrite_rules();
        
        // Log deactivation
        if (class_exists('Arcanov_Security_Logger')) {
            Arcanov_Security_Logger::log(
                'admin_plugin_deactivated',
                'Arcanov Security plugin deactivated by admin',
                'info',
                [
                    'admin_user_id' => get_current_user_id(),
                    'admin_username' => wp_get_current_user()->user_login,
                    'admin_display_name' => wp_get_current_user()->display_name
                ]
            );
        }
        
        // Note: We don't delete data on deactivation
        // Only on uninstall (via uninstall.php)
    }
}