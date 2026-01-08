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
                'plugin_deactivated',
                'Arcanov Security plugin deactivated',
                'info'
            );
        }
        
        // Note: We don't delete data on deactivation
        // Only on uninstall (via uninstall.php)
    }
}