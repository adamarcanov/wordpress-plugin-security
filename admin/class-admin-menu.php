<?php
/**
 * Admin Menu
 * 
 * Registers admin menu pages and handles routing
 */
class Arcanov_Security_Admin_Menu {
    
    /**
     * Constructor - Initialize admin menu
     */
    public function __construct() {
        add_action('admin_menu', [$this, 'register_menu']);
    }
    
    /**
     * Register menu pages
     */
    public function register_menu() {
        // Main menu page
        add_menu_page(
            'Arcanov Security',           // Page title
            'Arcanov Security',            // Menu title
            'manage_options',              // Capability
            'arcanov-security',            // Menu slug
            [$this, 'render_dashboard'],  // Callback
            'dashicons-shield',            // Icon
            80                             // Position
        );
        
        // Dashboard (same as main page)
        add_submenu_page(
            'arcanov-security',
            'Dashboard',
            'Dashboard',
            'manage_options',
            'arcanov-security',
            [$this, 'render_dashboard']
        );
        
        // Logs
        add_submenu_page(
            'arcanov-security',
            'Security Logs',
            'Logs',
            'manage_options',
            'arcanov-security-logs',
            [$this, 'render_logs']
        );
        
        // Banned IPs
        add_submenu_page(
            'arcanov-security',
            'Banned IPs',
            'Banned IPs',
            'manage_options',
            'arcanov-security-banned',
            [$this, 'render_banned_ips']
        );
        
        // NEW: Client Management
        add_submenu_page(
            'arcanov-security',
            'Client Management',
            'Client Management', 
            'manage_options',
            'arcanov-security-clients',
            [$this, 'render_client_management']
        );
        
        // NEW: Permanent Bans
        add_submenu_page(
            'arcanov-security',
            'Permanent Bans',
            'Permanent Bans',
            'manage_options',
            'arcanov-security-permanent-bans',
            [$this, 'render_permanent_bans']
        );
        
        // Whitelist
        add_submenu_page(
            'arcanov-security',
            'IP Whitelist',
            'Whitelist',
            'manage_options',
            'arcanov-security-whitelist',
            [$this, 'render_whitelist']
        );
        
        // Settings
        add_submenu_page(
            'arcanov-security',
            'Security Settings',
            'Settings',
            'manage_options',
            'arcanov-security-settings',
            [$this, 'render_settings']
        );
    }
    
    /**
     * Render dashboard page
     */
    public function render_dashboard() {
        if (!current_user_can('manage_options')) {
            wp_die(__('You do not have sufficient permissions to access this page.'));
        }
        
        require_once ARCANOV_SECURITY_PATH . 'admin/views/dashboard.php';
    }
    
    /**
     * Render logs page
     */
    public function render_logs() {
        if (!current_user_can('manage_options')) {
            wp_die(__('You do not have sufficient permissions to access this page.'));
        }
        
        require_once ARCANOV_SECURITY_PATH . 'admin/views/logs.php';
    }
    
    /**
     * Render banned IPs page
     */
    public function render_banned_ips() {
        if (!current_user_can('manage_options')) {
            wp_die(__('You do not have sufficient permissions to access this page.'));
        }
        
        require_once ARCANOV_SECURITY_PATH . 'admin/views/banned-ips.php';
    }
    
    /**
     * Render whitelist page
     */
    public function render_whitelist() {
        if (!current_user_can('manage_options')) {
            wp_die(__('You do not have sufficient permissions to access this page.'));
        }
        
        require_once ARCANOV_SECURITY_PATH . 'admin/views/whitelist.php';
    }
    
    /**
     * Render client management page
     */
    public function render_client_management() {
        if (!current_user_can('manage_options')) {
            wp_die(__('You do not have sufficient permissions to access this page.'));
        }
        
        require_once ARCANOV_SECURITY_PATH . 'admin/views/client-management.php';
    }
    
    /**
     * Render permanent bans page
     */
    public function render_permanent_bans() {
        if (!current_user_can('manage_options')) {
            wp_die(__('You do not have sufficient permissions to access this page.'));
        }
        
        require_once ARCANOV_SECURITY_PATH . 'admin/views/permanent-bans.php';
    }
    
    /**
     * Render settings page
     */
    public function render_settings() {
        if (!current_user_can('manage_options')) {
            wp_die(__('You do not have sufficient permissions to access this page.'));
        }
        
        require_once ARCANOV_SECURITY_PATH . 'admin/views/settings.php';
    }
}