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
        // Main menu page - goes directly to Client Management
        add_menu_page(
            'Arcanov Security',           // Page title
            'Arcanov Security',            // Menu title
            'manage_options',              // Capability
            'arcanov-security-clients',    // Menu slug - direct to client management
            [$this, 'render_client_management'], // Direct callback
            'dashicons-shield',            // Icon
            80                             // Position
        );
        
        // Client Management (first/default page) - hidden duplicate
        add_submenu_page(
            'arcanov-security-clients',   // Parent slug matches main menu
            'Client Management',
            'Client Management', 
            'manage_options',
            'arcanov-security-clients',   // Same slug as parent
            [$this, 'render_client_management']
        );
        
        // Permanent Bans
        add_submenu_page(
            'arcanov-security-clients',   // Parent slug
            'Permanent Bans',
            'Permanent Bans',
            'manage_options',
            'arcanov-security-permanent-bans',
            [$this, 'render_permanent_bans']
        );
        
        // Admin Actions 
        add_submenu_page(
            'arcanov-security-clients',   // Parent slug
            'Admin Actions',
            'Admin Actions',
            'manage_options',
            'arcanov-security-admin-actions',
            [$this, 'render_admin_actions']
        );
        
        // Whitelist
        add_submenu_page(
            'arcanov-security-clients',   // Parent slug
            'IP Whitelist',
            'Whitelist',
            'manage_options',
            'arcanov-security-whitelist',
            [$this, 'render_whitelist']
        );
        
        // Search Bots Management
        add_submenu_page(
            'arcanov-security-clients',   // Parent slug
            'Search Bots',
            'Search Bots',
            'manage_options',
            'arcanov-security-search-bots',
            [$this, 'render_search_bots']
        );
        
        // Database Cleanup
        add_submenu_page(
            'arcanov-security-clients',   // Parent slug
            'Database Cleanup',
            'Database Cleanup',
            'manage_options',
            'arcanov-security-database-cleanup',
            [$this, 'render_database_cleanup']
        );
        
        // Settings
        add_submenu_page(
            'arcanov-security-clients',   // Parent slug
            'Security Settings',
            'Settings',
            'manage_options',
            'arcanov-security-settings',
            [$this, 'render_settings']
        );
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
     * Render admin actions page
     */
    public function render_admin_actions() {
        if (!current_user_can('manage_options')) {
            wp_die(__('You do not have sufficient permissions to access this page.'));
        }
        
        require_once ARCANOV_SECURITY_PATH . 'admin/views/admin-actions.php';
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
     * Render search bots page
     */
    public function render_search_bots() {
        if (!current_user_can('manage_options')) {
            wp_die(__('You do not have sufficient permissions to access this page.'));
        }
        
        require_once ARCANOV_SECURITY_PATH . 'admin/views/search-bots.php';
    }
    
    /**
     * Render database cleanup page
     */
    public function render_database_cleanup() {
        if (!current_user_can('manage_options')) {
            wp_die(__('You do not have sufficient permissions to access this page.'));
        }
        
        require_once ARCANOV_SECURITY_PATH . 'admin/views/database-cleanup.php';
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