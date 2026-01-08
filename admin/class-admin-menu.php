<?php
/**
 * Admin Menu
 * 
 * Registers admin menu pages and handles routing
 */
class Arcanov_Security_Admin_Menu {
    
    /**
     * Initialize admin menu
     */
    public static function init() {
        add_action('admin_menu', [__CLASS__, 'register_menu']);
        add_action('admin_enqueue_scripts', [__CLASS__, 'enqueue_admin_assets']);
    }
    
    /**
     * Register menu pages
     */
    public static function register_menu() {
        // Main menu page
        add_menu_page(
            'Arcanov Security',           // Page title
            'Security',                    // Menu title
            'manage_options',              // Capability
            'arcanov-security',            // Menu slug
            [__CLASS__, 'render_dashboard'], // Callback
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
            [__CLASS__, 'render_dashboard']
        );
        
        // Logs
        add_submenu_page(
            'arcanov-security',
            'Security Logs',
            'Logs',
            'manage_options',
            'arcanov-security-logs',
            [__CLASS__, 'render_logs']
        );
        
        // Banned IPs
        add_submenu_page(
            'arcanov-security',
            'Banned IPs',
            'Banned IPs',
            'manage_options',
            'arcanov-security-banned',
            [__CLASS__, 'render_banned_ips']
        );
        
        // Whitelist
        add_submenu_page(
            'arcanov-security',
            'IP Whitelist',
            'Whitelist',
            'manage_options',
            'arcanov-security-whitelist',
            [__CLASS__, 'render_whitelist']
        );
        
        // Settings
        add_submenu_page(
            'arcanov-security',
            'Security Settings',
            'Settings',
            'manage_options',
            'arcanov-security-settings',
            [__CLASS__, 'render_settings']
        );
    }
    
    /**
     * Render dashboard page
     */
    public static function render_dashboard() {
        if (!current_user_can('manage_options')) {
            wp_die(__('You do not have sufficient permissions to access this page.'));
        }
        
        require_once ARCANOV_SECURITY_PATH . 'admin/views/dashboard.php';
    }
    
    /**
     * Render logs page
     */
    public static function render_logs() {
        if (!current_user_can('manage_options')) {
            wp_die(__('You do not have sufficient permissions to access this page.'));
        }
        
        require_once ARCANOV_SECURITY_PATH . 'admin/views/logs.php';
    }
    
    /**
     * Render banned IPs page
     */
    public static function render_banned_ips() {
        if (!current_user_can('manage_options')) {
            wp_die(__('You do not have sufficient permissions to access this page.'));
        }
        
        require_once ARCANOV_SECURITY_PATH . 'admin/views/banned-ips.php';
    }
    
    /**
     * Render whitelist page
     */
    public static function render_whitelist() {
        if (!current_user_can('manage_options')) {
            wp_die(__('You do not have sufficient permissions to access this page.'));
        }
        
        require_once ARCANOV_SECURITY_PATH . 'admin/views/whitelist.php';
    }
    
    /**
     * Render settings page
     */
    public static function render_settings() {
        if (!current_user_can('manage_options')) {
            wp_die(__('You do not have sufficient permissions to access this page.'));
        }
        
        require_once ARCANOV_SECURITY_PATH . 'admin/views/settings.php';
    }
    
    /**
     * Enqueue admin assets
     */
    public static function enqueue_admin_assets($hook) {
        // Only load on our pages
        if (strpos($hook, 'arcanov-security') === false) {
            return;
        }
        
        // CSS
        wp_enqueue_style(
            'arcanov-security-admin',
            ARCANOV_SECURITY_URL . 'assets/css/admin-panel.css',
            [],
            ARCANOV_SECURITY_VERSION
        );
        
        // JS
        wp_enqueue_script(
            'arcanov-security-admin',
            ARCANOV_SECURITY_URL . 'assets/js/admin-dashboard.js',
            ['jquery'],
            ARCANOV_SECURITY_VERSION,
            true
        );
        
        // Localize script
        wp_localize_script('arcanov-security-admin', 'arcanovAdmin', [
            'nonce' => wp_create_nonce('arcanov_security_admin'),
            'ajaxUrl' => admin_url('admin-ajax.php')
        ]);
    }
}