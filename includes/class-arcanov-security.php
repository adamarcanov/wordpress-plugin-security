<?php
/**
 * Core plugin class
 * 
 * Loads dependencies and initializes security layers
 */
class Arcanov_Security {
    
    protected $version;
    
    public function __construct() {
        $this->version = ARCANOV_SECURITY_VERSION;
        $this->load_dependencies();
    }
    
    private function load_dependencies() {
        
        // Utils
        require_once ARCANOV_SECURITY_PATH . 'includes/utils/class-client-fingerprint.php';
        require_once ARCANOV_SECURITY_PATH . 'includes/utils/class-client-identifier.php';
        require_once ARCANOV_SECURITY_PATH . 'includes/utils/class-storage-manager.php';
        require_once ARCANOV_SECURITY_PATH . 'includes/utils/class-logger.php';
        require_once ARCANOV_SECURITY_PATH . 'includes/utils/class-ban-level-calculator.php';
        require_once ARCANOV_SECURITY_PATH . 'includes/class-whitelist-manager.php';
        
        // Core
        require_once ARCANOV_SECURITY_PATH . 'includes/class-database-manager.php';

        // Security layers
        require_once ARCANOV_SECURITY_PATH . 'includes/security/class-unified-protector.php';
        require_once ARCANOV_SECURITY_PATH . 'includes/security/class-ip-blocker.php';
        require_once ARCANOV_SECURITY_PATH . 'includes/security/class-rate-limiter.php';
        require_once ARCANOV_SECURITY_PATH . 'includes/security/class-csrf-challenge.php';
        require_once ARCANOV_SECURITY_PATH . 'includes/security/class-honeypot-validator.php';
        require_once ARCANOV_SECURITY_PATH . 'includes/security/class-timing-analyzer.php';
        require_once ARCANOV_SECURITY_PATH . 'includes/security/class-behavioral-validator.php';
        require_once ARCANOV_SECURITY_PATH . 'includes/security/class-recaptcha-manager.php';
        require_once ARCANOV_SECURITY_PATH . 'includes/security/class-threat-detector.php';

        // Blocks
        require_once ARCANOV_SECURITY_PATH . 'blocks/secure-content/class-secure-content-block.php';

        // Admin panel (load only in admin context)
        if (is_admin()) {
            require_once ARCANOV_SECURITY_PATH . 'admin/class-admin-menu.php';
            require_once ARCANOV_SECURITY_PATH . 'admin/class-settings-manager.php';
            require_once ARCANOV_SECURITY_PATH . 'admin/ajax-handlers.php';
        }
    }
    
    public function run() {
        // Run database migrations if needed
        Arcanov_Security_Database_Manager::maybe_migrate();
        
        // Initialize storage manager
        Arcanov_Security_Storage_Manager::init();

        // Initialize REST API protection (priority 1)
        Arcanov_Security_Unified_Protector::init();

        // Initialize blocks
        // Arcanov_Security_Secure_Content_Block::init();

        // Reset cache at end of request
        add_action('shutdown', [__CLASS__, 'cleanup_cache']);

        // Enqueue frontend scripts
        add_action('wp_enqueue_scripts', [$this, 'enqueue_frontend_scripts']);
        add_action('login_enqueue_scripts', [$this, 'enqueue_frontend_scripts']);

        // Initialize admin panel
        if (is_admin()) {
            $this->init_admin();
        }

        // Run cleanup check on each request (throttled to once per 24h)
        add_action('init', [__CLASS__, 'maybe_run_cleanup']);
    }
    
    /**
     * Run cleanup only once per 24 hours
     */
    public static function maybe_run_cleanup() {
        $last_cleanup = get_option('arcanov_security_last_cleanup', 0);
        $now = current_time('timestamp');

        // Run only if 24+ hours have passed (86400 seconds)
        if (($now - $last_cleanup) > 86400) {
            Arcanov_Security_Database_Manager::cleanup_old_records();
            update_option('arcanov_security_last_cleanup', $now);
        }
    }
    
    /**
     * Cleanup cache at end of request
     */
    public static function cleanup_cache() {
        Arcanov_Security_Client_Identifier::reset_all_cache();
    }
    
    private function init_admin() {
        // Initialize admin menu
        new Arcanov_Security_Admin_Menu();
        
        // Enqueue admin scripts
        add_action('admin_enqueue_scripts', [$this, 'enqueue_admin_scripts']);
        add_action('admin_enqueue_scripts', [$this, 'enqueue_frontend_scripts']);
    }

    private function enqueue_CSRF_scripts() {
        // Skip if security is disabled
        if (!get_option('arcanov_security_enabled', true)) {
            return;
        }

        // 1. CSRF Core Module (no dependencies)
        wp_enqueue_script(
            'arcanov-csrf-core',
            ARCANOV_SECURITY_URL . 'assets/js/csrf-core.js',
            [],
            $this->version,
            true
        );

        // 2. reCAPTCHA Provider Module (no dependencies)
        wp_enqueue_script(
            'arcanov-recaptcha-provider',
            ARCANOV_SECURITY_URL . 'assets/js/recaptcha-provider.js',
            [],
            $this->version,
            true
        );

        // 3. Security Interceptor (depends on csrf-core + recaptcha-provider)
        wp_enqueue_script(
            'arcanov-security-interceptor',
            ARCANOV_SECURITY_URL . 'assets/js/security-interceptor.js',
            ['arcanov-csrf-core', 'arcanov-recaptcha-provider'],
            $this->version,
            true
        );

        // Localize CSRF configuration
        wp_localize_script('arcanov-csrf-core', 'arcanovCSRF', [
            'challenge' => null, // No challenge until fingerprint is established
            'restUrl' => esc_url_raw(rest_url()),
            'nonce' => is_admin() ? wp_create_nonce('wp_rest') : ''
        ]);

        // Localize interceptor config — trusted origins for same-origin check
        // On multisite: includes current site + network root so cross-subdomain requests get tokens too
        $trusted_origins = array_unique(array_filter([
            get_site_url(),
            is_multisite() ? network_site_url() : null
        ]));
        wp_localize_script('arcanov-security-interceptor', 'arcanovConfig', [
            'trustedOrigins' => array_values($trusted_origins),
            'debug'          => defined('WP_DEBUG') && WP_DEBUG
        ]);
    }
    
    public function enqueue_frontend_scripts() {
        // Skip all frontend scripts if security is disabled
        if (!get_option('arcanov_security_enabled', true)) {
            return;
        }
        
        $this->enqueue_CSRF_scripts();
        
        // Behavioral tracking + Fingerprinting
        wp_enqueue_script(
            'arcanov-behavioral-tracking',
            ARCANOV_SECURITY_URL . 'assets/js/behavioral-tracking.js',
            [],
            $this->version,
            true
        );
        
        // Honeypot injector
        wp_enqueue_script(
            'arcanov-honeypot',
            ARCANOV_SECURITY_URL . 'assets/js/honeypot-injector.js',
            [],
            $this->version,
            true
        );

        // Load Google reCAPTCHA script and expose site key to JS when enabled
        if (get_option('arcanov_security_recaptcha_enabled', false) &&
            Arcanov_Security_Recaptcha_Manager::is_configured()) {
            Arcanov_Security_Recaptcha_Manager::enqueue_script();
            // Localize on our recaptcha-provider module
            wp_localize_script('arcanov-recaptcha-provider', 'arcanovRecaptcha', [
                'siteKey' => Arcanov_Security_Recaptcha_Manager::get_site_key()
            ]);
        }

        // Frontend CSS
        wp_enqueue_style(
            'arcanov-frontend',
            ARCANOV_SECURITY_URL . 'assets/css/frontend.css',
            [],
            $this->version
        );
    }
    
    public function enqueue_admin_scripts($hook) {
        // Only load on plugin pages
        if (strpos($hook, 'arcanov-security') === false) {
            return;
        }
        
        // Admin dashboard JS
        wp_enqueue_script(
            'arcanov-admin-dashboard',
            ARCANOV_SECURITY_URL . 'assets/js/admin-dashboard.js',
            ['jquery'],
            $this->version,
            true
        );
        
        wp_localize_script('arcanov-admin-dashboard', 'arcanovAdmin', [
            'ajaxUrl' => admin_url('admin-ajax.php'),
            'adminNonce' => wp_create_nonce('arcanov_security_admin'),
            'dnsNonce' => wp_create_nonce('arcanov_dns_lookup')  // Specific for DNS
        ]);
        
        // Admin panel CSS
        wp_enqueue_style(
            'arcanov-admin-panel',
            ARCANOV_SECURITY_URL . 'assets/css/admin-panel.css',
            [],
            $this->version
        );
    }
}