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
        require_once ARCANOV_SECURITY_PATH . 'includes/utils/class-logger.php';
        require_once ARCANOV_SECURITY_PATH . 'includes/utils/class-client-identifier.php';
        require_once ARCANOV_SECURITY_PATH . 'includes/utils/class-client-fingerprint.php';
        
        // Security layers
        require_once ARCANOV_SECURITY_PATH . 'includes/security/class-rest-api-protector.php';
        require_once ARCANOV_SECURITY_PATH . 'includes/security/class-ip-blocker.php';
        require_once ARCANOV_SECURITY_PATH . 'includes/security/class-rate-limiter.php';
        require_once ARCANOV_SECURITY_PATH . 'includes/security/class-csrf-challenge.php';
        require_once ARCANOV_SECURITY_PATH . 'includes/security/class-honeypot-validator.php';
        require_once ARCANOV_SECURITY_PATH . 'includes/security/class-timing-analyzer.php';
        require_once ARCANOV_SECURITY_PATH . 'includes/security/class-behavioral-validator.php';
        require_once ARCANOV_SECURITY_PATH . 'includes/security/class-recaptcha-manager.php';
        require_once ARCANOV_SECURITY_PATH . 'includes/security/class-threat-detector.php';
        
        // Admin (later)
        // require_once ARCANOV_SECURITY_PATH . 'admin/class-admin-menu.php';
    }
    
    public function run() {
        // Initialize REST API protection (priority 1)
        Arcanov_Security_REST_API_Protector::init();
        
        // Enqueue frontend scripts
        add_action('wp_enqueue_scripts', [$this, 'enqueue_frontend_scripts']);
    }
    
    public function enqueue_frontend_scripts() {
        // CSRF protection
        wp_enqueue_script(
            'arcanov-csrf-protection',
            ARCANOV_SECURITY_URL . 'assets/js/csrf-protection.js',
            [],
            $this->version,
            true
        );
        
        wp_localize_script('arcanov-csrf-protection', 'arcanovCSRF', [
            'challenge' => Arcanov_Security_CSRF_Challenge::generate()
        ]);
        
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
    }
}