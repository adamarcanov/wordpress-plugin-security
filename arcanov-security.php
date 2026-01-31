<?php
/**
 * Plugin Name: Arcanov Security
 * Plugin URI: https://arcanov.com/arcanov-security
 * Description: Multi-layer security system for WordPress with advanced threat detection and client fingerprinting
 * Version: 0.1.0
 * Author: Adam Arcanov
 * Author URI: https://arcanov.com
 * License: GPL v2 or later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain: arcanov-security
 * Domain Path: /languages
 * Requires at least: 6.0
 * Requires PHP: 7.4
 */

// Exit if accessed directly
if (!defined('ABSPATH')) {
    exit;
}

// Define plugin constants
define('ARCANOV_SECURITY_VERSION', '0.1.4');
define('ARCANOV_SECURITY_PATH', plugin_dir_path(__FILE__));
define('ARCANOV_SECURITY_URL', plugin_dir_url(__FILE__));
define('ARCANOV_SECURITY_BASENAME', plugin_basename(__FILE__));

// Activation/Deactivation hooks
require_once ARCANOV_SECURITY_PATH . 'includes/class-activator.php';
require_once ARCANOV_SECURITY_PATH . 'includes/class-deactivator.php';

register_activation_hook(__FILE__, ['Arcanov_Security_Activator', 'activate']);
register_deactivation_hook(__FILE__, ['Arcanov_Security_Deactivator', 'deactivate']);

// Initialize plugin
require_once ARCANOV_SECURITY_PATH . 'includes/class-arcanov-security.php';

function arcanov_security_init() {
    $plugin = new Arcanov_Security();
    $plugin->run();
}
add_action('plugins_loaded', 'arcanov_security_init');

// multiple plugin hit logger (for testing purposes only)
// $reason = 'NORMAL';
// if (defined('DOING_AJAX') && DOING_AJAX) $reason = 'AJAX';
// if (defined('DOING_CRON') && DOING_CRON) $reason = 'CRON';
// if (strpos($_SERVER['REQUEST_URI'], 'favicon') !== false) $reason = '404-FAVICON';

// file_put_contents(
//     ABSPATH . 'plugin-hits.log', 
//     "[" . date('H:i:s') . "] Type: $reason | URL: " . $_SERVER['REQUEST_URI'] . "\n", 
//     FILE_APPEND
// );