<?php
/**
 * UNIFIED SECURITY PROTECTOR
 * 
 * Handles ALL WordPress communication channels with consistent security layers
 */
class Arcanov_Security_Unified_Protector {
    
    /**
     * Initialize unified protection for all channels
     */
    public static function init() {
        // === EMERGENCY FULL BLOCK (highest priority) ===
        add_action('init', [__CLASS__, 'emergency_full_block'], 1);
        
        // === CHANNEL 1: REST API ===
        add_filter('rest_pre_dispatch', [__CLASS__, 'protect_rest_api'], 1, 3);
        add_action('rest_api_init', [__CLASS__, 'register_endpoints']);
        
        // === CHANNEL 2: AJAX (admin-ajax.php) ===
        add_action('wp_ajax_init', [__CLASS__, 'setup_ajax_protection']);
        add_action('wp_ajax_nopriv_init', [__CLASS__, 'setup_ajax_protection']); 
        
        // === CHANNEL 3: DIRECT POST (form submissions) ===
        add_action('init', [__CLASS__, 'protect_direct_posts'], 1);
        
        // === CHANNEL 4: XML-RPC ===
        // add_filter('xmlrpc_enabled', '__return_false');
        add_filter('xmlrpc_enabled', [__CLASS__, 'protect_xmlrpc'], 1);
        
        // === CHANNEL 5: ADMIN PANEL ===
        add_action('admin_init', [__CLASS__, 'protect_admin_actions'], 1);
        
        // === CHANNEL 6: ALL REQUESTS (lightweight counting only) ===
        add_action('template_redirect', [__CLASS__, 'count_all_requests'], 1);
    }
    
    /**
     * CHANNEL 1: REST API Protection
     */
    public static function protect_rest_api($result, $server, $request) {
        return self::run_unified_security([
            'channel' => 'REST_API',
            'method' => $request->get_method(),
            'route' => $request->get_route(),
            'params' => $request->get_params(),
            'original_result' => $result,
            'request_object' => $request
        ]);
    }
    
    /**
     * CHANNEL 2: AJAX Protection Setup
     */
    public static function setup_ajax_protection() {
        // Dynamic hook registration for ANY AJAX action
        add_action('wp_ajax_', [__CLASS__, 'protect_ajax_dynamic'], 0);
        add_action('wp_ajax_nopriv_', [__CLASS__, 'protect_ajax_dynamic'], 0);
    }
    
    public static function protect_ajax_dynamic() {
        $action = $_POST['action'] ?? 'unknown';
        
        $result = self::run_unified_security([
            'channel' => 'AJAX',
            'method' => 'POST',
            'route' => '/wp-admin/admin-ajax.php?action=' . $action,
            'params' => $_POST,
            'action' => $action
        ]);
        
        if (is_wp_error($result)) {
            wp_send_json_error([
                'message' => $result->get_error_message(),
                'code' => $result->get_error_code()
            ], $result->get_error_data()['status'] ?? 403);
        }
    }
    
    /**
     * CHANNEL 3: Direct POST Protection
     */
    public static function protect_direct_posts() {
        // Only for POST requests to WordPress (not admin, not REST, not AJAX)
        $request_uri = $_SERVER['REQUEST_URI'] ?? '/';

        // error_log('DIRECT POST Protection triggered for URI: ' . $request_uri);
        
        if ($_SERVER['REQUEST_METHOD'] === 'POST' && 
            !is_admin() && 
            !defined('REST_REQUEST') && 
            !defined('DOING_AJAX') &&
            // !(defined('DOING_CRON') && DOING_CRON) && // cron is using GET (/?doing_wp_cron) so we can skip this check for POST protection
            strpos($request_uri, '/wp-json/') === false) { // EXCLUDE /wp-json/ requests - those are REST API
            
            $result = self::run_unified_security([
                'channel' => 'DIRECT_POST',
                'method' => 'POST',
                'route' => $request_uri,
                'params' => $_POST
            ]);
            
            if (is_wp_error($result)) {
                wp_die(
                    $result->get_error_message(),
                    'Security Validation Failed',
                    ['response' => $result->get_error_data()['status'] ?? 403]
                );
            }
        }
    }
    
    /**
     * CHANNEL 4: XML-RPC Protection  
     */
    public static function protect_xmlrpc($enabled) {
        // Option: Disable XML-RPC entirely (recommended)
        if (!get_option('arcanov_security_xmlrpc_enabled', false)) {
            return false;
        }
        
        // Option: Protect XML-RPC with our security layers
        add_filter('xmlrpc_call', [__CLASS__, 'protect_xmlrpc_call'], 1, 2);
        return $enabled;
    }
    
    public static function protect_xmlrpc_call($result, $methodName) {
        $security_result = self::run_unified_security([
            'channel' => 'XMLRPC',
            'method' => 'POST',
            'route' => '/xmlrpc.php',
            'params' => ['method' => $methodName],
            'original_result' => $result
        ]);
        
        return is_wp_error($security_result) ? 
               new IXR_Error(403, 'Security validation failed') : 
               $result;
    }
    
    /**
     * CHANNEL 6: REQUEST COUNTING (lightweight, no logging)
     */
    public static function count_all_requests() {
        // Skip if already processed by other channels
        if (defined('REST_REQUEST') || 
            defined('DOING_AJAX') || 
            is_admin()) {
            return;
        }
        
        $request_uri = $_SERVER['REQUEST_URI'] ?? '/';
        
        // Skip static files and unimportant requests
        if (self::should_skip_logging($request_uri)) {
            return;
        }
        
        // Simple fingerprinting for request counting
        $client_id = Arcanov_Security_Client_Identifier::get_client_id();
        $client_ip = Arcanov_Security_Client_Identifier::get_client_ip();
        
        // If this client_id is not yet verified, store it as pending PHP hash
        // so handshake can clean it up after JS verification
        if (!Arcanov_Security_Client_Identifier::is_verified($client_id)) {
            $pending_key = 'arc_php_' . md5($client_ip . ($_SERVER['HTTP_USER_AGENT'] ?? ''));
            set_transient($pending_key, $client_id, 10 * MINUTE_IN_SECONDS);
        }
        
        // Create or update fingerprint record (lightweight)
        self::update_fingerprint_counter($client_id, $client_ip, $_SERVER['HTTP_USER_AGENT'] ?? '');
        
        // FUTURE ANALYTICS HOOK (currently disabled)
        $enable_analytics = get_option('arcanov_security_analytics_enabled', false);
        if ($enable_analytics) {
            // TODO: Implement analytics logging
            // self::log_analytics_data($client_id, $request_uri, $_SERVER);
        }
    }
    
    /**
     * Lightweight fingerprint update - only counters, no logging
     */
    private static function update_fingerprint_counter($client_id, $client_ip, $user_agent) {
        global $wpdb;
        
        // Pre-calculate flags for efficiency  
        $is_curl = self::is_curl_request($user_agent);
        $is_bot = self::is_bot_request($user_agent);
        
        // Check if fingerprint exists
        $existing = $wpdb->get_var($wpdb->prepare(
            "SELECT id FROM {$wpdb->prefix}arcanov_security_fingerprints 
             WHERE fingerprint_hash = %s",
            $client_id
        ));
        
        if (!$existing) {
            // Create minimal fingerprint record with URL analytics
            $request_uri = $_SERVER['REQUEST_URI'] ?? '/';
            $request_method = $_SERVER['REQUEST_METHOD'] ?? 'GET';

            $basic_data = [
                'user_agent' => $user_agent,
                'ip' => $client_ip,
                'is_curl' => $is_curl,
                'is_bot' => $is_bot,
                'created_via' => 'lightweight_counter',
                'url_stats' => [$request_uri => 1],
                'last_url' => $request_uri,
                'last_method' => $request_method
            ];

            $wpdb->insert(
                $wpdb->prefix . 'arcanov_security_fingerprints',
                [
                    'fingerprint_hash' => $client_id,
                    'client_id' => $client_id,
                    'client_ip' => $client_ip,
                    'fingerprint_data' => json_encode($basic_data),
                    'first_seen' => gmdate('Y-m-d H:i:s'),
                    'last_seen' => gmdate('Y-m-d H:i:s'),
                    'request_count' => 1,
                    'is_verified' => 0 // GET requests are not verified by default
                ]
            );
        } else {
            // Update counters and user-agent
            $current_data = $wpdb->get_var($wpdb->prepare(
                "SELECT fingerprint_data FROM {$wpdb->prefix}arcanov_security_fingerprints
                 WHERE fingerprint_hash = %s",
                $client_id
            ));

            $fingerprint_data = $current_data ? json_decode($current_data, true) : [];
            $fingerprint_data['last_user_agent'] = $user_agent; // Update latest user-agent

            // Update URL analytics
            $request_uri = $_SERVER['REQUEST_URI'] ?? '/';
            $request_method = $_SERVER['REQUEST_METHOD'] ?? 'GET';

            // Initialize url_stats if not exists
            if (!isset($fingerprint_data['url_stats']) || !is_array($fingerprint_data['url_stats'])) {
                $fingerprint_data['url_stats'] = [];
            }

            // Track URL with hit count, maintain chronological order (most recent last)
            // Move URL to end of array on each visit to reflect latest activity
            $current_hits = ($fingerprint_data['url_stats'][$request_uri] ?? 0) + 1;
            unset($fingerprint_data['url_stats'][$request_uri]);
            $fingerprint_data['url_stats'][$request_uri] = $current_hits;

            // Keep last 50 URLs - remove oldest (first) entry if over limit
            if (count($fingerprint_data['url_stats']) > 50) {
                reset($fingerprint_data['url_stats']);
                unset($fingerprint_data['url_stats'][key($fingerprint_data['url_stats'])]);
            }

            // Update last URL and method
            $fingerprint_data['last_url'] = $request_uri;
            $fingerprint_data['last_method'] = $request_method;

            $wpdb->query($wpdb->prepare(
                "UPDATE {$wpdb->prefix}arcanov_security_fingerprints
                 SET last_seen = %s,
                     request_count = request_count + 1,
                     fingerprint_data = %s
                 WHERE fingerprint_hash = %s",
                gmdate('Y-m-d H:i:s'),
                json_encode($fingerprint_data),
                $client_id
            ));
        }
    }
    
    /**
     * Check if request should be skipped from counting
     */
    private static function should_skip_logging($request_uri) {
        $skip_patterns = [
            '/favicon\.ico',
            '/robots\.txt',
            '/sitemap',
            '/wp-content/uploads/',
            '/wp-content/themes/.*\.(css|js|png|jpg|jpeg|gif|svg|webp|avif|mp4|webm|woff|woff2|otf|ttf|eot)$',
            '/wp-includes/.*\.(css|js|png|jpg|jpeg|gif|svg)$',
            '/wp-admin/.*\.(css|js|png|jpg|jpeg|gif|svg)$',
            '/\.well-known/',
        ];
        
        foreach ($skip_patterns as $pattern) {
            if (preg_match('#' . $pattern . '#i', $request_uri)) {
                return true;
            }
        }
        
        return false;
    }
    
    /**
     * Check if this is a curl request
     */
    private static function is_curl_request($user_agent) {
        return stripos($user_agent, 'curl') !== false;
    }
    
    /**
     * Check if this is a bot request
     */
    private static function is_bot_request($user_agent) {
        $bot_patterns = [
            'googlebot', 'bingbot', 'slurp', 'duckduckbot', 'baiduspider',
            'yandexbot', 'facebookexternalhit', 'twitterbot', 'linkedinbot',
            'whatsapp', 'telegram', 'discord', 'wget', 'curl'
        ];
        
        foreach ($bot_patterns as $pattern) {
            if (stripos($user_agent, $pattern) !== false) {
                return true;
            }
        }
        
        return false;
    }
    
    public static function protect_admin_actions() {
        // Skip for our own security actions (avoid loops)
        $current_action = $_REQUEST['action'] ?? '';
        if (strpos($current_action, 'arcanov_security_') === 0) {
            return;
        }
        
        // Skip for administrators (optional - can be made stricter)
        if (current_user_can('administrator')) {
            return;
        }
        
        $result = self::run_unified_security([
            'channel' => 'ADMIN_PANEL',
            'method' => $_SERVER['REQUEST_METHOD'] ?? 'GET',
            'route' => '/wp-admin/' . ($_REQUEST['page'] ?? ''),
            'params' => $_REQUEST,
            'action' => $current_action
        ]);
        
        if (is_wp_error($result)) {
            wp_die($result->get_error_message(), 'Security Check Failed');
        }
    }
    
    /**
     * Check if request comes from admin context
     * Works for both traditional admin pages and REST API calls from admin
     */
    private static function is_admin_request($context) {
        // 1. Traditional admin check
        if (is_admin() && is_user_logged_in()) {
            return true;
        }
        
        // 2. REST API with valid WordPress nonce (admin context)
        if ($context['channel'] === 'REST_API' && isset($context['request_object'])) {
            $request = $context['request_object'];
            
            // Check for X-WP-Nonce header
            $nonce = $request->get_header('X-WP-Nonce');
            if ($nonce && wp_verify_nonce($nonce, 'wp_rest')) {
                // Valid nonce means request from authenticated admin/editor
                $current_user = wp_get_current_user();
                if ($current_user && $current_user->ID > 0) {
                    return true;
                }
            }
        }
        
        // 3. AJAX with valid nonce (admin context)
        if ($context['channel'] === 'AJAX') {
            $nonce = $context['params']['_wpnonce'] ?? '';
            $action = $context['params']['action'] ?? '';
            
            if ($nonce && wp_verify_nonce($nonce, $action)) {
                $current_user = wp_get_current_user();
                if ($current_user && $current_user->ID > 0) {
                    return true;
                }
            }
        }
        
        // 4. Check referer for admin URLs
        $referer = wp_get_referer();
        if ($referer && strpos($referer, admin_url()) === 0) {
            // Request came from admin page
            $current_user = wp_get_current_user();
            if ($current_user && $current_user->ID > 0) {
                return true;
            }
        }
        
        return false;
    }
    
    /**
     * UNIFIED SECURITY ENGINE
     * 
     * Core security logic that works for ALL channels
     */
    private static function run_unified_security($context) {
        $channel = $context['channel'];
        $method = $context['method'];
        $route = $context['route'];
        $params = $context['params'] ?? [];
        
        // error_log("=== UNIFIED SECURITY === Channel: $channel | Method: $method | Route: $route");
        
        // Skip if plugin disabled
        if (!get_option('arcanov_security_enabled', true)) {
            // error_log("UNIFIED SECURITY - Plugin disabled");
            return $context['original_result'] ?? null;
        }

        // Skip security for WP-Cron requests
        error_log("DOING CRON: " . (defined('DOING_CRON') ? DOING_CRON : 'undefined'));
        if (defined('DOING_CRON') && DOING_CRON) {
            return $context['original_result'] ?? null;
        }
        
        // Process fingerprint to establish client_id
        self::process_fingerprint($context);
        
        // Get client info
        $client_id = Arcanov_Security_Client_Identifier::get_client_id();
        $client_ip = Arcanov_Security_Client_Identifier::get_client_ip();
        $is_verified = Arcanov_Security_Client_Identifier::is_verified($client_id);

        // error_log("UNIFIED SECURITY - Client: " . substr($client_id, 0, 16) . "... | Verified: " . ($is_verified ? 'YES' : 'NO'));

        // Track URL for REST API and AJAX requests (must happen BEFORE any early returns)
        // This ensures verified users also get their wp-json/* URLs tracked
        if (in_array($context['channel'], ['REST_API', 'AJAX'])) {
            $user_agent = $_SERVER['HTTP_USER_AGENT'] ?? '';
            self::update_fingerprint_counter($client_id, $client_ip, $user_agent);
        }

        // === UNIVERSAL BYPASSES ===
        
        // Smart GET handling: Progressive blocking based on ban level
        if ($method === 'GET') {
            // Check if client is banned (pass context for detailed logging)
            $ban_check = Arcanov_Security_IP_Blocker::check($client_id, $context);
            if (is_wp_error($ban_check)) {
                $ban_data = $ban_check->get_error_data();
                $ban_level = $ban_data['ban_level'] ?? 0;

                // Progressive GET blocking:
                // Level 1-2: Allow GET (light violations)
                // Level 3+: Block GET (aggressive scraping/abuse)
                if ($ban_level >= 3) {
                    // error_log("UNIFIED SECURITY - Banned client blocked from GET (Level $ban_level): " . $client_id);
                    return $ban_check;
                } else {
                    // error_log("UNIFIED SECURITY - GET allowed despite Level $ban_level ban (light violation)");
                    return $context['original_result'] ?? null;
                }
            }

            // GET allowed for clean clients
            // error_log("UNIFIED SECURITY - GET request allowed for clean client");
            return $context['original_result'] ?? null;
        }
        
        // Check whitelist and search engine bots
        $is_whitelisted = Arcanov_Security_Client_Identifier::is_whitelisted();
        if ( $is_whitelisted ) {
            $bypass_reason = 'whitelisted';

            // Arcanov_Security_Logger::log(
            //     $bypass_reason . '_access',
            //     ucfirst(str_replace('_', ' ', $bypass_reason)) . ' allowed',
            //     'info',
            //     ['ip' => $client_ip],
            //     $client_id,
            //     $is_verified
            // );
            return $context['original_result'] ?? null;
        }
        
        // === ADMIN BYPASS - Minimal Security ===
        if (self::is_admin_request($context)) {
            // error_log("UNIFIED SECURITY - ADMIN mode: minimal security");
            
            // LAYER 1: Fingerprinting (identification only, no strikes/bans)
            self::process_fingerprint($context);
            
            // LAYER 3: CSRF (prevent cross-site attacks)
            if (get_option('arcanov_security_csrf_enabled', true) &&
                in_array($method, ['POST', 'PUT', 'DELETE', 'PATCH'])) {

                $route = $context['route'] ?? '';
                $is_handshake = strpos($route, 'secure-handshake') !== false;

                if (!$is_handshake) {
                    $result = self::check_csrf($context);
                    if (is_wp_error($result)) {
                        // error_log("UNIFIED SECURITY - ADMIN CSRF failed");
                        return $result;
                    } elseif (is_array($result) && isset($result['new_csrf_challenge'])) {
                        // Auto-regenerated token - return it to client
                        // error_log("UNIFIED SECURITY - ADMIN CSRF auto-regenerated, returning new token");
                        return new WP_REST_Response([
                            'success' => true,
                            'new_csrf_challenge' => $result['new_csrf_challenge'],
                            'message' => $result['message']
                        ], 200);
                    }
                }
            }
            
            // // Skip all other layers in admin
            // Arcanov_Security_Logger::log(
            //     'admin_minimal_security',
            //     'Admin request processed with minimal security',
            //     'info',
            //     ['channel' => $channel, 'route' => $route],
            //     $client_id,
            //     $is_verified
            // );
            
            return $context['original_result'] ?? null;
        }
        
        // === LAYER 0: VERIFICATION GATEKEEPER ===
        if (!$is_verified) {
            // error_log("UNIFIED SECURITY - GATEKEEPER: Client not verified");

            $fingerprint_endpoint = $channel === 'REST_API' && $route === '/arcanov-security/v1/secure-handshake';
            
            // SPECIAL CASE: Fingerprint endpoint for initial verification
            if ($fingerprint_endpoint) {
                // error_log("UNIFIED SECURITY - Processing fingerprint endpoint with special security");
                
                // Apply LIMITED security for fingerprint endpoint (prevent abuse)
                $fingerprint_result = self::protect_fingerprint_endpoint($context);
                if (is_wp_error($fingerprint_result)) {
                    // error_log("UNIFIED SECURITY - Fingerprint endpoint blocked: " . $fingerprint_result->get_error_message());
                    return $fingerprint_result;
                }
                
                // error_log("UNIFIED SECURITY - Fingerprint endpoint allowed");
                return $context['original_result'] ?? null;
            }
            
            // Block ALL other unverified communication
            // error_log("UNIFIED SECURITY - BLOCKING unverified client from: $route");
            
            // Collect diagnostic data - extra detail for localhost requests
            $log_data = [
                'channel'    => $channel,
                'route'      => $route,
                'method'     => $method,
                'user_agent' => $_SERVER['HTTP_USER_AGENT'] ?? '',
                'referer'    => $_SERVER['HTTP_REFERER'] ?? '',
                'script_name'=> $_SERVER['SCRIPT_NAME'] ?? '',
                'query'      => $_SERVER['QUERY_STRING'] ?? '',
            ];

            if ($client_ip === '127.0.0.1' || $client_ip === '::1') {
                $log_data['localhost_debug'] = [
                    'php_self'       => $_SERVER['PHP_SELF'] ?? '',
                    'request_uri'    => $_SERVER['REQUEST_URI'] ?? '',
                    'post_keys'      => array_keys($_POST),
                    'get_keys'       => array_keys($_GET),
                    'doing_cron'     => defined('DOING_CRON') ? DOING_CRON : false,
                    'doing_ajax'     => defined('DOING_AJAX') ? DOING_AJAX : false,
                    'http_host'      => $_SERVER['HTTP_HOST'] ?? '',
                    'server_software'=> $_SERVER['SERVER_SOFTWARE'] ?? '',
                ];
            }

            Arcanov_Security_Logger::log(
                'unverified_blocked_' . strtolower($channel),
                "Unverified client blocked via $channel. Route: $route",
                'medium',
                $log_data,
                $client_id,
                false
            );
            
            return new WP_Error(
                'verification_required',
                'Browser verification required for security',
                ['status' => 403]
            );
        }
        
        // error_log("UNIFIED SECURITY - Running full security layers for verified client");
        
        // SPECIAL CASE: Skip some layers for handshake endpoint (already validated in protect_fingerprint_endpoint)
        $is_handshake_endpoint = ($channel === 'REST_API' && $route === '/arcanov-security/v1/secure-handshake') ||
                                 (strpos($route, 'secure-handshake') !== false);
        
        // === LAYERS 1-8: FULL SECURITY SUITE ===
        
        // LAYER 1: Fingerprint Blocker (not IP Blocker!)
        if (get_option('arcanov_security_ip_blocker_enabled', true)) {
            $result = Arcanov_Security_IP_Blocker::check($client_id, $context); // Pass context for detailed logging
            if (is_wp_error($result)) {
                // error_log("UNIFIED SECURITY - BLOCKED by Fingerprint Blocker");
                return $result;
            }
        }
        
        // LAYER 2: Rate Limiter
        if (get_option('arcanov_security_rate_limit_enabled', true)) {
            $result = self::check_rate_limit($context);
            if (is_wp_error($result)) {
                // error_log("UNIFIED SECURITY - BLOCKED by Rate Limiter");
                return $result;
            }
        }
        
        // Layer 3: CSRF Challenge
        if (get_option('arcanov_security_csrf_enabled', true)) {
            $route = $context['route'] ?? '';

            // Skip CSRF for handshake endpoints (token generation)
            $is_handshake = strpos($route, 'secure-handshake') !== false;

            if (!$is_handshake) {
                $result = self::check_csrf($context);

                if (is_wp_error($result)) {
                    // error_log("UNIFIED SECURITY - BLOCKED by CSRF");
                    return $result;
                } elseif (is_array($result) && isset($result['new_csrf_challenge'])) {
                    // Auto-regenerated token - return it to client
                    // error_log("UNIFIED SECURITY - CSRF auto-regenerated, returning new token");
                    return new WP_REST_Response([
                        'success' => true,
                        'new_csrf_challenge' => $result['new_csrf_challenge'],
                        'message' => $result['message']
                    ], 200);
                }
            }
        } elseif ($is_handshake_endpoint) {
            // error_log("UNIFIED SECURITY - CSRF SKIPPED for handshake endpoint (already validated in protect_fingerprint_endpoint)");
        }
        
        // LAYER 4: Honeypot
        if (get_option('arcanov_security_honeypot_enabled', true)) {
            $result = self::check_honeypot($context);
            if (is_wp_error($result)) {
                // error_log("UNIFIED SECURITY - BLOCKED by Honeypot");
                return $result;
            }
        }
        
        // LAYER 5: Timing
        if (get_option('arcanov_security_timing_enabled', true)) {
            $result = self::check_timing($context);
            if (is_wp_error($result)) {
                // error_log("UNIFIED SECURITY - BLOCKED by Timing");
                return $result;
            }
        }
        
        // LAYER 6: Behavioral
        if (get_option('arcanov_security_behavioral_enabled', false)) {
            $result = self::check_behavioral($context);
            if (is_wp_error($result)) {
                // error_log("UNIFIED SECURITY - BLOCKED by Behavioral");
                return $result;
            }
        }
        
        // LAYER 7: reCAPTCHA — skip for handshake endpoint, same pattern as CSRF skip above
        if (!$is_handshake_endpoint && get_option('arcanov_security_recaptcha_enabled', false)) {
            $result = self::check_recaptcha($context);
            if (is_wp_error($result)) {
                // error_log("UNIFIED SECURITY - BLOCKED by reCAPTCHA");
                return $result;
            }
        }
        
        // LAYER 8: Threat Detection
        if (get_option('arcanov_security_threat_detection_enabled', false)) {
            $result = self::check_threats($context);
            if (is_wp_error($result)) {
                // error_log("UNIFIED SECURITY - BLOCKED by Threat Detection");
                return $result;
            }
        }
        
        // All layers passed!
        // error_log("UNIFIED SECURITY - ALL LAYERS PASSED");
        
        // Arcanov_Security_Logger::log(
        //     'unified_security_passed',
        //     "Request passed all security layers via $channel",
        //     'info',
        //     ['channel' => $channel, 'route' => $route],
        //     $client_id,
        //     true
        // );
        
        return $context['original_result'] ?? null;
    }
    
    /**
     * 
     * @param string $ip Client IP address
     * @return bool True if verified search engine bot or whitelisted domain
     */
    // private static function is_search_engine_bot($ip) {
    //     require_once ARCANOV_SECURITY_PATH . 'includes/class-whitelist-manager.php';
        
    //     // Get reverse DNS
    //     $host = gethostbyaddr($ip);
        
    //     if ($host === $ip) {
    //         return false; // No reverse DNS found
    //     }
        
    //     // Check if domain is whitelisted
    //     if (Arcanov_Security_Whitelist_Manager::is_domain_whitelisted($host)) {
    //         // Verify with forward DNS lookup
    //         $verified_ip = gethostbyname($host);
    //         if ($verified_ip === $ip) {
    //             return true;
    //         }
    //     }
        
    //     return false;
    // }
    
    /**
     * SPECIAL PROTECTION for fingerprint endpoint
     * 
     * Applies limited security to prevent abuse while allowing unverified access
     */
    private static function protect_fingerprint_endpoint($context) {
        $client_ip = Arcanov_Security_Client_Identifier::get_client_ip();
        $client_id = Arcanov_Security_Client_Identifier::get_client_id();

        // error_log("FINGERPRINT SECURITY - Protecting endpoint for IP: $client_ip");

        // === FINGERPRINT-SPECIFIC SECURITY LAYERS ===

        // Check if client is verified (higher limits for verified users)
        $is_verified = Arcanov_Security_Client_Identifier::is_verified($client_id);

        // 1. Get CSRF token lifetime from admin settings (burst trigger threshold)
        $csrf_ttl_seconds = (int) get_option('arcanov_security_csrf_max_age', 3600); // Default: 3600s = 1 hour
        $csrf_ttl_hours = $csrf_ttl_seconds / 3600; // Convert to hours for comparison

        // 2. Detect long inactivity (burst when CSRF would have expired)
        $last_activity_key = 'fp_last_activity_' . md5($client_ip);
        $last_activity = get_transient($last_activity_key);
        $inactive_hours = $last_activity ? (current_time('timestamp') - $last_activity) / 3600 : 999;

        // 3. Detect burst window (60s from first request after CSRF expiry)
        $burst_window_key = 'fp_burst_window_' . md5($client_ip);
        $burst_start = get_transient($burst_window_key);

        if ($inactive_hours > $csrf_ttl_hours && !$burst_start) {
            // Start 60-second burst window (CSRF expired, user returning with multiple tabs)
            set_transient($burst_window_key, current_time('timestamp'), 60);
            $is_in_burst_window = true;
        } else if ($burst_start) {
            $time_since_burst_start = current_time('timestamp') - $burst_start;
            $is_in_burst_window = $time_since_burst_start < 60;
        } else {
            $is_in_burst_window = false;
        }

        // 4. Dynamic rate limit based on verification status and burst window
        if ($is_verified) {
            // VERIFIED USERS: Higher limits to prevent deadlock after strikes
            if ($is_in_burst_window) {
                $max_attempts = 100;  // Burst: very high (multi-tab)
                $window_minutes = 1;
                $mode = 'verified_burst';
            } else {
                $max_attempts = 50;   // Normal: higher than unverified
                $window_minutes = 1;
                $mode = 'verified_normal';
            }
        } else {
            // UNVERIFIED USERS: Lower limits (bots)
            if ($is_in_burst_window) {
                $max_attempts = 10;   // Burst: moderate
                $window_minutes = 1;
                $mode = 'unverified_burst';
            } else {
                $max_attempts = 5;   // Normal: strict
                $window_minutes = 1;
                $mode = 'unverified_normal';
            }
        }

        // 4. Rate limiting per fingerprint
        $temp_fingerprint = $client_id; // Use client_id as temporary fingerprint identifier
        $rate_limit_key = 'fingerprint_rate_' . $temp_fingerprint;
        $current_attempts = get_transient($rate_limit_key) ?: 0;

        if ($current_attempts >= $max_attempts) {
            // error_log("FINGERPRINT SECURITY - Rate limit exceeded: $current_attempts/$max_attempts (mode: $mode)");

            // Note: Logging removed from here to prevent log spam.
            // We only want to log when limit is FIRST exceeded (attempts == max_attempts),
            // not on every subsequent blocked request.
            // Log happens below when incrementing (when current_attempts + 1 == max_attempts).

            return new WP_Error(
                'fingerprint_rate_limit',
                'Too many attempts. Please wait before trying again.',
                ['status' => 429]
            );
        }

        // Increment attempt counter
        $new_attempts = $current_attempts + 1;
        set_transient($rate_limit_key, $new_attempts, $window_minutes * 60);

        // Log ONLY when limit is first exceeded (prevents log spam)
        if ($new_attempts == $max_attempts) {
            Arcanov_Security_Logger::log(
                'fingerprint_rate_limit_exceeded',
                'Fingerprint rate limit exceeded',
                'high',
                [
                    'client_id' => substr($temp_fingerprint, 0, 16) . '...',
                    'attempts' => $new_attempts,
                    'max' => $max_attempts,
                    'mode' => $mode,
                    'is_verified' => $is_verified,
                    'inactive_hours' => round($inactive_hours, 2)
                ]
            );
        }

        // Update last activity timestamp (24h expiration)
        set_transient($last_activity_key, current_time('timestamp'), 24 * 60 * 60);

        // High volume monitoring (alert if unusual activity)
        if ($current_attempts > 50) {
            Arcanov_Security_Logger::log(
                'fingerprint_high_volume',
                'Unusually high fingerprint request volume',
                'medium',
                [
                    'attempts' => $current_attempts,
                    'max' => $max_attempts,
                    'ip' => $client_ip,
                    'ua' => substr($_SERVER['HTTP_USER_AGENT'] ?? '', 0, 100)
                ]
            );
        }
        
        // 2. Basic request validation - get request data from context
        $request = $context['request_object'] ?? null;
        $params = $context['params'] ?? [];
        
        // Try to get behavioral data from different sources
        $behavioral = null;
        
        if ($request && method_exists($request, 'get_param')) {
            // REST API request
            $behavioral = $request->get_param('behavioral');
        } elseif (isset($params['behavioral'])) {
            // Direct POST or other
            $behavioral = $params['behavioral'];
            if (is_string($behavioral)) {
                $behavioral = json_decode($behavioral, true);
            }
        } else {
            // Try to get from raw input
            $raw_input = file_get_contents('php://input');
            if ($raw_input) {
                $json_data = json_decode($raw_input, true);
                if ($json_data && isset($json_data['behavioral'])) {
                    $behavioral = $json_data['behavioral'];
                }
            }
        }
        
        if (!$behavioral || !is_array($behavioral)) {
            // error_log("FINGERPRINT SECURITY - Invalid behavioral data structure");
            return new WP_Error(
                'invalid_fingerprint_data',
                'Invalid data provided',
                ['status' => 400]
            );
        }
        
        // 3. Validate required fingerprint fields
        $fingerprint = $behavioral['fingerprint'] ?? null;
        if (!$fingerprint || !is_array($fingerprint)) {
            // error_log("FINGERPRINT SECURITY - Missing fingerprint object");
            return new WP_Error(
                'missing_fingerprint',
                'Data is required',
                ['status' => 400]
            );
        }
        
        // Check for minimum required fingerprint components
        $required_fields = ['userAgent', 'screen', 'language'];
        foreach ($required_fields as $field) {
            if (empty($fingerprint[$field])) {
                // error_log("FINGERPRINT SECURITY - Missing required field: $field");
                return new WP_Error(
                    'incomplete_fingerprint',
                    'Incomplete data',
                    ['status' => 400]
                );
            }
        }
        
        // 4. Basic threat detection on fingerprint data
        $suspicious_patterns = [
            // Common bot user agents
            '/bot|crawler|spider|scraper/i',
            // Headless browser indicators
            '/headless|phantom|selenium|webdriver/i'
        ];
        
        $user_agent = $fingerprint['userAgent'] ?? '';
        foreach ($suspicious_patterns as $pattern) {
            if (preg_match($pattern, $user_agent)) {
                // error_log("FINGERPRINT SECURITY - Suspicious user agent detected: $user_agent");
                
                Arcanov_Security_Logger::log(
                    'fingerprint_suspicious_ua',
                    'Suspicious user agent',
                    'high',
                    ['user_agent' => substr($user_agent, 0, 100)]
                );
                
                return new WP_Error(
                    'suspicious_fingerprint',
                    'Suspicious client detected',
                    ['status' => 403]
                );
            }
        }
        
        // 5. Check for duplicate fingerprint attempts (prevent replay attacks)
        $fingerprint_hash = hash('sha256', json_encode($fingerprint));
        $duplicate_key = 'fingerprint_seen_' . $fingerprint_hash;
        
        if (get_transient($duplicate_key)) {
            // error_log("FINGERPRINT SECURITY - Duplicate fingerprint attempt: $fingerprint_hash");
            
            Arcanov_Security_Logger::log(
                'fingerprint_duplicate',
                'Duplicate submission detected',
                'medium',
                ['fingerprint_hash' => substr($fingerprint_hash, 0, 16) . '...']
            );
            
            // Allow but log (client might have refreshed)
        }
        
        // Mark this fingerprint as seen (prevent immediate replay)
        set_transient($duplicate_key, true, 300); // 5 minutes
        
        // All fingerprint-specific security passed
        // error_log("FINGERPRINT SECURITY - All security checks passed for fingerprint endpoint");
        
        Arcanov_Security_Logger::log(
            'fingerprint_security_passed',
            'Fingerprint endpoint security validation passed',
            'info',
            [
                'client_id' => substr($client_id, 0, 16) . '...',
                'user_agent' => substr($user_agent, 0, 50),
                'screen' => $fingerprint['screen'] ?? 'unknown'
            ]
        );
        
        return true;
    }
    
    private static function process_fingerprint($context) {
        // Channel-specific fingerprint processing
        if ($context['channel'] === 'REST_API' && isset($context['request_object'])) {
            self::process_rest_fingerprint($context['request_object']);
        } elseif (isset($context['params']['behavioral'])) {
            self::process_params_fingerprint($context['params']);
        }
    }
    
    private static function process_rest_fingerprint($request) {
        $params = $request->get_json_params() ?: $request->get_body_params();
        $behavioral = $params['behavioral'] ?? null;
        
        if ($behavioral && isset($behavioral['fingerprint'])) {
            $fingerprint_data = Arcanov_Security_Client_Fingerprint::generate($behavioral['fingerprint'], true);
            
            // Mark as verified
            Arcanov_Security_Storage_Manager::set(
                'verified_' . $fingerprint_data['hash'],
                true,
                86400,
                'verification'
            );
        }
        
        $behavioral = $params['behavioral'] ?? null;
        if (is_string($behavioral)) {
            $behavioral = json_decode($behavioral, true);
        }
        
        if ($behavioral && isset($behavioral['fingerprint'])) {
            $fingerprint_data = Arcanov_Security_Client_Fingerprint::generate($behavioral['fingerprint'], true);
            
            // Mark as verified
            Arcanov_Security_Storage_Manager::set(
                'verified_' . $fingerprint_data['hash'],
                true,
                86400,
                'verification'
            );
        }
    }
    
    private static function check_rate_limit($context) {
        if ($context['channel'] === 'REST_API' && isset($context['request_object'])) {
            return Arcanov_Security_Rate_Limiter::check($context['request_object']);
        } else {
            // Create mock request for other channels
            $mock_request = new WP_REST_Request($context['method'], $context['route']);
            $mock_request->set_body_params($context['params']);
            return Arcanov_Security_Rate_Limiter::check($mock_request);
        }
    }
    
    private static function check_csrf($context) {
        if ($context['channel'] === 'REST_API' && isset($context['request_object'])) {
            $result = Arcanov_Security_CSRF_Challenge::validate_request($context['request_object']);

            if (!is_wp_error($result)) {
                $client_id = Arcanov_Security_Client_Identifier::get_client_id();
                self::update_badge($client_id, 'csrf', time());
            }

            return $result;
        } else {
            // Extract CSRF from params
            $csrf_response = $context['params']['csrf_response'] ?? '';
            $csrf_timestamp = $context['params']['csrf_timestamp'] ?? 0;

            // error_log("response and timestamp: " . $csrf_response . " | " . $csrf_timestamp);

            if (empty($csrf_response)) {
                // Log CSRF missing with context + potential reasons
                $client_id = Arcanov_Security_Client_Identifier::get_client_id();
                $is_verified = Arcanov_Security_Client_Identifier::is_verified($client_id);

                // Diagnose potential reasons for missing CSRF
                $potential_reasons = [];

                // Check if fingerprint rate limit is blocking handshake
                $temp_fingerprint = $client_id;
                $rate_limit_key = 'fingerprint_rate_' . $temp_fingerprint;
                $current_fp_attempts = get_transient($rate_limit_key) ?: 0;

                // Check burst window status
                $client_ip = Arcanov_Security_Client_Identifier::get_client_ip();
                $last_activity_key = 'fp_last_activity_' . md5($client_ip);
                $last_activity = get_transient($last_activity_key);
                $inactive_hours = $last_activity ? (current_time('timestamp') - $last_activity) / 3600 : 999;

                $burst_window_key = 'fp_burst_window_' . md5($client_ip);
                $burst_start = get_transient($burst_window_key);
                $is_in_burst = false;
                if ($burst_start) {
                    $is_in_burst = (current_time('timestamp') - $burst_start) < 60;
                }

                $csrf_ttl_seconds = (int) get_option('arcanov_security_csrf_max_age', 3600);
                $csrf_ttl_hours = $csrf_ttl_seconds / 3600;

                // Determine current mode and limit
                $current_mode = 'normal';
                $current_max = 20;
                if ($inactive_hours > $csrf_ttl_hours && !$burst_start) {
                    $current_mode = 'burst_trigger';
                    $current_max = 100;
                } else if ($is_in_burst) {
                    $current_mode = 'burst_active';
                    $current_max = 100;
                }

                if ($current_fp_attempts >= $current_max) {
                    $potential_reasons[] = "fingerprint_rate_limit_exceeded ({$current_fp_attempts}/{$current_max}, mode: {$current_mode})";
                }

                // Check if CSRF challenge exists in storage
                $csrf_challenge = Arcanov_Security_Storage_Manager::get('csrf_challenge', null, 'csrf');
                $csrf_generated_at = Arcanov_Security_Storage_Manager::get('csrf_generated_at', 0, 'csrf');

                if (!$csrf_challenge) {
                    $potential_reasons[] = 'no_csrf_challenge_in_storage';
                } else {
                    // Challenge exists - check if it's expired (use UTC for CSRF)
                    $challenge_age = time() - $csrf_generated_at;
                    if ($challenge_age > $csrf_ttl_seconds) {
                        $potential_reasons[] = "csrf_challenge_expired_in_storage (age: {$challenge_age}s, ttl: {$csrf_ttl_seconds}s)";
                    }
                }

                // Check if client has active ban
                $active_ban = Arcanov_Security_IP_Blocker::get_active_ban($client_id);
                if ($active_ban) {
                    $potential_reasons[] = "active_ban_level_{$active_ban->ban_level}";
                }

                // Check request headers for debugging
                $has_js_header = !empty($_SERVER['HTTP_X_REQUESTED_WITH']) && $_SERVER['HTTP_X_REQUESTED_WITH'] === 'XMLHttpRequest';
                $referer = $_SERVER['HTTP_REFERER'] ?? '';
                $user_agent = $_SERVER['HTTP_USER_AGENT'] ?? '';

                // Additional diagnostics
                if (!$has_js_header && $context['channel'] === 'REST_API') {
                    $potential_reasons[] = 'missing_xhr_header';
                }

                if (empty($referer)) {
                    $potential_reasons[] = 'no_referer';
                }

                if (stripos($user_agent, 'bot') !== false || stripos($user_agent, 'curl') !== false) {
                    $potential_reasons[] = 'bot_or_curl_user_agent';
                }

                $reason_summary = !empty($potential_reasons)
                    ? implode(', ', $potential_reasons)
                    : 'frontend_did_not_send_token';

                Arcanov_Security_Logger::log(
                    'csrf_missing',
                    "CSRF token missing in request - Potential cause: {$reason_summary}",
                    'medium',
                    [
                        'channel' => $context['channel'],
                        'route' => $context['route'] ?? 'unknown',
                        'method' => $context['method'] ?? 'unknown',
                        'is_verified' => $is_verified,
                        'has_timestamp' => !empty($csrf_timestamp),
                        'potential_reasons' => $potential_reasons,
                        'fp_attempts' => $current_fp_attempts,
                        'fp_limit' => $current_max,
                        'fp_mode' => $current_mode,
                        'inactive_hours' => round($inactive_hours, 2),
                        'has_active_ban' => $active_ban ? true : false,
                        'ban_level' => $active_ban ? $active_ban->ban_level : null,
                        'has_csrf_challenge' => !empty($csrf_challenge),
                        'csrf_age' => $csrf_generated_at ? (time() - $csrf_generated_at) : null,
                        'csrf_ttl' => $csrf_ttl_seconds,
                        'has_xhr_header' => $has_js_header,
                        'has_referer' => !empty($referer),
                        'referer' => $referer ? substr($referer, 0, 100) : null,
                        'user_agent_snippet' => substr($user_agent, 0, 100)
                    ],
                    $client_id
                );

                return new WP_Error(
                    'csrf_missing',
                    'Security verification required. Please refresh the page and try again.',
                    ['status' => 403]
                );
            }

            $valid = Arcanov_Security_CSRF_Challenge::validate($csrf_response, $csrf_timestamp);

            if (!$valid) {
                // Log CSRF validation failure with context
                $client_id = Arcanov_Security_Client_Identifier::get_client_id();
                $is_verified = Arcanov_Security_Client_Identifier::is_verified($client_id);

                Arcanov_Security_Logger::log(
                    'csrf_invalid',
                    'CSRF validation failed',
                    'medium',
                    [
                        'channel' => $context['channel'],
                        'route' => $context['route'] ?? 'unknown',
                        'method' => $context['method'] ?? 'unknown',
                        'is_verified' => $is_verified,
                        'has_response' => !empty($csrf_response),
                        'has_timestamp' => !empty($csrf_timestamp)
                    ],
                    $client_id
                );

                return new WP_Error(
                    'csrf_invalid',
                    'Your session has expired. Please refresh the page and try again.',
                    ['status' => 403]
                );
            }

            // CSRF passed — update badge
            $client_id = Arcanov_Security_Client_Identifier::get_client_id();
            self::update_badge($client_id, 'csrf', time());

            return true;
        }
    }
    
    private static function check_honeypot($context) {
        if ($context['channel'] === 'REST_API' && isset($context['request_object'])) {
            return Arcanov_Security_Honeypot_Validator::validate($context['request_object']);
        } else {
            // Check honeypot in params
            $honeypot_fields = $context['params']['honeypot_fields'] ?? [];
            if (is_array($honeypot_fields)) {
                foreach ($honeypot_fields as $field_name => $field_value) {
                    if (!empty($field_value)) {
                        return new WP_Error('bot_detected', 'Bot detected', ['status' => 403]);
                    }
                }
            }
            return true;
        }
    }
    
    private static function check_timing($context) {
        if ($context['channel'] === 'REST_API' && isset($context['request_object'])) {
            return Arcanov_Security_Timing_Analyzer::validate($context['request_object']);
        } else {
            // Check timing in params
            $form_loaded_at = $context['params']['form_loaded_at'] ?? 0;
            $form_submitted_at = $context['params']['form_submitted_at'] ?? 0;
            
            if ($form_loaded_at && $form_submitted_at) {
                $time_taken = ($form_submitted_at - $form_loaded_at) / 1000;
                $min_time = get_option('arcanov_security_timing_min', 2);
                
                if ($time_taken < $min_time) {
                    return new WP_Error('timing_too_fast', 'Form submitted too quickly', ['status' => 403]);
                }
            }
            return true;
        }
    }
    
    private static function check_behavioral($context) {
        if ($context['channel'] === 'REST_API' && isset($context['request_object'])) {
            return Arcanov_Security_Behavioral_Validator::validate($context['request_object']);
        } else {
            // Check behavioral in params
            $behavioral = $context['params']['behavioral'] ?? null;
            if (is_string($behavioral)) {
                $behavioral = json_decode($behavioral, true);
            }
            
            if ($behavioral) {
                $has_interaction = ($behavioral['hasMouse'] ?? false) || 
                                 ($behavioral['hasTouch'] ?? false) || 
                                 ($behavioral['hasKeyboard'] ?? false);
                
                if (!$has_interaction) {
                    return new WP_Error('no_interaction', 'No user interaction detected', ['status' => 403]);
                }
            }
            return true;
        }
    }
    
    /**
     * Add or update a badge in fingerprint_data for the current client
     *
     * @param string $client_id Client fingerprint hash
     * @param string $badge_key Badge key (e.g. 'verified', 'csrf', 'recaptcha')
     * @param mixed $badge_value Timestamp (int) or array with extra data
     */
    private static function update_badge($client_id, $badge_key, $badge_value) {
        global $wpdb;

        $current = $wpdb->get_var($wpdb->prepare(
            "SELECT fingerprint_data FROM {$wpdb->prefix}arcanov_security_fingerprints
             WHERE fingerprint_hash = %s",
            $client_id
        ));

        $data = $current ? json_decode($current, true) : [];
        if (!isset($data['badges'])) {
            $data['badges'] = [];
        }
        $data['badges'][$badge_key] = $badge_value;

        $wpdb->update(
            $wpdb->prefix . 'arcanov_security_fingerprints',
            ['fingerprint_data' => json_encode($data)],
            ['fingerprint_hash' => $client_id],
            ['%s'],
            ['%s']
        );
    }

    private static function check_recaptcha($context) {
        if ($context['channel'] === 'REST_API' && isset($context['request_object'])) {
            $result = Arcanov_Security_Recaptcha_Manager::validate($context['request_object']);
        } else {
            // Check reCAPTCHA token in params
            $recaptcha_token = $context['params']['recaptcha_token'] ?? '';
            if (empty($recaptcha_token)) {
                return new WP_Error('recaptcha_missing', 'reCAPTCHA verification required', ['status' => 403]);
            }
            // Additional reCAPTCHA validation logic would go here
            $result = ['score' => 1.0]; // Non-REST channels skip Google verify for now
        }

        if (is_wp_error($result)) {
            return $result;
        }

        // Store recaptcha badge with score
        $client_id = Arcanov_Security_Client_Identifier::get_client_id();
        self::update_badge($client_id, 'recaptcha', [
            'ts'    => time(),
            'score' => $result['score']
        ]);

        return $result;
    }
    
    private static function check_threats($context) {
        if ($context['channel'] === 'REST_API' && isset($context['request_object'])) {
            return Arcanov_Security_Threat_Detector::scan($context['request_object']);
        } else {
            // Create mock request for threat scanning
            $mock_request = new WP_REST_Request($context['method'], $context['route']);
            $mock_request->set_body_params($context['params']);
            return Arcanov_Security_Threat_Detector::scan($mock_request);
        }
    }
    
    /**
     * Register our security endpoints
     */
    public static function register_endpoints() {
        register_rest_route('arcanov-security/v1', '/secure-handshake', [
            'methods' => 'POST',
            'callback' => [__CLASS__, 'handle_handshake_ready'],
            'permission_callback' => '__return_true'
        ]);
    }
    
    public static function handle_handshake_ready($request) {
        // error_log("FINGERPRINT ENDPOINT - Processing fingerprint establishment");
        
        // STEP 1: Get or generate CSRF challenge (stable for session)
        $existing_token = Arcanov_Security_CSRF_Challenge::generate(); // This already checks for existing
        // error_log("HANDSHAKE DEBUG - CSRF token (existing/new): " . substr($existing_token, 0, 16) . "...");
        
        $behavioral = $request->get_param('behavioral');
        
        // Input validation and sanitization
        if (!is_array($behavioral) || !isset($behavioral['fingerprint'])) {
            return new WP_Error('invalid_fingerprint', 'Invalid fingerprint data', ['status' => 400]);
        }
        
        // Sanitize fingerprint components
        $fingerprint = $behavioral['fingerprint'];
        if (!is_array($fingerprint)) {
            return new WP_Error('invalid_fingerprint', 'Invalid fingerprint structure', ['status' => 400]);
        }
        
        // Sanitize each component
        $sanitized_fingerprint = [];
        $allowed_fields = [
            'screen', 'availScreen', 'userAgent', 'browserName', 'browserVersion',
            'language', 'platform', 
            'hardwareConcurrency', 'deviceMemory', 'canvas', 'webgl', 'audio', 
            'fonts', 'timezone', 'timezoneOffset', 'touchSupport', 'maxTouchPoints',
            'cookieEnabled', 'localStorage', 'sessionStorage', 'indexedDB'
        ];
        
        foreach ($allowed_fields as $field) {
            if (isset($fingerprint[$field])) {
                if (is_string($fingerprint[$field])) {
                    $sanitized_fingerprint[$field] = sanitize_text_field($fingerprint[$field]);
                } elseif (is_numeric($fingerprint[$field])) {
                    $sanitized_fingerprint[$field] = (is_int($fingerprint[$field])) ? 
                        absint($fingerprint[$field]) : floatval($fingerprint[$field]);
                } elseif (is_bool($fingerprint[$field])) {
                    $sanitized_fingerprint[$field] = (bool) $fingerprint[$field];
                } elseif (is_array($fingerprint[$field]) && $field === 'webgl') {
                    // Special handling for webgl object
                    $sanitized_fingerprint[$field] = array_map('sanitize_text_field', $fingerprint[$field]);
                }
            }
        }
        
        // Update behavioral data with sanitized fingerprint
        $behavioral['fingerprint'] = $sanitized_fingerprint;
        
        // Capture PHP hash from transient BEFORE get_client_id() reads JS fingerprint from request body
        $client_ip = Arcanov_Security_Client_Identifier::get_client_ip();
        $pending_key = 'arc_php_' . md5($client_ip . ($_SERVER['HTTP_USER_AGENT'] ?? ''));
        $php_client_id = get_transient($pending_key);

        // Generate and store fingerprint - ONLY if not already established
        $client_id = Arcanov_Security_Client_Identifier::get_client_id();
        
        // Check if client already has verified fingerprint in DB (replaces storage lookup)
        $existing_fingerprint = Arcanov_Security_Client_Identifier::is_verified($client_id) ? $client_id : null;
        
        if ($existing_fingerprint) {
            $full_hash = $existing_fingerprint;
            $fingerprint_data = ['hash' => $existing_fingerprint];
        } else {
            $fingerprint_data = Arcanov_Security_Client_Fingerprint::generate($behavioral['fingerprint'], true);
            $full_hash = $fingerprint_data['hash'];
        }

        // 1. Set browser ID cookie — must be set BEFORE building context_key
        // httponly=false: JS needs to read arc_bid for context_key lookup in get_client_id()
        $is_https = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
                 || (isset($_SERVER['SERVER_PORT']) && $_SERVER['SERVER_PORT'] == 443)
                 || (isset($_SERVER['HTTP_X_FORWARDED_PROTO']) && $_SERVER['HTTP_X_FORWARDED_PROTO'] === 'https');

        setcookie('arc_bid', $full_hash, [
            'expires'  => time() + 86400,
            'path'     => '/',
            'secure'   => $is_https,
            'httponly' => false,
            'samesite' => 'Lax'
        ]);
        $_COOKIE['arc_bid'] = $full_hash; // Make available in current request

        // 2. Link browser cookie to full hash in transient
        $ip = Arcanov_Security_Client_Identifier::get_client_ip();
        $ua = Arcanov_Security_Client_Identifier::get_user_agent();
        $context_key = 'arc_fp_' . md5($ip . $ua . $full_hash);
        set_transient($context_key, $full_hash, 12 * HOUR_IN_SECONDS);
        
        
        // error_log("FINGERPRINT ENDPOINT - Generated hash: " . substr($full_hash, 0, 16) . "...");
        
        // Mark client as verified
        Arcanov_Security_Storage_Manager::set(
            'verified_' . $full_hash,
            true,
            86400, // 24 hours
            'verification'
        );

        // Strip fingerprint components from fingerprint_data — hash already persisted in column,
        // components are only needed to generate the hash and waste space after that
        global $wpdb;
        $current_fp_data = $wpdb->get_var($wpdb->prepare(
            "SELECT fingerprint_data FROM {$wpdb->prefix}arcanov_security_fingerprints
             WHERE fingerprint_hash = %s",
            $full_hash
        ));
        $fp_data = $current_fp_data ? json_decode($current_fp_data, true) : [];

        // Keep only runtime data, drop fingerprint components
        $lean_data = [
            'user_agent'      => $fp_data['user_agent'] ?? ($behavioral['fingerprint']['userAgent'] ?? ''),
            'browser_name'    => $fp_data['browser_name'] ?? ($behavioral['fingerprint']['browserName'] ?? null),
            'browser_version' => $fp_data['browser_version'] ?? ($behavioral['fingerprint']['browserVersion'] ?? null),
            'is_curl'         => $fp_data['is_curl'] ?? false,
            'is_bot'          => $fp_data['is_bot'] ?? false,
            'url_stats'       => $fp_data['url_stats'] ?? [],
            'last_url'        => $fp_data['last_url'] ?? '',
            'last_method'     => $fp_data['last_method'] ?? '',
            'badges'          => array_merge($fp_data['badges'] ?? [], [
                'verified' => time()
            ])
        ];

        $wpdb->update(
            $wpdb->prefix . 'arcanov_security_fingerprints',
            ['fingerprint_data' => json_encode($lean_data)],
            ['fingerprint_hash' => $full_hash],
            ['%s'],
            ['%s']
        );
        
        // error_log("FINGERPRINT ENDPOINT - Client marked as verified");
        
        // // Log successful fingerprint establishment
        // Arcanov_Security_Logger::log(
        //     'fingerprint_established',
        //     'Client fingerprint successfully established',
        //     'info',
        //     [
        //         'fingerprint_hash' => substr($full_hash, 0, 16) . '...',
        //         'components_count' => count($behavioral['fingerprint'])
        //     ],
        //     $full_hash,
        //     true // now verified
        // );

        // 1. Reset Client ID Cache
        Arcanov_Security_Storage_Manager::reset_client_id_cache();

        // 2. FIRST-TIME SESSION ASSIGNMENT — use full_hash directly (cookie set above)
        $session_id = $full_hash;
        // error_log("HANDSHAKE DEBUG - SESSION ASSIGNED for first time: " . substr($session_id, 0, 8) . "... (was null before)");

        // 3. POST-HANDSHAKE CLEANUP - delete PHP record using hash captured before JS fingerprint
        error_log("CLEANUP DEBUG - php_hash (from transient): " . ($php_client_id ? substr($php_client_id, 0, 16) . "..." : "NOT FOUND") . " | js_hash: " . substr($full_hash, 0, 16) . "...");
        $cleanup_result = false;
        if ($php_client_id && $php_client_id !== $full_hash) {
            delete_transient($pending_key);
            $cleanup_result = Arcanov_Security_Client_Fingerprint::post_handshake_cleanup($php_client_id, $full_hash);
        }
        if ($cleanup_result) {
            // error_log("HANDSHAKE DEBUG - Cleanup result: SUCCESS");
        } else {
            // error_log("HANDSHAKE DEBUG - Cleanup result: NO_CLEANUP_NEEDED");
        }

        // 4. UPDATE DATABASE with session_id for client management display
        $updated = $wpdb->update(
            $wpdb->prefix . 'arcanov_security_fingerprints',
            ['session_id' => $session_id],
            ['fingerprint_hash' => $full_hash],
            ['%s'],
            ['%s']
        );
        // if ($updated) {
        //     error_log("HANDSHAKE DEBUG - Updated fingerprint record with session_id for client management");
        // }
        
        // 5. POST-VERIFICATION FINGERPRINT BAN CHECK
        if (self::is_full_banned_fingerprint($full_hash)) {
            status_header(403);
            nocache_headers();
            // error_log("HANDSHAKE BLOCK - Client fingerprint is banned: " . substr($full_hash, 0, 16) . "...");
            die('Access Denied - Security Block');
        }

        // 4. Return response with CSRF token
        return new WP_REST_Response([
            'success'    => true,
            'message'    => 'Fingerprint established',
            'csrf_token' => $existing_token // Use existing/stable token
        ], 200);
    }
    
    /**
     * EMERGENCY FULL BLOCK - najwyÅ¼szy priorytet, wykonuje siÄ™ przed wszystkimi innymi zabezpieczeniami
     */
    public static function emergency_full_block() {
        if (self::is_full_banned_early()) {
            status_header(403);
            nocache_headers();
            die('Access Denied - Security Block');
        }
    }
    
    /**
     * Check if client is full banned - EARLY CHECK (IP only, no fingerprint side effects)
     * Called in emergency_full_block before fingerprint verification
     */
    private static function is_full_banned_early() {
        global $wpdb;
        
        $client_ip = Arcanov_Security_Client_Identifier::get_client_ip();
        
        // Check active full bans - IP only (no client_id to avoid side effects)
        $ban_check = $wpdb->get_row($wpdb->prepare("
            SELECT id, ban_scope, banned_value, block_type 
            FROM {$wpdb->prefix}arcanov_security_bans 
            WHERE block_type = 'full'
            AND (expires_at IS NULL OR expires_at > NOW())
            AND (ban_scope = 'ip' AND banned_value = %s)
            LIMIT 1
        ", $client_ip));
        
        return $ban_check !== null;
    }
    
    /**
     * Check if client fingerprint is full banned - POST-VERIFICATION CHECK
     * Call this only after fingerprint verification is complete
     * 
     * @param string $client_fingerprint Verified client fingerprint
     * @return bool True if banned, false otherwise
     */
    public static function is_full_banned_fingerprint($client_fingerprint) {
        global $wpdb;
        
        if (!$client_fingerprint) {
            return false;
        }
        
        // Check active full bans for client fingerprint
        $ban_check = $wpdb->get_row($wpdb->prepare("
            SELECT id, ban_scope, banned_value, block_type 
            FROM {$wpdb->prefix}arcanov_security_bans 
            WHERE block_type = 'full'
            AND (expires_at IS NULL OR expires_at > NOW())
            AND ban_scope = 'client' 
            AND banned_value = %s
            LIMIT 1
        ", $client_fingerprint));
        
        return $ban_check !== null;
    }
}