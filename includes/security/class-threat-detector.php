<?php
/**
 * Threat Detector - Layer 8
 * 
 * Scans request payloads for SQL injection, XSS, and other attacks
 */
class Arcanov_Security_Threat_Detector {
    
    /**
     * SQL injection patterns
     */
    const SQL_PATTERNS = [
        '/(\bUNION\b.*\bSELECT\b)/i',
        '/(\bSELECT\b.*\bFROM\b.*\bWHERE\b)/i',
        '/(\bINSERT\b.*\bINTO\b.*\bVALUES\b)/i',
        '/(\bUPDATE\b.*\bSET\b)/i',
        '/(\bDELETE\b.*\bFROM\b)/i',
        '/(\bDROP\b.*\bTABLE\b)/i',
        '/(\bEXEC\b|\bEXECUTE\b)/i',
        '/(\'.*--)/i',
        '/(\/\*.*\*\/)/i',
        '/(\bOR\b.*=.*)/i',
        '/(\bAND\b.*=.*)/i',
        // More specific hex pattern - avoid screen resolution false positives
        '/(?<![\dx])(0x[0-9a-f]{2,})/i' // Negative lookbehind to avoid "x0x..." patterns
    ];
    
    /**
     * XSS patterns
     */
    const XSS_PATTERNS = [
        '/(<script[^>]*>.*<\/script>)/i',
        '/(<iframe[^>]*>)/i',
        '/(<object[^>]*>)/i',
        '/(<embed[^>]*>)/i',
        '/(javascript:)/i',
        '/(on\w+\s*=)/i', // onclick=, onload=, etc.
        '/(<img[^>]*onerror)/i',
        '/(<svg[^>]*onload)/i'
    ];
    
    /**
     * Path traversal patterns
     */
    const PATH_TRAVERSAL_PATTERNS = [
        '/(\.\.\/)/i',
        '/(\.\.\\\\)/i',
        '/(%2e%2e%2f)/i',
        '/(%2e%2e\/)/i',
        '/(%252e%252e%252f)/i'
    ];
    
    /**
     * Command injection patterns
     */
    const COMMAND_INJECTION_PATTERNS = [
        // More specific patterns to avoid User Agent false positives
        '/(?:^|[;&|])\s*[\w\/]+\s*;/i', // Commands starting with ; or at beginning
        '/\|[\s]*(?:rm|ls|cat|wget|curl|nc|sh|bash|cmd|powershell)/i', // Pipe to dangerous commands
        '/(`[^`]*`)/i', // Backticks
        '/(\$\([^)]*\))/i', // Command substitution
        '/;\s*(?:rm|ls|cat|wget|curl|nc|sh|bash|cmd|powershell|echo|mkdir|rmdir)/i' // Semicolon followed by shell commands
    ];
    
    /**
     * Scan request for threats
     * 
     * @param WP_REST_Request $request Request object
     * @return WP_Error|true WP_Error if threat detected, true if clean
     */
    public static function scan($request) {
        // Get all parameters
        $params = array_merge(
            $request->get_query_params(),
            $request->get_body_params(),
            $request->get_json_params() ?? []
        );
        
        // Scan each parameter
        foreach ($params as $key => $value) {
            $threat = self::scan_value($key, $value);
            
            if ($threat) {
                // Threat detected - permanent ban
                Arcanov_Security_IP_Blocker::add_strike($threat['type']);
                
                // Log the threat in main log table
                $log_id = Arcanov_Security_Logger::log(
                    'threat_detected',
                    "Threat detected: {$threat['type']}",
                    'critical',
                    [
                        'threat_type' => $threat['type'],
                        'parameter' => $key,
                        'value' => is_string($value) ? substr($value, 0, 500) : var_export($value, true), // Extended to 500 chars
                        'pattern' => $threat['pattern']
                    ]
                );
                
                // Save detailed threat information to threat_details table
                if ($log_id) {
                    self::save_threat_details($log_id, $request, $threat, $key, $value);
                }
                
                return new WP_Error(
                    'threat_detected',
                    'Malicious content detected',
                    [
                        'status' => 403,
                        'threat_type' => $threat['type']
                    ]
                );
            }
        }
        
        return true;
    }
    
    /**
     * Check if value is in known good patterns (whitelist)
     * 
     * @param string $key Parameter key
     * @param string $value Parameter value
     * @return bool True if whitelisted (safe)
     */
    private static function is_whitelisted_value($key, $value) {
        // Screen resolution patterns
        if (preg_match('/^(screen|availScreen)$/i', $key) && 
            preg_match('/^\d+x\d+(?:x\d+)?$/', $value)) {
            return true;
        }
        
        // User Agent patterns
        if (preg_match('/user.?agent/i', $key) && 
            preg_match('/Mozilla\/[\d\.]+ \([^)]+\)/i', $value)) {
            return true;
        }
        
        // Canvas fingerprint (base64 data)
        if ($key === 'canvas' && 
            preg_match('/^data:image\/png;base64,/', $value)) {
            return true;
        }
        
        // Common font names
        if ($key === 'fonts' && 
            preg_match('/^[a-zA-Z0-9\s,\-\']+$/', $value)) {
            return true;
        }
        
        // Timezone names
        if ($key === 'timezone' && 
            preg_match('/^[A-Za-z_]+\/[A-Za-z_]+$/', $value)) {
            return true;
        }
        
        return false;
    }
    
    /**
     * Scan a single value for threats
     * 
     * @param string $key Parameter name
     * @param mixed $value Parameter value
     * @return array|false Threat info or false if clean
     */
    private static function scan_value($key, $value) {
        // Skip non-string values
        if (!is_string($value)) {
            if (is_array($value)) {
                // Recursively scan array
                foreach ($value as $sub_key => $sub_value) {
                    $threat = self::scan_value($sub_key, $sub_value);
                    if ($threat) {
                        return $threat;
                    }
                }
            }
            return false;
        }
        
        // Check if value is whitelisted (known good)
        if (self::is_whitelisted_value($key, $value)) {
            return false; // Skip threat scanning for whitelisted values
        }
        
        // SQL Injection
        foreach (self::SQL_PATTERNS as $pattern) {
            if (preg_match($pattern, $value, $matches)) {
                error_log("SQL Injection pattern: $pattern");
                error_log("SQL Injection value: $value");
                error_log("SQL Injection pattern matched: " . $matches[0]);
                return [
                    'type' => 'sql_injection',
                    'pattern' => $pattern,
                    'match' => $matches[0]
                ];
            }
        }
        
        // XSS
        foreach (self::XSS_PATTERNS as $pattern) {
            if (preg_match($pattern, $value, $matches)) {
                error_log("XSS pattern: $pattern");
                error_log("XSS value: $value");
                error_log("XSS pattern matched: " . $matches[0]);
                return [
                    'type' => 'xss_attempt',
                    'pattern' => $pattern,
                    'match' => $matches[0]
                ];
            }
        }
        
        // Path Traversal
        foreach (self::PATH_TRAVERSAL_PATTERNS as $pattern) {
            if (preg_match($pattern, $value, $matches)) {
                error_log("Path Traversal pattern: $pattern");
                error_log("Path Traversal value: $value");
                error_log("Path Traversal pattern matched: " . $matches[0]);
                return [
                    'type' => 'path_traversal',
                    'pattern' => $pattern,
                    'match' => $matches[0]
                ];
            }
        }
        
        // Command Injection
        foreach (self::COMMAND_INJECTION_PATTERNS as $pattern) {
            if (preg_match($pattern, $value, $matches)) {
                error_log("command Injection pattern: $pattern");
                error_log("command Injection value: $value");
                error_log("command Injection pattern matched: " . $matches[0]);
                return [
                    'type' => 'command_injection',
                    'pattern' => $pattern,
                    'match' => $matches[0]
                ];
            }
        }
        
        return false;
    }
    
    /**
     * Save detailed threat information to threat_details table
     * 
     * @param int $log_id Log entry ID
     * @param WP_REST_Request $request Request object
     * @param array $threat Threat information
     * @param string $parameter_name Parameter name
     * @param mixed $payload Payload value
     */
    private static function save_threat_details($log_id, $request, $threat, $parameter_name, $payload) {
        global $wpdb;
        
        // Get request headers
        $headers = [];
        foreach ($_SERVER as $key => $value) {
            if (strpos($key, 'HTTP_') === 0) {
                $header_name = str_replace('_', '-', substr($key, 5));
                $headers[$header_name] = $value;
            }
        }
        
        // Add non-HTTP headers that are useful
        $additional_headers = ['REQUEST_METHOD', 'REQUEST_URI', 'QUERY_STRING', 'CONTENT_TYPE', 'CONTENT_LENGTH'];
        foreach ($additional_headers as $header) {
            if (isset($_SERVER[$header])) {
                $headers[$header] = $_SERVER[$header];
            }
        }
        
        // Prepare matched patterns data
        $matched_patterns = [
            'pattern' => $threat['pattern'],
            'matched_text' => $threat['match'],
            'threat_type' => $threat['type']
        ];
        
        // Insert into threat_details table
        $wpdb->insert(
            $wpdb->prefix . 'arcanov_security_threat_details',
            [
                'log_id' => $log_id,
                'request_method' => $request->get_method(),
                'request_headers' => json_encode($headers),
                'full_payload' => is_string($payload) ? $payload : var_export($payload, true),
                'matched_patterns' => json_encode($matched_patterns),
                'parameter_name' => $parameter_name
            ],
            ['%d', '%s', '%s', '%s', '%s', '%s']
        );
    }
    
    /**
     * Get threat statistics
     * 
     * @param int $days Number of days to analyze
     * @return array Statistics
     */
    public static function get_threat_stats($days = 7) {
        global $wpdb;
        
        $stats = $wpdb->get_results($wpdb->prepare(
            "SELECT 
                JSON_UNQUOTE(JSON_EXTRACT(event_data, '$.threat_type')) as threat_type,
                COUNT(*) as count
             FROM {$wpdb->prefix}arcanov_security_log
             WHERE event_type = 'threat_detected'
             AND created_at > DATE_SUB(NOW(), INTERVAL %d DAY)
             GROUP BY threat_type
             ORDER BY count DESC",
            $days
        ));
        
        return $stats;
    }
}