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
        // '/(0x[0-9a-f]+)/i'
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
        // '/(;.*\w+)/i',
        '/(\|.*\w+)/i',
        '/(`.*`)/i',
        '/(\$\(.*\))/i'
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
                
                Arcanov_Security_Logger::log(
                    'threat_detected',
                    "Threat detected: {$threat['type']}",
                    'critical',
                    [
                        'threat_type' => $threat['type'],
                        'parameter' => $key,
                        'value' => is_string($value) ? substr($value, 0, 100) : var_export($value, true),
                        'pattern' => $threat['pattern']
                    ]
                );
                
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
        
        // SQL Injection
        foreach (self::SQL_PATTERNS as $pattern) {
            if (preg_match($pattern, $value, $matches)) {

                error_log('SQL Injection pattern: ' . $pattern);
                error_log('SQL Injection value: ' . $value);
                error_log('SQL Injection pattern matched: ' . $matches[0]);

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

                error_log('command Injection pattern: ' . $pattern);
                error_log('command Injection value: ' . $value);
                error_log('command Injection pattern matched: ' . $matches[0]);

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