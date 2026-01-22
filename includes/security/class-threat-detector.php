<?php
/**
 * Threat Detector - Layer 8 (FULLY REVIEWED VERSION)
 * 
 * Scans request payloads for SQL injection, XSS, and other attacks
 * All patterns reviewed for false positives with examples
 */
class Arcanov_Security_Threat_Detector {
    
    /**
     * SQL injection patterns (REVIEWED & IMPROVED)
     */
    const SQL_PATTERNS = [
        // UNION-based injections - very specific, low false positive risk
        '/(\bUNION\s+(ALL\s+)?SELECT\b)/i',  // UNION SELECT, UNION ALL SELECT
        
        // Classic SQLi with SELECT FROM WHERE - requires all 3 keywords
        '/(\bSELECT\b[^;]{1,100}\bFROM\b[^;]{1,50}\bWHERE\b)/i',  // SELECT * FROM users WHERE id=1
        
        // INSERT/UPDATE/DELETE with specific syntax
        '/(\bINSERT\s+INTO\b[^;]{1,100}\bVALUES\s*\()/i',  // INSERT INTO table VALUES(
        '/(\bUPDATE\b[^;]{1,100}\bSET\b[^;]{1,100}=)/i',   // UPDATE table SET column=
        '/(\bDELETE\s+FROM\b[^;]{1,100}\bWHERE\b)/i',      // DELETE FROM table WHERE
        
        // Dangerous SQL commands
        '/(\bDROP\s+(TABLE|DATABASE|SCHEMA)\b)/i',  // DROP TABLE users
        '/(\b(EXEC|EXECUTE)\s+\w+)/i',              // EXEC sp_cmdshell
        
        // SQL injection comment patterns - very specific
        '/(\'\s*--[^\r\n]*)/i',           // ' --comment (space required after --)
        '/(;\s*--[^\r\n]*)/i',            // ; --comment
        
        // SQL block comments
        '/(\/\*[\s\S]*?\*\/)/i',          // /* comment */
        
        // Boolean-based SQLi - MUCH MORE SPECIFIC than before
        '/(\'\s*(OR|AND)\s+\w+\s*=\s*\w+)/i',     // ' OR 1=1, ' AND user='admin'
        '/(\s(OR|AND)\s+\d+\s*=\s*\d+)/i',        // OR 1=1, AND 2=2
        '/(\s(OR|AND)\s+\'\w+\'\s*=\s*\'\w+\')/i', // OR 'a'='a'
        
        // Hex-based injections - avoid screen resolution false positives
        '/(?<![\w\d])(0x[0-9a-f]{8,})/i',         // 0x41414141 (8+ chars, not part of other text)
        
        // Time-based SQLi
        '/(\b(SLEEP|WAITFOR|DELAY)\s*\(\s*\d+\s*\))/i',  // SLEEP(5), WAITFOR DELAY '00:00:05'
        
        // LOAD_FILE and other file operations
        '/(\bLOAD_FILE\s*\()/i',          // LOAD_FILE('/etc/passwd')
        '/(\bINTO\s+(OUTFILE|DUMPFILE)\b)/i',  // INTO OUTFILE '/tmp/file'
    ];
    
    /**
     * XSS patterns (REVIEWED & IMPROVED)
     */
    const XSS_PATTERNS = [
        // Script tags - complete tags only
        '/(<script[^>]*>[\s\S]*?<\/script>)/i',  // <script>alert(1)</script>
        
        // Dangerous HTML elements
        '/(<iframe[^>]*src\s*=)/i',       // <iframe src="malicious">
        '/(<object[^>]*data\s*=)/i',      // <object data="malicious">
        '/(<embed[^>]*src\s*=)/i',        // <embed src="malicious">
        '/(<link[^>]*href\s*=)/i',        // <link href="javascript:">
        
        // JavaScript protocols
        '/(javascript\s*:)/i',            // javascript:alert(1)
        '/(vbscript\s*:)/i',              // vbscript:msgbox(1)
        '/(livescript\s*:)/i',            // livescript:alert(1)
        '/(mocha\s*:)/i',                 // mocha:alert(1)
        '/(data\s*:[\s\S]*base64)/i',     // data:text/html;base64,PHNjcmlwdD4=
        
        // Event handlers - MUCH MORE SPECIFIC than before
        '/(<[^>]+\s+on\w+\s*=\s*["\'])/i',        // <img onerror="alert(1)"
        '/(^on\w+\s*=\s*["\'])/i',                 // onclick="alert(1)" at start
        '/(\s+on\w+\s*=\s*["\'][^"\']*["\'])/i',   // space onclick="code" (in HTML context)
        
        // Specific dangerous event handlers in context
        '/(<img[^>]*\s+onerror\s*=)/i',           // <img onerror=
        '/(<svg[^>]*\s+onload\s*=)/i',            // <svg onload=
        '/(<body[^>]*\s+onload\s*=)/i',           // <body onload=
        '/(<iframe[^>]*\s+onload\s*=)/i',         // <iframe onload=
        
        // CSS-based XSS
        '/(expression\s*\([^)]*\))/i',            // expression(alert(1))
        '/(behavior\s*:\s*url)/i',                // behavior: url(malicious.htc)
        '/(@import\s+["\']javascript:)/i',        // @import "javascript:"
        
        // HTML entity bypasses
        '/(&\#x[0-9a-f]+;)/i',            // &#x6A;&#x61;&#x76;&#x61;
        '/(&\#\d{2,4};)/i',               // &#106;&#97;&#118;&#97;
        
        // Meta refresh redirects
        '/(<meta[^>]*http-equiv\s*=\s*["\']refresh["\'][^>]*url\s*=)/i',  // <meta http-equiv="refresh" content="0;url=
    ];
    
    /**
     * Path traversal patterns (REVIEWED - these are good)
     */
    const PATH_TRAVERSAL_PATTERNS = [
        // Standard path traversal
        '/(\.\.\/){2,}/i',                // ../../ (at least 2 levels)
        '/(\.\.\\\\){2,}/i',              // ..\\..\\ (Windows)
        
        // URL encoded variants
        '/(%2e%2e%2f){2,}/i',            // %2e%2e%2f%2e%2e%2f
        '/(%2e%2e\/){2,}/i',             // %2e%2e/%2e%2e/
        '/(%252e%252e%252f){2,}/i',      // Double encoded
        
        // Mixed encoding attempts
        '/(\.%2e\/%2e\.\/)/i',           // .%2e/%2e./
        '/(%c0%ae%c0%ae\/)/i',           // UTF-8 overlong encoding
        
        // Windows-specific
        '/(\.\.\\\\[^\\\\]+\\\\)/i',     // ..\\windows\\system32\\
        
        // Null byte injection (older PHP versions)
        '/(%00|\\x00)/i',                // %00, \x00
    ];
    
    /**
     * Command injection patterns (REVIEWED & MUCH IMPROVED)
     */
    const COMMAND_INJECTION_PATTERNS = [
        // Command chaining - SPECIFIC dangerous commands only
        '/;\s*(rm|del|format|fdisk|mkfs)\s+/i',           // ; rm -rf, ; del *.*
        '/;\s*(cat|type)\s+\/etc\/(passwd|shadow)/i',     // ; cat /etc/passwd
        '/;\s*(wget|curl|fetch)\s+https?:\/\//i',         // ; wget http://evil.com
        '/;\s*(nc|netcat|telnet)\s+\d+\.\d+\.\d+\.\d+/i', // ; nc 1.2.3.4 4444
        '/;\s*(sh|bash|cmd|powershell)(\s|$)/i',          // ; sh, ; bash
        
        // Pipe to dangerous commands - SPECIFIC only
        '/\|\s*(rm|del|format|fdisk)\s+/i',               // | rm -rf
        '/\|\s*(sh|bash|cmd|powershell)\s/i',             // | sh
        '/\|\s*(nc|netcat)\s+\d+\.\d+\.\d+\.\d+/i',      // | nc 1.2.3.4 4444
        
        // Command substitution
        '/(`[^`]*rm[^`]*`)/i',            // `rm -rf /`
        '/(`[^`]*wget[^`]*`)/i',          // `wget http://evil.com`
        '/(\$\([^)]*rm[^)]*\))/i',        // $(rm -rf /)
        '/(\$\([^)]*wget[^)]*\))/i',      // $(wget http://evil.com)
        
        // Redirection attacks
        '/>\s*\/etc\/(passwd|shadow|hosts)/i',            // > /etc/passwd
        '/>\s*\/dev\/(null|zero|random)/i',               // > /dev/null
        
        // Process control
        '/\&\&\s*(rm|del|format)\s+/i',   // && rm -rf
        '/\|\|\s*(rm|del|format)\s+/i',   // || rm -rf
        
        // File system attacks - SPECIFIC paths only
        '/\/etc\/(passwd|shadow|hosts|crontab)/i',        // /etc/passwd, /etc/shadow
        '/\/proc\/self\/(environ|cmdline)/i',             // /proc/self/environ
        '/\\\\windows\\\\system32\\\\/i',                // \\windows\\system32\\
        '/c:\\\\windows\\\\system32\\\\/i',              // c:\\windows\\system32\\
    ];
    
    /**
     * Additional patterns for specific attack vectors
     */
    const LDAP_INJECTION_PATTERNS = [
        '/(\(\|\(\w+=\*\)\))/i',          // (|(uid=*)) - LDAP injection
        '/(\(\&\(\w+=\w+\)\(\w+=\w+\)\))/i', // (&(uid=admin)(pwd=*))
    ];
    
    const XPATH_INJECTION_PATTERNS = [
        '/(\/\*\[contains\()/i',          // /*[contains() - XPath injection
        '/(\[position\(\)=1\])/i',        // [position()=1]
        '/(\]\s*\|\s*\/\*\[)/i',          // ] | /*[
    ];
    
    const XXE_PATTERNS = [
        '/<!ENTITY\s+\w+\s+SYSTEM/i',     // <!ENTITY xxe SYSTEM "file:///etc/passwd">
        '/<!ENTITY\s+\w+\s+PUBLIC/i',     // <!ENTITY xxe PUBLIC "id" "file:///etc/passwd">
        '/<!DOCTYPE\s+\w+\s+\[/i',        // <!DOCTYPE root [<!ENTITY...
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
     * EXPANDED whitelist for known good patterns
     * 
     * @param string $key Parameter key
     * @param string $value Parameter value
     * @return bool True if whitelisted (safe)
     */
    private static function is_whitelisted_value($key, $value) {
        // Security tokens - EXPANDED list
        if (preg_match('/^(csrf_|_csrf|nonce|_nonce|token|_token|session_|security_|auth_|_auth)/i', $key)) {
            return true;
        }
        
        // WordPress specific parameters - EXPANDED
        if (preg_match('/^(action|page|post_type|taxonomy|meta_key|orderby|order|paged)/i', $key)) {
            return true;
        }
        
        // URL and navigation parameters - EXPANDED
        if (preg_match('/^(url|referrer|redirect|return_to|callback|next|prev|source)/i', $key)) {
            return true;
        }
        
        // Hash-like values (likely tokens/IDs)
        if (preg_match('/^[a-f0-9]{32,}$/i', $value)) {
            return true; // MD5, SHA1, SHA256 hashes
        }
        
        // Base64 encoded data (likely legitimate)
        if (preg_match('/^[A-Za-z0-9+\/=]+$/', $value) && strlen($value) > 20 && strlen($value) % 4 == 0) {
            return true; // Properly formatted base64
        }
        
        // Screen resolution patterns
        if (preg_match('/^(screen|availScreen|resolution)$/i', $key) && 
            preg_match('/^\d+x\d+(?:x\d+)?$/', $value)) {
            return true; // 1920x1080, 1920x1080x24
        }
        
        // User Agent patterns
        if (preg_match('/user.?agent/i', $key) && 
            preg_match('/Mozilla\/[\d\.]+ \([^)]+\)/i', $value)) {
            return true; // Mozilla/5.0 (Windows NT 10.0; Win64; x64)
        }
        
        // Canvas fingerprint (base64 image data)
        if (preg_match('/(canvas|fingerprint)/i', $key) && 
            preg_match('/^data:image\/(png|jpeg);base64,/', $value)) {
            return true; // data:image/png;base64,iVBORw0KGgoAAAA...
        }
        
        // Common font names
        if (preg_match('/(fonts?|typeface)/i', $key) && 
            preg_match('/^[a-zA-Z0-9\s,\-\'\"\.]+$/', $value)) {
            return true; // Arial, Helvetica, "Times New Roman"
        }
        
        // Timezone names
        if (preg_match('/(timezone|tz)/i', $key) && 
            preg_match('/^[A-Za-z_]+\/[A-Za-z_]+$/', $value)) {
            return true; // Europe/Warsaw, America/New_York
        }
        
        // Color values
        if (preg_match('/(color|colour)/i', $key) && 
            preg_match('/^(#[0-9a-f]{3,8}|rgb\(|rgba\(|[a-z]+)$/i', $value)) {
            return true; // #ff0000, rgb(255,0,0), red
        }
        
        // Numeric IDs
        if (preg_match('/(id|uid|gid|pid)$/i', $key) && 
            preg_match('/^\d+$/', $value)) {
            return true; // 12345
        }
        
        // Email addresses
        if (preg_match('/email/i', $key) && 
            filter_var($value, FILTER_VALIDATE_EMAIL)) {
            return true; // user@example.com
        }
        
        // URLs (for redirect parameters etc)
        if (preg_match('/(url|link|href)/i', $key) && 
            (filter_var($value, FILTER_VALIDATE_URL) || preg_match('/^\/[^\/]/', $value))) {
            return true; // https://example.com or /admin/page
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
        
        // Skip empty values
        if (trim($value) === '') {
            return false;
        }
        
        // Check if value is whitelisted (known good)
        if (self::is_whitelisted_value($key, $value)) {
            return false; // Skip threat scanning for whitelisted values
        }
        
        // SQL Injection
        foreach (self::SQL_PATTERNS as $pattern) {
            if (preg_match($pattern, $value, $matches)) {
                // error_log("SQL Injection detected - Pattern: $pattern, Value: $value, Match: " . $matches[0]);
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
                // error_log("XSS detected - Pattern: $pattern, Value: $value, Match: " . $matches[0]);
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
                // error_log("Path Traversal detected - Pattern: $pattern, Value: $value, Match: " . $matches[0]);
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
                // error_log("Command Injection detected - Pattern: $pattern, Value: $value, Match: " . $matches[0]);
                return [
                    'type' => 'command_injection',
                    'pattern' => $pattern,
                    'match' => $matches[0]
                ];
            }
        }
        
        // LDAP Injection
        foreach (self::LDAP_INJECTION_PATTERNS as $pattern) {
            if (preg_match($pattern, $value, $matches)) {
                // error_log("LDAP Injection detected - Pattern: $pattern, Value: $value, Match: " . $matches[0]);
                return [
                    'type' => 'ldap_injection',
                    'pattern' => $pattern,
                    'match' => $matches[0]
                ];
            }
        }
        
        // XPath Injection
        foreach (self::XPATH_INJECTION_PATTERNS as $pattern) {
            if (preg_match($pattern, $value, $matches)) {
                // error_log("XPath Injection detected - Pattern: $pattern, Value: $value, Match: " . $matches[0]);
                return [
                    'type' => 'xpath_injection',
                    'pattern' => $pattern,
                    'match' => $matches[0]
                ];
            }
        }
        
        // XXE Injection
        foreach (self::XXE_PATTERNS as $pattern) {
            if (preg_match($pattern, $value, $matches)) {
                // error_log("XXE Injection detected - Pattern: $pattern, Value: $value, Match: " . $matches[0]);
                return [
                    'type' => 'xxe_injection',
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
     * @param string $param_key Parameter name
     * @param mixed $param_value Payload value
     */
    private static function save_threat_details($log_id, $request, $threat, $param_key, $param_value) {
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
                'full_payload' => is_string($param_value) ? $param_value : var_export($param_value, true),
                'matched_patterns' => json_encode($matched_patterns),
                'parameter_name' => $param_key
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