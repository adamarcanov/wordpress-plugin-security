<?php
/**
 * Honeypot Validator - Layer 4
 * 
 * Validates dynamic honeypot fields
 * Bots typically fill all fields including hidden ones
 */
class Arcanov_Security_Honeypot_Validator {
    
    /**
     * Validate honeypot fields in request
     * 
     * @param WP_REST_Request $request Request object
     * @return WP_Error|true WP_Error if failed, true if passed
     */
    public static function validate($request) {
        $params = $request->get_json_params();
        
        if (!$params) {
            $params = $request->get_body_params();
        }
        
        // Get honeypot data from request
        $honeypot_fields = $params['honeypot_fields'] ?? [];
        
        if (empty($honeypot_fields) || !is_array($honeypot_fields)) {
            // No honeypot data sent - suspicious but not definitive
            // Let it pass but log
            Arcanov_Security_Logger::log(
                'honeypot_missing',
                'No honeypot data in request',
                'low',
                ['route' => $request->get_route()]
            );
            return true;
        }
        
        // Check each honeypot field
        foreach ($honeypot_fields as $field_name => $field_value) {
            // Honeypot fields should be EMPTY
            if (!empty($field_value)) {
                // Bot detected - filled honeypot field
                Arcanov_Security_IP_Blocker::add_strike('honeypot_filled');
                
                Arcanov_Security_Logger::log(
                    'honeypot_filled',
                    'Bot detected - honeypot field filled',
                    'critical',
                    [
                        'field_name' => $field_name,
                        'field_value' => substr($field_value, 0, 50) // Log first 50 chars
                    ]
                );
                
                return new WP_Error(
                    'bot_detected',
                    'Request validation failed',
                    ['status' => 403]
                );
            }
        }
        
        return true;
    }
    
    /**
     * Generate honeypot field names for session
     * 
     * @return array Field names
     */
    public static function generate_field_names() {
        if (!session_id()) {
            session_start();
        }
        
        // Generate random field names
        $fields = [
            'text' => 'field_' . bin2hex(random_bytes(4)),
            'email' => 'email_' . bin2hex(random_bytes(4)),
            'url' => 'website_' . bin2hex(random_bytes(4))
        ];
        
        // Store in session
        $_SESSION['arcanov_honeypot_fields'] = $fields;
        
        return $fields;
    }
    
    /**
     * Get honeypot field names from session
     * 
     * @return array|null Field names or null
     */
    public static function get_field_names() {
        if (!session_id()) {
            session_start();
        }
        
        return $_SESSION['arcanov_honeypot_fields'] ?? null;
    }
    
    /**
     * Validate that honeypot fields match session
     * 
     * @param array $submitted_fields Submitted field names
     * @return bool True if valid
     */
    public static function validate_field_names($submitted_fields) {
        $session_fields = self::get_field_names();
        
        if (!$session_fields) {
            return false;
        }
        
        // Check if all session fields are present
        foreach ($session_fields as $field_name) {
            if (!array_key_exists($field_name, $submitted_fields)) {
                return false;
            }
        }
        
        return true;
    }
}