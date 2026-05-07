<?php
/**
 * Settings View
 */

/**
 * Helper function to get human-readable field descriptions
 */
function get_field_description($field_key) {
    $descriptions = [
        'enabled' => 'Master Security Switch',
        'ip_blocker_enabled' => 'IP Blocker',
        'rate_limit_enabled' => 'Rate Limiting',
        'rate_limit_grace_period' => 'Rate Limit Grace Period',
        'rate_limit_max' => 'Max Requests Per Window',
        'rate_limit_window' => 'Rate Limit Window (seconds)',
        'csrf_enabled' => 'CSRF Protection',
        'csrf_max_age' => 'CSRF Token Max Age',
        'csrf_one_time_use' => 'CSRF One-Time Use',
        'honeypot_enabled' => 'Honeypot Detection',
        'timing_enabled' => 'Timing Analysis',
        'timing_min' => 'Minimum Form Time (seconds)',
        'behavioral_enabled' => 'Behavioral Analysis',
        'behavioral_min_interactions' => 'Min Required Interactions',
        'behavioral_min_timespan' => 'Min Interaction Timespan (ms)',
        'recaptcha_enabled' => 'reCAPTCHA',
        'recaptcha_site_key' => 'reCAPTCHA Site Key',
        'recaptcha_secret_key' => 'reCAPTCHA Secret Key',
        'recaptcha_threshold' => 'reCAPTCHA Score Threshold',
        'threat_detection_enabled' => 'Threat Detection',
        'log_retention_days' => 'Log Retention Days'
    ];
    
    return $descriptions[$field_key] ?? ucwords(str_replace('_', ' ', $field_key));
}

/**
 * Helper function to format values for display
 */
function format_value_for_display($value) {
    // Handle boolean values (including string representations)
    if (is_bool($value)) {
        return $value ? 'Enabled' : 'Disabled';
    }
    
    // Handle string boolean representations from database
    if ($value === '1' || $value === 1) {
        return 'Enabled';
    }
    if ($value === '0' || $value === 0 || $value === '' || $value === null) {
        return 'Disabled';
    }
    
    if (is_numeric($value)) {
        return (string)$value;
    }
    
    return (string)$value;
}

// Handle form submission
if (isset($_POST['arcanov_security_save_settings']) && check_admin_referer('arcanov_security_settings')) {
    $settings = [];
    
    // Get all settings from POST with Settings Manager defaults as fallback
    $defaults = Arcanov_Security_Settings_Manager::DEFAULTS;
    
    $settings['enabled'] = isset($_POST['enabled']);
    $settings['ip_blocker_enabled'] = isset($_POST['ip_blocker_enabled']);
    $settings['rate_limit_enabled'] = isset($_POST['rate_limit_enabled']);
    $settings['rate_limit_grace_period'] = absint($_POST['rate_limit_grace_period'] ?? $defaults['rate_limit_grace_period']);
    $settings['rate_limit_max'] = absint($_POST['rate_limit_max'] ?? $defaults['rate_limit_max']);
    $settings['rate_limit_window'] = absint($_POST['rate_limit_window'] ?? $defaults['rate_limit_window']);
    $settings['csrf_enabled'] = isset($_POST['csrf_enabled']);
    $settings['csrf_max_age'] = absint($_POST['csrf_max_age'] ?? $defaults['csrf_max_age']);
    $settings['csrf_one_time_use'] = isset($_POST['csrf_one_time_use']);
    $settings['honeypot_enabled'] = isset($_POST['honeypot_enabled']);
    $settings['timing_enabled'] = isset($_POST['timing_enabled']);
    $settings['timing_min'] = absint($_POST['timing_min'] ?? $defaults['timing_min']);
    // behavioral_enabled intentionally excluded — module not ready, locked to disabled
    // $settings['behavioral_enabled'] = isset($_POST['behavioral_enabled']);
    // $settings['behavioral_min_interactions'] = absint($_POST['behavioral_min_interactions'] ?? $defaults['behavioral_min_interactions']);
    // $settings['behavioral_min_timespan'] = absint($_POST['behavioral_min_timespan'] ?? $defaults['behavioral_min_timespan']);
    $settings['recaptcha_enabled'] = isset($_POST['recaptcha_enabled']);
    $settings['recaptcha_site_key'] = sanitize_text_field($_POST['recaptcha_site_key'] ?? $defaults['recaptcha_site_key']);
    $settings['recaptcha_secret_key'] = sanitize_text_field($_POST['recaptcha_secret_key'] ?? $defaults['recaptcha_secret_key']);
    $settings['recaptcha_threshold'] = floatval($_POST['recaptcha_threshold'] ?? $defaults['recaptcha_threshold']);
    // threat_detection_enabled intentionally excluded — module not ready, locked to disabled
    // $settings['threat_detection_enabled'] = isset($_POST['threat_detection_enabled']);
    $settings['log_retention_days'] = absint($_POST['log_retention_days'] ?? $defaults['log_retention_days']);

    // Sanitize and save
    $sanitized = Arcanov_Security_Settings_Manager::sanitize($settings);
    
    // Get current settings for comparison BEFORE saving
    $current_settings = Arcanov_Security_Settings_Manager::get_all();
    
    // Save settings and get statistics
    $save_result = Arcanov_Security_Settings_Manager::update_multiple($sanitized);
    
    // Always successful now, but with statistics
    $attempted = $save_result['attempted'];
    $changed = $save_result['changed'];
    $changed_keys = $save_result['changed_keys'];
    
    // Only log admin action if something actually changed
    if ($changed > 0) {
        // Build changed fields for logging with detailed information
        $changed_fields = [];
        $detailed_changes = [];
        
        foreach ($changed_keys as $key) {
            $old_value = $current_settings[$key] ?? null;
            $new_value = $sanitized[$key];
            
            $changed_fields[$key] = [
                'old' => $old_value,
                'new' => $new_value
            ];
            
            // Create human-readable descriptions
            $field_description = get_field_description($key);
            $old_status = format_value_for_display($old_value);
            $new_status = format_value_for_display($new_value);
            
            $detailed_changes[] = [
                'field' => $field_description,
                'from' => $old_status,
                'to' => $new_status
            ];
        }
        
        // Log the admin action
        try {
            Arcanov_Security_Logger::log(
                'admin_settings_changed',
                'Security settings updated by admin',
                'info',
                [
                    'admin_user_id' => get_current_user_id(),
                    'admin_username' => wp_get_current_user()->user_login,
                    'admin_display_name' => wp_get_current_user()->display_name,
                    'changed_fields' => $changed_fields,
                    'detailed_changes' => $detailed_changes,
                    'fields_count' => $changed
                ]
            );
            error_log("Arcanov Security: Successfully logged $changed setting changes");
        } catch (Exception $e) {
            error_log('Arcanov Security: Failed to log settings change: ' . $e->getMessage());
        }
        
        // Show success message with change count  
        echo '<div class="notice notice-success is-dismissible"><p>Settings saved successfully! Updated ' . $changed . ' of ' . $attempted . ' settings.</p></div>';
    } else {
        // No changes made
        echo '<div class="notice notice-info is-dismissible"><p>Settings verified - no changes needed (all values already correct).</p></div>';
    }
}

// Get current settings (AFTER any form processing)
$settings = Arcanov_Security_Settings_Manager::get_all();

?>

<div class="wrap arcanov-security-admin">
    <h1>
        <span class="dashicons dashicons-admin-settings"></span>
        Security Settings
    </h1>
    
    <form method="post">
        <?php wp_nonce_field('arcanov_security_settings'); ?>
        
        <!-- Master Switch -->
        <div class="arcanov-panel" style="margin-top: 20px;">
            <div class="panel-header">
                <h2>Master Control</h2>
            </div>
            <div class="panel-body">
                <div class="panel-content">
                    <table class="form-table">
                        <tr>
                            <th scope="row">
                                <label for="enabled">Enable Security Plugin</label>
                            </th>
                            <td>
                                <label class="toggle-switch">
                                    <input type="checkbox" name="enabled" id="enabled" value="1" 
                                        <?php checked($settings['enabled']); ?>>
                                    <span class="toggle-slider"></span>
                                </label>
                                <p class="description">
                                    Master switch to enable/disable all security features.
                                </p>
                            </td>
                        </tr>
                    </table>
                </div>
            </div>
        </div>
        
        <!-- Security Layers -->
        <div class="arcanov-panel" style="margin-top: 20px;">
            <div class="panel-header">
                <h2>Security Layers</h2>
            </div>
            <div class="panel-body">
                <div class="panel-content">
                    <table class="form-table">
                        
                        <!-- Layer 1: IP Blocker -->
                        <tr>
                            <th scope="row">
                                <label for="ip_blocker_enabled">IP Blocker</label>
                            </th>
                            <td>
                                <label class="toggle-switch">
                                    <input type="checkbox" name="ip_blocker_enabled" id="ip_blocker_enabled" value="1" 
                                        <?php checked($settings['ip_blocker_enabled']); ?>>
                                    <span class="toggle-slider"></span>
                                </label>
                                <p class="description">
                                    Block banned IPs with escalating ban ladder (Strikes 1-6).
                                </p>
                            </td>
                        </tr>
                        
                        <!-- Layer 2: Rate Limiting -->
                        <tr>
                            <th scope="row">
                                <label for="rate_limit_enabled">Rate Limiting</label>
                            </th>
                            <td>
                                <label class="toggle-switch">
                                    <input type="checkbox" name="rate_limit_enabled" id="rate_limit_enabled" value="1" 
                                        <?php checked($settings['rate_limit_enabled']); ?>>
                                    <span class="toggle-slider"></span>
                                </label>
                                
                                <div style="margin-top: 15px;">
                                    <label style="display: block; margin-bottom: 10px;">
                                        Initial grace period: 
                                        <input type="number" name="rate_limit_grace_period" 
                                            value="<?php echo esc_attr($settings['rate_limit_grace_period']); ?>" 
                                            min="10" max="10000" style="width: 100px;">
                                        requests
                                        <span class="description" style="margin-left: 10px;">(new clients can make this many requests before normal rate limiting applies)</span>
                                    </label>
                                    
                                    <label>
                                        Max requests: 
                                        <input type="number" name="rate_limit_max" value="<?php echo esc_attr($settings['rate_limit_max']); ?>" 
                                            min="1" max="1000" style="width: 80px;">
                                    </label>
                                    <span style="margin: 0 10px;">per</span>
                                    <label>
                                        <input type="number" name="rate_limit_window" value="<?php echo esc_attr($settings['rate_limit_window']); ?>" 
                                            min="10" max="3600" style="width: 80px;">
                                        seconds
                                    </label>
                                </div>
                                
                                <p class="description">
                                    Limit request frequency per client (prevents spam).
                                </p>
                            </td>
                        </tr>
                        
                        <!-- Layer 3: CSRF -->
                        <tr>
                            <th scope="row">
                                <label for="csrf_enabled">CSRF Protection</label>
                            </th>
                            <td>
                                <label class="toggle-switch">
                                    <input type="checkbox" name="csrf_enabled" id="csrf_enabled" value="1" 
                                        <?php checked($settings['csrf_enabled']); ?>>
                                    <span class="toggle-slider"></span>
                                </label>
                                
                                <div style="margin-top: 15px;">
                                    <label>
                                        Challenge max age:
                                        <input type="number" name="csrf_max_age" value="<?php echo esc_attr($settings['csrf_max_age']); ?>"
                                            min="60" max="7200" style="width: 100px;">
                                        seconds
                                    </label>
                                </div>

                                <div style="margin-top: 15px;">
                                    <label>
                                        <input type="checkbox" name="csrf_one_time_use" value="1"
                                            <?php checked($settings['csrf_one_time_use']); ?>>
                                        One-time use (token cleared after first use - maximum security)
                                    </label>
                                    <p class="description" style="margin-left: 25px;">
                                        Recommended for payment/booking forms. May cause issues with concurrent requests (auto-save, heartbeat).
                                    </p>
                                </div>

                                <p class="description">
                                    Challenge-response system requiring JavaScript execution (blocks simple curl bots).
                                </p>
                            </td>
                        </tr>
                        
                        <!-- Layer 4: Honeypot -->
                        <tr>
                            <th scope="row">
                                <label for="honeypot_enabled">Honeypot</label>
                            </th>
                            <td>
                                <label class="toggle-switch">
                                    <input type="checkbox" name="honeypot_enabled" id="honeypot_enabled" value="1" 
                                        <?php checked($settings['honeypot_enabled']); ?>>
                                    <span class="toggle-slider"></span>
                                </label>
                                <p class="description">
                                    Dynamic hidden fields with random names (bots typically fill all fields).
                                </p>
                            </td>
                        </tr>
                        
                        <!-- Layer 5: Timing -->
                        <tr>
                            <th scope="row">
                                <label for="timing_enabled">Timing Analysis</label>
                            </th>
                            <td>
                                <label class="toggle-switch">
                                    <input type="checkbox" name="timing_enabled" id="timing_enabled" value="1" 
                                        <?php checked($settings['timing_enabled']); ?>>
                                    <span class="toggle-slider"></span>
                                </label>
                                
                                <div style="margin-top: 15px;">
                                    <label>
                                        Min time: 
                                        <input type="number" name="timing_min" value="<?php echo esc_attr($settings['timing_min']); ?>" 
                                            min="1" max="10" style="width: 80px;">
                                        seconds
                                    </label>
                                </div>
                                
                                <p class="description">
                                    Detect bots that submit forms too quickly.
                                </p>
                            </td>
                        </tr>
                        
                        <!-- Layer 6: Behavioral -->
                        <!-- Layer 6: Behavioral Analysis — disabled, module not ready -->
                        <?php /* 
                        <tr>
                            <th scope="row">
                                <label for="behavioral_enabled">Behavioral Analysis</label>
                            </th>
                            <td>
                                <label class="toggle-switch">
                                    <input type="checkbox" name="behavioral_enabled" id="behavioral_enabled" value="1" 
                                        <?php checked($settings['behavioral_enabled']); ?>>
                                    <span class="toggle-slider"></span>
                                </label>
                                
                                <div style="margin-top: 15px;">
                                    <label>
                                        Min interactions: 
                                        <input type="number" name="behavioral_min_interactions" 
                                            value="<?php echo esc_attr($settings['behavioral_min_interactions']); ?>" 
                                            min="1" max="50" style="width: 80px;">
                                    </label>
                                    <br>
                                    <label style="margin-top: 10px; display: inline-block;">
                                        Min timespan: 
                                        <input type="number" name="behavioral_min_timespan" 
                                            value="<?php echo esc_attr($settings['behavioral_min_timespan']); ?>" 
                                            min="100" max="10000" style="width: 100px;">
                                        ms
                                    </label>
                                </div>
                                
                                <p class="description">
                                    Track mouse/touch/keyboard events (headless browsers have none).
                                </p>
                            </td>
                        </tr>
                        */ ?>
                        
                        <!-- Layer 7: reCAPTCHA -->
                        <tr>
                            <th scope="row">
                                <label for="recaptcha_enabled">reCAPTCHA v3</label>
                            </th>
                            <td>
                                <label class="toggle-switch">
                                    <input type="checkbox" name="recaptcha_enabled" id="recaptcha_enabled" value="1" 
                                        <?php checked($settings['recaptcha_enabled']); ?>>
                                    <span class="toggle-slider"></span>
                                </label>
                                
                                <div style="margin-top: 15px;">
                                    <label style="display: block; margin-bottom: 10px;">
                                        Site Key:
                                        <input type="text" name="recaptcha_site_key" 
                                            value="<?php echo esc_attr($settings['recaptcha_site_key']); ?>" 
                                            class="regular-text" placeholder="6LdXXXXXXXXXXXXXX">
                                    </label>
                                    <label style="display: block; margin-bottom: 10px;">
                                        Secret Key:
                                        <input type="text" name="recaptcha_secret_key" 
                                            value="<?php echo esc_attr($settings['recaptcha_secret_key']); ?>" 
                                            class="regular-text" placeholder="6LdYYYYYYYYYYYYYY">
                                    </label>
                                    <label style="display: block;">
                                        Score Threshold:
                                        <input type="number" name="recaptcha_threshold" 
                                            value="<?php echo esc_attr($settings['recaptcha_threshold']); ?>" 
                                            min="0" max="1" step="0.1" style="width: 80px;">
                                        <span class="description">(0.0 = bot, 1.0 = human)</span>
                                    </label>
                                </div>
                                
                                <p class="description">
                                    Google reCAPTCHA v3 invisible verification. 
                                    <a href="https://www.google.com/recaptcha/admin" target="_blank">Get API keys</a>
                                </p>
                            </td>
                        </tr>
                        
                        <!-- Layer 8: Threat Detection — disabled, module not ready -->
                        <?php /*
                        <tr>
                            <th scope="row">
                                <label for="threat_detection_enabled">Threat Detection</label>
                            </th>
                            <td>
                                <label class="toggle-switch">
                                    <input type="checkbox" name="threat_detection_enabled" id="threat_detection_enabled" value="1" 
                                        <?php checked($settings['threat_detection_enabled']); ?>>
                                    <span class="toggle-slider"></span>
                                </label>
                                <p class="description">
                                    Scan for SQL injection, XSS, path traversal, and command injection.
                                </p>
                            </td>
                        </tr>
                        */ ?>
                        
                    </table>
                </div>
            </div>
        </div>
        
        <!-- Logging Settings -->
        <div class="arcanov-panel" style="margin-top: 20px;">
            <div class="panel-header">
                <h2>Logging</h2>
            </div>
            <div class="panel-body">
                <div class="panel-content">
                    <table class="form-table">
                        <tr>
                            <th scope="row">
                                <label for="log_retention_days">Log Retention</label>
                            </th>
                            <td>
                                <input type="number" name="log_retention_days" id="log_retention_days" 
                                    value="<?php echo esc_attr($settings['log_retention_days']); ?>" 
                                    min="1" max="365" style="width: 100px;">
                                days
                                <p class="description">
                                    Automatically delete low priority logs older than this many days.
                                </p>
                            </td>
                        </tr>
                    </table>
                </div>
            </div>
        </div>
        
        <!-- Save Button -->
        <p class="submit">
            <button type="submit" name="arcanov_security_save_settings" class="button button-primary button-large">
                Save Settings
            </button>
        </p>
        
    </form>
    
</div>

<style>
.toggle-switch {
    position: relative;
    display: inline-block;
    width: 50px;
    height: 24px;
}

.toggle-switch input {
    opacity: 0;
    width: 0;
    height: 0;
}

.toggle-slider {
    position: absolute;
    cursor: pointer;
    top: 0;
    left: 0;
    right: 0;
    bottom: 0;
    background-color: #ccc;
    transition: .4s;
    border-radius: 24px;
}

.toggle-slider:before {
    position: absolute;
    content: "";
    height: 18px;
    width: 18px;
    left: 3px;
    bottom: 3px;
    background-color: white;
    transition: .4s;
    border-radius: 50%;
}

input:checked + .toggle-slider {
    background-color: #46b450;
}

input:checked + .toggle-slider:before {
    transform: translateX(26px);
}
</style>