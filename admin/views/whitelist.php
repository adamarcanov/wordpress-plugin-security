<?php
/**
 * IP Whitelist View
 */

global $wpdb;

// Handle add to whitelist
if (isset($_POST['add_to_whitelist']) && check_admin_referer('arcanov_security_whitelist_add')) {
    $ip = sanitize_text_field($_POST['whitelist_ip']);
    $reason = sanitize_text_field($_POST['whitelist_reason']);
    
    // Validate IP
    if (!filter_var($ip, FILTER_VALIDATE_IP)) {
        echo '<div class="notice notice-error is-dismissible"><p>Invalid IP address.</p></div>';
    } else {
        // Insert into whitelist
        $result = $wpdb->insert(
            $wpdb->prefix . 'arcanov_security_whitelist',
            [
                'client_ip' => $ip,
                'reason' => $reason,
                'added_by' => get_current_user_id()
            ],
            ['%s', '%s', '%d']
        );
        
        if ($result) {
            // Log admin action
            Arcanov_Security_Logger::log(
                'admin_whitelist_added',
                'IP address added to whitelist by admin',
                'info',
                [
                    'admin_user_id' => get_current_user_id(),
                    'admin_username' => wp_get_current_user()->user_login,
                    'admin_display_name' => wp_get_current_user()->display_name,
                    'whitelist_ip' => $ip,
                    'reason' => $reason,
                    'whitelist_id' => $wpdb->insert_id
                ]
            );
            
            echo '<div class="notice notice-success is-dismissible"><p>IP added to whitelist successfully.</p></div>';
        } else {
            echo '<div class="notice notice-error is-dismissible"><p>Failed to add IP to whitelist. It may already exist.</p></div>';
        }
    }
}

// Handle remove from whitelist
if (isset($_POST['remove_from_whitelist']) && check_admin_referer('arcanov_security_whitelist_remove')) {
    $id = absint($_POST['whitelist_id']);
    
    // Get the IP info before deletion for logging
    $whitelist_entry = $wpdb->get_row($wpdb->prepare(
        "SELECT * FROM {$wpdb->prefix}arcanov_security_whitelist WHERE id = %d",
        $id
    ));
    
    $result = $wpdb->delete(
        $wpdb->prefix . 'arcanov_security_whitelist',
        ['id' => $id],
        ['%d']
    );
    
    if ($result && $whitelist_entry) {
        // Log admin action
        Arcanov_Security_Logger::log(
            'admin_whitelist_removed',
            'IP address removed from whitelist by admin',
            'info',
            [
                'admin_user_id' => get_current_user_id(),
                'admin_username' => wp_get_current_user()->user_login,
                'admin_display_name' => wp_get_current_user()->display_name,
                'whitelist_ip' => $whitelist_entry->client_ip,
                'reason' => $whitelist_entry->reason,
                'whitelist_id' => $id,
                'originally_added_by' => $whitelist_entry->added_by
            ]
        );
        
        echo '<div class="notice notice-success is-dismissible"><p>IP removed from whitelist successfully.</p></div>';
    } else {
        echo '<div class="notice notice-error is-dismissible"><p>Failed to remove IP from whitelist.</p></div>';
    }
}

// Get all whitelisted IPs
$whitelisted_ips = $wpdb->get_results(
    "SELECT w.*, u.display_name as added_by_name
     FROM {$wpdb->prefix}arcanov_security_whitelist w
     LEFT JOIN {$wpdb->users} u ON w.added_by = u.ID
     ORDER BY w.created_at DESC"
);

?>

<div class="wrap arcanov-security-admin">
    <h1>
        <span class="dashicons dashicons-yes-alt"></span>
        IP Whitelist
    </h1>
    
    <!-- Statistics -->
    <div class="arcanov-stats-grid" style="margin: 20px 0;">
        <div class="arcanov-stat-card">
            <div class="stat-icon info">
                <span class="dashicons dashicons-shield"></span>
            </div>
            <div class="stat-content">
                <h3><?php echo count($whitelisted_ips); ?></h3>
                <p>Whitelisted IPs</p>
            </div>
        </div>
        
        <div class="arcanov-stat-card">
            <div class="stat-icon blocked">
                <span class="dashicons dashicons-info"></span>
            </div>
            <div class="stat-content">
                <h3 style="font-size: 18px;">Bypass All</h3>
                <p>Security Checks</p>
            </div>
        </div>
    </div>
    
    <!-- Add to Whitelist Form -->
    <div class="arcanov-panel" style="margin-top: 20px;">
        <div class="panel-header">
            <h2>Add IP to Whitelist</h2>
        </div>
        <div class="panel-content">
            <form method="post" style="max-width: 600px;">
                <?php wp_nonce_field('arcanov_security_whitelist_add'); ?>
                
                <table class="form-table">
                    <tr>
                        <th scope="row">
                            <label for="whitelist_ip">IP Address *</label>
                        </th>
                        <td>
                            <input type="text" name="whitelist_ip" id="whitelist_ip" 
                                   class="regular-text" placeholder="192.168.1.1" required>
                            <p class="description">
                                Enter the IP address to whitelist (IPv4 or IPv6).
                            </p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row">
                            <label for="whitelist_reason">Reason</label>
                        </th>
                        <td>
                            <input type="text" name="whitelist_reason" id="whitelist_reason" 
                                   class="regular-text" placeholder="e.g., Company office, Admin user">
                            <p class="description">
                                Optional note about why this IP is whitelisted.
                            </p>
                        </td>
                    </tr>
                </table>
                
                <p class="submit">
                    <button type="submit" name="add_to_whitelist" class="button button-primary">
                        Add to Whitelist
                    </button>
                </p>
            </form>
        </div>
    </div>
    
    <!-- Whitelisted IPs Table -->
    <div class="arcanov-panel" style="margin-top: 20px;">
        <div class="panel-header">
            <h2>Whitelisted IPs</h2>
        </div>
        <div class="panel-content" style="padding: 0;">
            <table class="wp-list-table widefat fixed striped">
                <thead>
                    <tr>
                        <th style="width: 150px;">IP Address</th>
                        <th>Reason</th>
                        <th style="width: 150px;">Added By</th>
                        <th style="width: 150px;">Added On</th>
                        <th style="width: 100px;">Actions</th>
                    </tr>
                </thead>
                <tbody>
                    <?php if (empty($whitelisted_ips)) : ?>
                        <tr>
                            <td colspan="5" style="text-align: center; padding: 40px;">
                                <span class="dashicons dashicons-info" style="font-size: 48px; color: #00a0d2;"></span>
                                <p style="margin-top: 10px;">
                                    No whitelisted IPs yet. Add trusted IPs above to bypass security checks.
                                </p>
                            </td>
                        </tr>
                    <?php else : ?>
                        <?php foreach ($whitelisted_ips as $entry) : ?>
                            <tr>
                                <td>
                                    <code style="font-size: 14px; font-weight: 600;">
                                        <?php echo esc_html($entry->client_ip); ?>
                                    </code>
                                    <?php if ($entry->fingerprint_hash) : ?>
                                        <br>
                                        <small style="color: #666;" title="<?php echo esc_attr($entry->fingerprint_hash); ?>">
                                            FP: <?php echo esc_html(substr($entry->fingerprint_hash, 0, 12)); ?>...
                                        </small>
                                    <?php endif; ?>
                                </td>
                                <td>
                                    <?php if ($entry->reason) : ?>
                                        <?php echo esc_html($entry->reason); ?>
                                    <?php else : ?>
                                        <em style="color: #999;">No reason provided</em>
                                    <?php endif; ?>
                                </td>
                                <td>
                                    <?php if ($entry->added_by_name) : ?>
                                        <?php echo esc_html($entry->added_by_name); ?>
                                    <?php else : ?>
                                        <em>Unknown</em>
                                    <?php endif; ?>
                                </td>
                                <td>
                                    <?php echo esc_html(date('Y-m-d H:i', strtotime($entry->created_at))); ?>
                                    <br>
                                    <small style="color: #666;">
                                        (<?php echo esc_html(
                                            human_time_diff(strtotime($entry->created_at), current_time('timestamp'))
                                        ); ?> ago)
                                    </small>
                                </td>
                                <td>
                                    <form method="post" style="display: inline;">
                                        <?php wp_nonce_field('arcanov_security_whitelist_remove'); ?>
                                        <input type="hidden" name="whitelist_id" value="<?php echo esc_attr($entry->id); ?>">
                                        <button type="submit" name="remove_from_whitelist" 
                                                class="button button-small button-link-delete remove-whitelist">
                                            Remove
                                        </button>
                                    </form>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                </tbody>
            </table>
        </div>
    </div>
    
    <!-- Warning Notice -->
    <div class="notice notice-warning" style="margin-top: 20px;">
        <p>
            <strong>Warning:</strong> Whitelisted IPs completely bypass all security checks including:
        </p>
        <ul style="margin-left: 20px; list-style-type: disc;">
            <li>IP Blocking</li>
            <li>Rate Limiting</li>
            <li>CSRF Protection</li>
            <li>Honeypot Detection</li>
            <li>Behavioral Analysis</li>
            <li>Threat Detection</li>
        </ul>
        <p>
            Only whitelist IPs you completely trust (e.g., your office, known admins, monitoring services).
        </p>
    </div>
    
    <!-- Helpful Tips -->
    <div class="arcanov-panel" style="margin-top: 20px;">
        <div class="panel-header">
            <h2>Common Use Cases</h2>
        </div>
        <div class="panel-content">
            <h3>When to Whitelist:</h3>
            <ul style="list-style-type: disc; margin-left: 20px;">
                <li><strong>Your office IP:</strong> Prevent accidentally banning your own team</li>
                <li><strong>Monitoring services:</strong> Uptime monitors (Pingdom, UptimeRobot, etc.)</li>
                <li><strong>Payment gateways:</strong> PayPal, Stripe webhooks</li>
                <li><strong>API consumers:</strong> Trusted third-party services</li>
                <li><strong>Development IPs:</strong> Your local testing environment</li>
            </ul>
            
            <h3 style="margin-top: 20px;">When NOT to Whitelist:</h3>
            <ul style="list-style-type: disc; margin-left: 20px;">
                <li>Unknown IPs requesting access</li>
                <li>Mobile users (IPs change frequently)</li>
                <li>Shared hosting IPs</li>
                <li>VPN/Proxy IPs</li>
            </ul>
            
            <h3 style="margin-top: 20px;">Finding Your IP:</h3>
            <p>
                Your current IP address: 
                <code style="font-size: 14px; font-weight: 600; background: #f0f0f0; padding: 4px 8px; border-radius: 3px;">
                    <?php echo esc_html(Arcanov_Security_Client_Identifier::get_client_ip()); ?>
                </code>
                <button type="button" class="button button-small" id="copy-my-ip">Copy</button>
            </p>
        </div>
    </div>
    
</div>

<script>
jQuery(document).ready(function($) {
    // Confirm removal
    $('.remove-whitelist').closest('form').on('submit', function() {
        return confirm('Are you sure you want to remove this IP from the whitelist?');
    });
    
    // Copy IP button
    $('#copy-my-ip').on('click', function() {
        const ip = '<?php echo esc_js(Arcanov_Security_Client_Identifier::get_client_ip()); ?>';
        
        // Create temporary input
        const temp = $('<input>');
        $('body').append(temp);
        temp.val(ip).select();
        document.execCommand('copy');
        temp.remove();
        
        // Show feedback
        $(this).text('Copied!');
        setTimeout(() => {
            $(this).text('Copy');
        }, 2000);
    });
    
    // Auto-fill IP when clicking "Copy"
    $('#copy-my-ip').on('click', function() {
        const ip = '<?php echo esc_js(Arcanov_Security_Client_Identifier::get_client_ip()); ?>';
        $('#whitelist_ip').val(ip);
    });
});
</script>