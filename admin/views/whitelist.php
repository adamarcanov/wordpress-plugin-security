<?php
/**
 * Whitelist View - Multi-type support (IP, Domain, Fingerprint)
 */

global $wpdb;

// Handle add to whitelist
if (isset($_POST['add_to_whitelist']) && check_admin_referer('arcanov_security_whitelist_add')) {
    $whitelist_type = sanitize_text_field($_POST['whitelist_type'] ?? 'ip');
    $whitelist_value = sanitize_text_field($_POST['whitelist_value']);
    $reason = sanitize_text_field($_POST['whitelist_reason']);
    
    // Use the Whitelist Manager for proper validation and insertion
    $result = Arcanov_Security_Whitelist_Manager::add($whitelist_type, $whitelist_value, $reason);
    
    if (!is_wp_error($result)) {
        // Log admin action
        Arcanov_Security_Logger::log(
            'admin_whitelist_added',
            ucfirst($whitelist_type) . ' added to whitelist by admin',
            'info',
            [
                'admin_user_id' => get_current_user_id(),
                'admin_username' => wp_get_current_user()->user_login,
                'admin_display_name' => wp_get_current_user()->display_name,
                'whitelist_type' => $whitelist_type,
                'whitelist_value' => $whitelist_value,
                'reason' => $reason,
                'whitelist_id' => $result
            ]
        );
        
        echo '<div class="notice notice-success is-dismissible"><p>' . ucfirst($whitelist_type) . ' added to whitelist successfully.</p></div>';
    } else {
        echo '<div class="notice notice-error is-dismissible"><p>Failed to add to whitelist: ' . $result->get_error_message() . '</p></div>';
    }
}

// Handle remove from whitelist
if (isset($_POST['remove_from_whitelist']) && check_admin_referer('arcanov_security_whitelist_remove')) {
    $id = absint($_POST['whitelist_id']);
    
    // Get the entry info before deletion for logging
    $whitelist_entry = $wpdb->get_row($wpdb->prepare(
        "SELECT * FROM {$wpdb->prefix}arcanov_security_whitelist WHERE id = %d",
        $id
    ));
    
    if ($whitelist_entry) {
        $result = Arcanov_Security_Whitelist_Manager::remove($id);
        
        if ($result) {
            // Log admin action
            Arcanov_Security_Logger::log(
                'admin_whitelist_removed',
                ucfirst($whitelist_entry->whitelist_type) . ' removed from whitelist by admin',
                'info',
                [
                    'admin_user_id' => get_current_user_id(),
                    'admin_username' => wp_get_current_user()->user_login,
                    'admin_display_name' => wp_get_current_user()->display_name,
                    'whitelist_type' => $whitelist_entry->whitelist_type,
                    'whitelist_value' => $whitelist_entry->whitelist_value,
                    'whitelist_ip' => $whitelist_entry->client_ip,
                    'reason' => $whitelist_entry->reason,
                    'originally_added_by' => $whitelist_entry->added_by
                ]
            );
            
            echo '<div class="notice notice-success is-dismissible"><p>Entry removed from whitelist successfully.</p></div>';
        } else {
            echo '<div class="notice notice-error is-dismissible"><p>Failed to remove entry from whitelist.</p></div>';
        }
    }
}

// Get all whitelist entries
$whitelist_entries = Arcanov_Security_Whitelist_Manager::get_all();

?>

<div class="wrap arcanov-security-admin">
    <h1>
        <span class="dashicons dashicons-yes-alt"></span>
        Security Whitelist
    </h1>
    
    <p class="description">
        Manage trusted IPs, domains, and device fingerprints that bypass security checks.
    </p>
    
    <!-- Statistics -->
    <div class="arcanov-stats-grid" style="margin: 20px 0;">
        <div class="arcanov-stat-card">
            <div class="stat-icon info">
                <span class="dashicons dashicons-shield"></span>
            </div>
            <div class="stat-content">
                <h3><?php echo count($whitelist_entries); ?></h3>
                <p>Whitelist Entries</p>
            </div>
        </div>
        
        <div class="arcanov-stat-card">
            <div class="stat-icon success">
                <span class="dashicons dashicons-admin-site"></span>
            </div>
            <div class="stat-content">
                <h3>
                    <?php 
                    $domains = array_filter($whitelist_entries, function($entry) {
                        return $entry->whitelist_type === 'domain';
                    });
                    echo count($domains);
                    ?>
                </h3>
                <p>Domains</p>
            </div>
        </div>
        
        <div class="arcanov-stat-card">
            <div class="stat-icon warning">
                <span class="dashicons dashicons-admin-network"></span>
            </div>
            <div class="stat-content">
                <h3>
                    <?php 
                    $ips = array_filter($whitelist_entries, function($entry) {
                        return $entry->whitelist_type === 'ip';
                    });
                    echo count($ips);
                    ?>
                </h3>
                <p>IP Addresses</p>
            </div>
        </div>
    </div>
    
    <!-- Add to Whitelist Form -->
    <div class="arcanov-panel">
        <div class="panel-header">
            <h2>Add to Whitelist</h2>
        </div>
        <div class="panel-content">
            <form method="post">
                <?php wp_nonce_field('arcanov_security_whitelist_add'); ?>
                
                <table class="form-table">
                    <tr>
                        <th scope="row">
                            <label for="whitelist_type">Type</label>
                        </th>
                        <td>
                            <select name="whitelist_type" id="whitelist_type" required onchange="updatePlaceholder()">
                                <option value="ip">IP Address</option>
                                <option value="domain">Domain</option>
                                <option value="fingerprint">Device Fingerprint</option>
                            </select>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row">
                            <label for="whitelist_value">Value</label>
                        </th>
                        <td>
                            <input type="text" name="whitelist_value" id="whitelist_value" 
                                   class="regular-text" placeholder="192.168.1.100" required>
                            <p class="description" id="value_description">
                                Enter the IP address to whitelist (e.g., 192.168.1.100).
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
                                Optional note about why this entry is whitelisted.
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
    
    <!-- Whitelist Entries Table -->
    <div class="arcanov-panel" style="margin-top: 20px;">
        <div class="panel-header">
            <h2>Whitelist Entries</h2>
        </div>
        <div class="panel-content" style="padding: 0;">
            <table class="wp-list-table widefat fixed striped">
                <thead>
                    <tr>
                        <th style="width: 80px;">Type</th>
                        <th style="width: 200px;">Value</th>
                        <th>Reason</th>
                        <th style="width: 150px;">Added By</th>
                        <th style="width: 150px;">Added On</th>
                        <th style="width: 100px;">Actions</th>
                    </tr>
                </thead>
                <tbody>
                    <?php if (empty($whitelist_entries)) : ?>
                        <tr>
                            <td colspan="6" style="text-align: center; padding: 40px;">
                                <span class="dashicons dashicons-info" style="font-size: 48px; color: #00a0d2;"></span>
                                <p style="margin-top: 10px;">
                                    No whitelist entries yet. Add trusted IPs, domains, or fingerprints above.
                                </p>
                            </td>
                        </tr>
                    <?php else : ?>
                        <?php foreach ($whitelist_entries as $entry) : ?>
                            <tr>
                                <td>
                                    <span class="type-badge type-<?php echo esc_attr($entry->whitelist_type); ?>">
                                        <?php echo esc_html(strtoupper($entry->whitelist_type)); ?>
                                    </span>
                                </td>
                                <td>
                                    <code style="font-size: 14px; font-weight: 600;">
                                        <?php 
                                        // Display appropriate value based on type
                                        if ($entry->whitelist_type === 'ip') {
                                            echo esc_html($entry->client_ip ?: $entry->whitelist_value);
                                        } else {
                                            echo esc_html($entry->whitelist_value);
                                        }
                                        ?>
                                    </code>
                                    <?php if ($entry->whitelist_type === 'fingerprint') : ?>
                                        <br>
                                        <small style="color: #666;" title="<?php echo esc_attr($entry->fingerprint_hash); ?>">
                                            FP: <?php echo esc_html(substr($entry->fingerprint_hash ?: '', 0, 12)); ?>...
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
                                        <strong><?php echo esc_html($entry->added_by_name); ?></strong>
                                    <?php else : ?>
                                        <em>System</em>
                                    <?php endif; ?>
                                </td>
                                <td>
                                    <?php echo esc_html(date('M j, Y', strtotime($entry->created_at))); ?>
                                    <br>
                                    <small style="color: #666;">
                                        <?php echo esc_html(date('H:i:s', strtotime($entry->created_at))); ?>
                                    </small>
                                </td>
                                <td>
                                    <form method="post" style="display: inline;">
                                        <?php wp_nonce_field('arcanov_security_whitelist_remove'); ?>
                                        <input type="hidden" name="whitelist_id" value="<?php echo esc_attr($entry->id); ?>">
                                        <button type="submit" name="remove_from_whitelist" 
                                                class="button button-secondary button-small"
                                                onclick="return confirm('Are you sure you want to remove this entry from the whitelist?')">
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
    
</div>

<style>
.type-badge {
    display: inline-block;
    padding: 3px 8px;
    border-radius: 3px;
    font-size: 11px;
    font-weight: bold;
    text-transform: uppercase;
}

.type-ip {
    background: #e3f2fd;
    color: #1565c0;
}

.type-domain {
    background: #e8f5e8;
    color: #2e7d32;
}

.type-fingerprint {
    background: #fff3e0;
    color: #ef6c00;
}
</style>

<script>
function updatePlaceholder() {
    const type = document.getElementById('whitelist_type').value;
    const input = document.getElementById('whitelist_value');
    const description = document.getElementById('value_description');
    
    switch(type) {
        case 'ip':
            input.placeholder = '192.168.1.100';
            description.textContent = 'Enter the IP address to whitelist (e.g., 192.168.1.100).';
            break;
        case 'domain':
            input.placeholder = 'example.com';
            description.textContent = 'Enter the domain to whitelist (e.g., googlebot.com, example.com).';
            break;
        case 'fingerprint':
            input.placeholder = 'abc123def456...';
            description.textContent = 'Enter the device fingerprint hash to whitelist (64-character hash).';
            break;
    }
}
</script>