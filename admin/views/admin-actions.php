<?php
/**
 * Admin Actions View
 * Shows logs of all administrative actions with aggregated user profiles
 */

global $wpdb;

// Get admin action logs
$admin_action_types = [
    'admin_plugin_activated',
    'admin_plugin_deactivated', 
    'admin_settings_changed',
    'admin_whitelist_added',
    'admin_whitelist_removed',
    'admin_manual_unban',
    'admin_manual_ban',
    'admin_ban_deleted',
    'admin_search_bots_update',
    'admin_search_bot_added',
    'admin_search_bot_deleted'
];

$placeholders = implode(',', array_fill(0, count($admin_action_types), '%s'));

// Get pagination
$page = isset($_GET['paged']) ? absint($_GET['paged']) : 1;
$per_page = 50;
$offset = ($page - 1) * $per_page;

// Get filter
$user_filter = isset($_GET['admin_user']) ? sanitize_text_field($_GET['admin_user']) : '';

// Build query
$where_clause = "WHERE l.event_type IN ($placeholders)";
$query_params = $admin_action_types;

if ($user_filter) {
    $where_clause .= " AND JSON_EXTRACT(l.event_data, '$.admin_username') = %s";
    $query_params[] = $user_filter;
}

// Get admin actions with pagination
$admin_actions = $wpdb->get_results($wpdb->prepare("
    SELECT 
        l.*,
        u.display_name,
        u.user_email,
        u.user_registered
    FROM {$wpdb->prefix}arcanov_security_log l
    LEFT JOIN {$wpdb->users} u ON u.ID = JSON_EXTRACT(l.event_data, '$.admin_user_id')
    $where_clause
    ORDER BY l.created_at DESC
    LIMIT %d OFFSET %d
", array_merge($query_params, [$per_page, $offset])));

// Get total count
$total_actions = $wpdb->get_var($wpdb->prepare("
    SELECT COUNT(*) 
    FROM {$wpdb->prefix}arcanov_security_log l
    $where_clause
", $query_params));

// Get admin user statistics
$admin_stats = $wpdb->get_results($wpdb->prepare("
    SELECT 
        JSON_EXTRACT(l.event_data, '$.admin_user_id') as user_id,
        JSON_EXTRACT(l.event_data, '$.admin_username') as username,
        JSON_EXTRACT(l.event_data, '$.admin_display_name') as display_name,
        COUNT(*) as action_count,
        COUNT(DISTINCT l.client_ip) as unique_ips,
        COUNT(DISTINCT l.fingerprint_hash) as unique_fingerprints,
        MIN(l.created_at) as first_action,
        MAX(l.created_at) as last_action,
        u.user_email
    FROM {$wpdb->prefix}arcanov_security_log l
    LEFT JOIN {$wpdb->users} u ON u.ID = JSON_EXTRACT(l.event_data, '$.admin_user_id')
    WHERE l.event_type IN ($placeholders)
    AND JSON_EXTRACT(l.event_data, '$.admin_user_id') IS NOT NULL
    GROUP BY JSON_EXTRACT(l.event_data, '$.admin_user_id')
    ORDER BY action_count DESC
", $admin_action_types));

// Calculate pagination
$total_pages = ceil($total_actions / $per_page);

// Helper function to format action details
function format_admin_action_details($action, $event_data) {
    switch ($action) {
        case 'admin_settings_changed':
            $fields_count = $event_data['fields_count'] ?? 0;
            $details = "Modified $fields_count setting(s)";
            
            // Add detailed changes if available
            if (isset($event_data['detailed_changes']) && !empty($event_data['detailed_changes'])) {
                $details .= "\n\nChanges made:";
                foreach ($event_data['detailed_changes'] as $change) {
                    $details .= "\n• " . $change['field'] . ": " . $change['from'] . " → " . $change['to'];
                }
            }
            
            return $details;
            
        case 'admin_search_bots_update':
            $count = $event_data['count'] ?? 0;
            $details = "Updated $count search bot(s)";
            
            // Use same detailed_changes format as settings
            if (isset($event_data['detailed_changes']) && !empty($event_data['detailed_changes'])) {
                $details .= "\n\nChanges made:";
                foreach ($event_data['detailed_changes'] as $change) {
                    $details .= "\n• " . $change['field'] . ": " . $change['from'] . " → " . $change['to'];
                }
            }
            
            return $details;
            
        case 'admin_search_bot_added':
            $name = $event_data['bot_name'] ?? 'Unknown';
            $domain = $event_data['domain'] ?? '';
            return "Added search bot: $name" . ($domain ? " ($domain)" : "");
            
        case 'admin_search_bot_deleted':
            $name = $event_data['bot_name'] ?? 'Unknown';
            $domain = $event_data['domain'] ?? '';
            return "Deleted search bot: $name" . ($domain ? " ($domain)" : "");
            
        case 'admin_whitelist_added':
            $type = $event_data['whitelist_type'] ?? 'unknown';
            $value = $event_data['whitelist_value'] ?? 'Unknown';
            $reason = $event_data['reason'] ?? '';
            
            $details = "Added " . ucfirst($type) . ": " . $value;
            if ($reason) {
                $details .= " (Reason: " . $reason . ")";
            }
            return $details;
            
        case 'admin_whitelist_removed':
            $type = $event_data['whitelist_type'] ?? 'unknown';
            $value = $event_data['whitelist_value'] ?? 'Unknown';
            $reason = $event_data['reason'] ?? '';
            
            $details = "Removed " . ucfirst($type) . ": " . $value;
            if ($reason) {
                $details .= " (Original reason: " . $reason . ")";
            }
            return $details;
            
        case 'admin_manual_unban':
            $client = substr($event_data['unbanned_client_id'] ?? '', 0, 12) . '...';
            $level = $event_data['previous_ban_level'] ?? 'Unknown';
            return "Unbanned client $client (was level $level)";
            
        case 'admin_manual_ban':
            $scope = $event_data['ban_scope'] ?? 'unknown';
            $value = $event_data['banned_value'] ?? 'Unknown';
            $level = $event_data['ban_level'] ?? 'Unknown';
            $action_type = $event_data['action_type'] ?? 'created';
            $previous_level = $event_data['previous_level'] ?? null;
            $reason = $event_data['ban_reason'] ?? '';
            
            $action_verb = $action_type === 'updated' ? 'Updated' : 'Created';
            $details = "$action_verb " . ucfirst($scope) . " ban: " . substr($value, 0, 20);
            if (strlen($value) > 20) $details .= "...";
            
            if ($action_type === 'updated' && $previous_level) {
                $details .= " (Level $previous_level → $level)";
            } else {
                $details .= " (Level $level)";
            }
            
            if ($reason) {
                $details .= " - Reason: " . $reason;
            }
            return $details;
            
        case 'admin_ban_deleted':
            $client = substr($event_data['banned_client_id'] ?? '', 0, 12) . '...';
            $level = $event_data['ban_level'] ?? 'Unknown';
            return "Deleted level $level ban for $client";
            
        case 'admin_plugin_activated':
            $version = $event_data['plugin_version'] ?? '';
            return "Activated plugin" . ($version ? " v$version" : "");
            
        case 'admin_plugin_deactivated':
            return "Deactivated plugin";
            
        default:
            return "Administrative action";
    }
}

function format_action_type($action_type) {
    $types = [
        'admin_plugin_activated' => '🔌 Plugin Activated',
        'admin_plugin_deactivated' => '🔌 Plugin Deactivated', 
        'admin_settings_changed' => '⚙️ Settings Changed',
        'admin_whitelist_added' => '✅ Whitelist Added',
        'admin_whitelist_removed' => '❌ Whitelist Removed',
        'admin_manual_unban' => '🔓 Manual Unban',
        'admin_manual_ban' => '🚫 Manual Ban',
        'admin_ban_deleted' => '🗑️ Ban Deleted',
        'admin_search_bots_update' => '🤖 Search Bots Updated',
        'admin_search_bot_added' => '➕ Search Bot Added',
        'admin_search_bot_deleted' => '➖ Search Bot Deleted'
    ];
    
    return $types[$action_type] ?? '📋 Admin Action';
}

?>

<div class="wrap arcanov-security-admin">
    <h1>
        <span class="dashicons dashicons-admin-users"></span>
        Admin Actions
        <span class="title-subtitle">Administrative activity audit trail</span>
    </h1>
    
    <!-- Admin User Profiles -->
    <div class="admin-profiles-section">
        <h2>👥 Administrator Profiles</h2>
        <div class="admin-profiles-grid">
            <?php foreach ($admin_stats as $admin) : ?>
                <div class="admin-profile-card">
                    <div class="admin-avatar">
                        <?php echo get_avatar($admin->user_email, 40); ?>
                    </div>
                    <div class="admin-info">
                        <h3><?php echo esc_html($admin->display_name ?: $admin->username); ?></h3>
                        <p class="admin-username">@<?php echo esc_html($admin->username); ?></p>
                        
                        <div class="admin-stats">
                            <div class="stat">
                                <span class="number"><?php echo $admin->action_count; ?></span>
                                <span class="label">Actions</span>
                            </div>
                            <div class="stat">
                                <span class="number"><?php echo $admin->unique_ips; ?></span>
                                <span class="label">IPs</span>
                            </div>
                            <div class="stat">
                                <span class="number"><?php echo $admin->unique_fingerprints; ?></span>
                                <span class="label">Devices</span>
                            </div>
                        </div>
                        
                        <div class="admin-timeline">
                            <small>
                                First: <?php echo esc_html(date('Y-m-d', strtotime($admin->first_action))); ?>
                                | Last: <?php echo esc_html(human_time_diff(strtotime($admin->last_action), current_time('timestamp'))); ?> ago
                            </small>
                        </div>
                        
                        <div class="admin-actions-filter">
                            <a href="?page=arcanov-security-admin-actions&admin_user=<?php echo urlencode($admin->username); ?>" 
                               class="button button-small">
                                View Actions
                            </a>
                        </div>
                    </div>
                </div>
            <?php endforeach; ?>
        </div>
    </div>
    
    <!-- Filters -->
    <div class="admin-actions-filters">
        <form method="get">
            <input type="hidden" name="page" value="arcanov-security-admin-actions">
            
            <div class="filter-group">
                <label>Administrator:</label>
                <select name="admin_user">
                    <option value="">All Administrators</option>
                    <?php foreach ($admin_stats as $admin) : ?>
                        <option value="<?php echo esc_attr($admin->username); ?>" 
                                <?php selected($user_filter, $admin->username); ?>>
                            <?php echo esc_html($admin->display_name ?: $admin->username); ?> 
                            (<?php echo $admin->action_count; ?> actions)
                        </option>
                    <?php endforeach; ?>
                </select>
            </div>
            
            <button type="submit" class="button">Apply Filter</button>
            
            <?php if ($user_filter) : ?>
                <a href="?page=arcanov-security-admin-actions" class="button">Clear Filter</a>
            <?php endif; ?>
        </form>
    </div>
    
    <!-- Info Panel -->
    <div class="arcanov-panel info-panel">
        <div class="panel-content">
            <h3>ℹ️ About Admin Actions</h3>
            <p>This page tracks all administrative actions performed by WordPress administrators. These logs are <strong>read-only</strong> for security reasons.</p>
        </div>
    </div>
    
    <!-- Admin Actions Table -->
    <div class="arcanov-panel admin-actions-panel">
        <div class="panel-header">
            <h2>📋 Admin Actions Log</h2>
            <span class="actions-count"><?php echo number_format($total_actions); ?> total actions</span>
        </div>
        
        <div class="admin-actions-table">
            <table class="wp-list-table widefat fixed striped">
                <thead>
                    <tr>
                        <th>Date & Time</th>
                        <th>Administrator</th>
                        <th>Action Type</th>
                        <th>Details</th>
                        <th>IP Address</th>
                        <th>Device</th>
                    </tr>
                </thead>
                <tbody>
                    <?php if (empty($admin_actions)) : ?>
                        <tr>
                            <td colspan="6" class="no-actions">
                                <span class="dashicons dashicons-yes-alt"></span>
                                <p>No admin actions found.</p>
                            </td>
                        </tr>
                    <?php else : ?>
                        <?php foreach ($admin_actions as $action) : ?>
                            <?php 
                            $event_data = json_decode($action->event_data, true) ?: [];
                            ?>
                            <tr class="action-row">
                                <td class="action-date">
                                    <strong><?php echo esc_html(date_i18n('Y-m-d', strtotime($action->created_at))); ?></strong>
                                    <br>
                                    <small><?php echo esc_html(date_i18n('H:i:s', strtotime($action->created_at))); ?></small>
                                </td>
                                
                                <td class="action-admin">
                                    <div class="admin-compact">
                                        <?php echo get_avatar($action->user_email, 24); ?>
                                        <div>
                                            <strong><?php echo esc_html($event_data['admin_display_name'] ?? $event_data['admin_username'] ?? 'Unknown'); ?></strong>
                                            <br>
                                            <small>@<?php echo esc_html($event_data['admin_username'] ?? 'unknown'); ?></small>
                                        </div>
                                    </div>
                                </td>
                                
                                <td class="action-type">
                                    <span class="action-type-badge">
                                        <?php echo format_action_type($action->event_type); ?>
                                    </span>
                                </td>
                                
                                <td class="action-details">
                                    <strong><?php echo esc_html($action->message); ?></strong>
                                    <br>
                                    <?php 
                                    $detail_text = format_admin_action_details($action->event_type, $event_data);
                                    $detail_lines = explode("\n", $detail_text);
                                    $main_detail = array_shift($detail_lines);
                                    ?>
                                    
                                    <small><?php echo esc_html($main_detail); ?></small>
                                    
                                    <?php if (($action->event_type === 'admin_settings_changed' || $action->event_type === 'admin_search_bots_update') && !empty($detail_lines)) : ?>
                                        <div style="margin-top: 8px; font-size: 12px; color: #666;">
                                            <?php foreach ($detail_lines as $line) : ?>
                                                <?php if (trim($line)) : ?>
                                                    <div><?php echo esc_html($line); ?></div>
                                                <?php endif; ?>
                                            <?php endforeach; ?>
                                        </div>
                                    <?php endif; ?>
                                </td>
                                
                                <td class="action-ip">
                                    <code><?php echo esc_html($action->client_ip ?: 'Unknown'); ?></code>
                                </td>
                                
                                <td class="action-device">
                                    <?php if ($action->fingerprint_hash) : ?>
                                        <code title="<?php echo esc_attr($action->fingerprint_hash); ?>">
                                            <?php echo esc_html(substr($action->fingerprint_hash, 0, 8)); ?>...
                                        </code>
                                    <?php else : ?>
                                        <em class="no-data">No data</em>
                                    <?php endif; ?>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                </tbody>
            </table>
        </div>
        
        <!-- Pagination -->
        <?php if ($total_pages > 1) : ?>
            <div class="tablenav bottom">
                <div class="tablenav-pages">
                    <?php
                    echo paginate_links([
                        'base' => add_query_arg('paged', '%#%'),
                        'format' => '',
                        'prev_text' => '&laquo; Previous',
                        'next_text' => 'Next &raquo;',
                        'total' => $total_pages,
                        'current' => $page
                    ]);
                    ?>
                </div>
            </div>
        <?php endif; ?>
    </div>
    
</div>

<style>
.admin-profiles-section {
    margin: 20px 0 30px 0;
}

.admin-profiles-grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(280px, 1fr));
    gap: 20px;
    margin: 15px 0;
}

.admin-profile-card {
    background: #fff;
    border: 1px solid #ccd0d4;
    border-radius: 8px;
    padding: 20px;
    display: flex;
    gap: 15px;
    box-shadow: 0 2px 4px rgba(0,0,0,0.05);
}

.admin-profile-card .admin-avatar img {
    border-radius: 50%;
}

.admin-info h3 {
    margin: 0 0 5px 0;
    font-size: 16px;
    color: #1d2327;
}

.admin-username {
    margin: 0 0 10px 0;
    color: #646970;
    font-size: 13px;
}

.admin-stats {
    display: flex;
    gap: 15px;
    margin: 10px 0;
}

.admin-stats .stat {
    text-align: center;
}

.admin-stats .number {
    display: block;
    font-weight: 600;
    font-size: 18px;
    color: #135e96;
}

.admin-stats .label {
    font-size: 11px;
    color: #646970;
    text-transform: uppercase;
}

.admin-timeline {
    margin: 10px 0;
    color: #646970;
}

.admin-actions-filters {
    background: #f6f7f7;
    padding: 15px;
    border: 1px solid #ccd0d4;
    border-radius: 8px;
    margin: 20px 0;
}


.admin-actions-filters form {
    display: flex;
    align-items: center;
    gap: 8px;
}

.filter-group {
    float: none;
    padding: 6px;
    border: none;
    background: transparent;
    box-shadow: none;
}

.filter-group label {
    font-weight: 500;
    margin-right: 5px;
}

.info-panel {
    margin: 20px 0;
    border-left: 4px solid #72aee6;
}

.info-panel .panel-content {
    padding: 20px;
}

.info-panel h3 {
    margin: 0 0 10px 0;
    color: #135e96;
}

.admin-actions-panel {
    background: #fff;
    border: 1px solid #ccd0d4;
    border-radius: 8px;
    margin-top: 20px;
}

.admin-actions-panel .panel-header {
    background: #f6f7f7;
    border-bottom: 1px solid #ccd0d4;
    padding: 20px 25px;
    display: flex;
    justify-content: space-between;
    align-items: center;
}

.actions-count {
    color: #646970;
    font-weight: 500;
}

.admin-actions-table .no-actions {
    text-align: center;
    padding: 40px;
    color: #646970;
}

.admin-actions-table .no-actions .dashicons {
    font-size: 48px;
    color: #46b450;
    margin-bottom: 10px;
}

.admin-compact {
    display: flex;
    align-items: center;
    gap: 8px;
}

.admin-compact img {
    border-radius: 50%;
}

.action-type-badge {
    font-size: 12px;
    padding: 4px 8px;
    border-radius: 4px;
    background: #f0f0f1;
    color: #50575e;
}

.no-data {
    color: #a7aaad;
    font-style: italic;
}
</style>