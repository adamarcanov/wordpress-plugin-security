<?php
/**
 * Permanent Bans View
 * Shows only max level+ permanent bans with manual delete option
 */

// Get permanent bans data
global $wpdb;

// Handle manual delete action
if (isset($_POST['delete_ban']) && check_admin_referer('arcanov_security_delete_ban')) {
    $ban_id = absint($_POST['ban_id']);
    
    // Get ban info before deletion for logging
    $ban_to_delete = $wpdb->get_row($wpdb->prepare(
        "SELECT * FROM {$wpdb->prefix}arcanov_security_bans WHERE id = %d",
        $ban_id
    ));
    
    $result = $wpdb->delete(
        $wpdb->prefix . 'arcanov_security_bans',
        ['id' => $ban_id],
        ['%d']
    );
    
    if ($result !== false && $ban_to_delete) {
        echo '<div class="notice notice-success is-dismissible"><p>Permanent ban deleted successfully.</p></div>';
        
        // Log the manual deletion with full admin info
        Arcanov_Security_Logger::log(
            'admin_permanent_ban_deleted',
            'Permanent ban manually deleted by admin',
            'info',
            [
                'admin_user_id' => get_current_user_id(),
                'admin_username' => wp_get_current_user()->user_login,
                'admin_display_name' => wp_get_current_user()->display_name,
                'ban_id' => $ban_id,
                'banned_client_id' => $ban_to_delete->client_id,
                'banned_ip' => $ban_to_delete->client_ip,
                'ban_level' => $ban_to_delete->ban_level,
                'ban_reason' => $ban_to_delete->reason,
                'ban_created_at' => $ban_to_delete->created_at
            ]
        );
    } else {
        echo '<div class="notice notice-error is-dismissible"><p>Failed to delete permanent ban.</p></div>';
    }
}

// Get permanent bans (max level+ or permanent type)
$max_level = Arcanov_Security_IP_Blocker::get_max_level();
$permanent_bans_query = "
    SELECT 
        b.*,
        f.fingerprint_data,
        MAX(l.user_agent) as user_agent
    FROM {$wpdb->prefix}arcanov_security_bans b
    LEFT JOIN {$wpdb->prefix}arcanov_security_fingerprints f ON b.client_id = f.fingerprint_hash
    LEFT JOIN {$wpdb->prefix}arcanov_security_log l ON b.client_id = l.client_id
    WHERE (b.ban_level >= {$max_level} OR b.ban_type = 'permanent')
    GROUP BY b.id
    ORDER BY b.created_at DESC
    LIMIT 100
";

$permanent_bans = $wpdb->get_results($permanent_bans_query);

// Calculate statistics
$stats = [
    'total_permanent' => $wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->prefix}arcanov_security_bans WHERE (ban_level >= {$max_level} OR ban_type = 'permanent')"),
    'last_24h' => $wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->prefix}arcanov_security_bans WHERE (ban_level >= {$max_level} OR ban_type = 'permanent') AND created_at > DATE_SUB(NOW(), INTERVAL 24 HOUR)"),
    'last_7d' => $wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->prefix}arcanov_security_bans WHERE (ban_level >= {$max_level} OR ban_type = 'permanent') AND created_at > DATE_SUB(NOW(), INTERVAL 7 DAY)"),
];

// Helper function to format ban reason
function format_ban_reason($reason) {
    $reason_labels = [
        'rate_limit_exceeded' => 'Rate Limit Violations',
        'csrf_validation_failed' => 'CSRF Failures', 
        'honeypot_filled' => 'Bot Activity (Honeypot)',
        'form_too_fast' => 'Suspicious Form Speed',
        'no_user_interaction' => 'No User Interaction',
        'threat_detected' => 'Security Threat',
        'sql_injection' => 'SQL Injection Attempt',
        'xss_attempt' => 'XSS Attack Attempt',
        'path_traversal' => 'Path Traversal Attack',
        'command_injection' => 'Command Injection'
    ];
    
    return $reason_labels[$reason] ?? ucwords(str_replace('_', ' ', $reason));
}

?>

<div class="wrap arcanov-security-admin">
    <h1>
        <span class="dashicons dashicons-warning"></span>
        Permanent Bans
        <span class="title-subtitle">Max level+ permanent security bans</span>
    </h1>
    
    <!-- Statistics Dashboard -->
    <div class="ban-stats-grid">
        <div class="stat-card total">
            <div class="stat-icon">
                <span class="dashicons dashicons-hammer"></span>
            </div>
            <div class="stat-content">
                <h3><?php echo number_format($stats['total_permanent']); ?></h3>
                <p>Total Permanent Bans</p>
            </div>
        </div>
        
        <div class="stat-card recent">
            <div class="stat-icon">
                <span class="dashicons dashicons-clock"></span>
            </div>
            <div class="stat-content">
                <h3><?php echo number_format($stats['last_24h']); ?></h3>
                <p>Last 24 Hours</p>
            </div>
        </div>
        
        <div class="stat-card weekly">
            <div class="stat-icon">
                <span class="dashicons dashicons-calendar-alt"></span>
            </div>
            <div class="stat-content">
                <h3><?php echo number_format($stats['last_7d']); ?></h3>
                <p>Last 7 Days</p>
            </div>
        </div>
    </div>
    
    <!-- Info Panel -->
    <div class="arcanov-panel info-panel">
        <div class="panel-content">
            <h3>ℹ️ About Permanent Bans</h3>
            <p>This page shows clients that have been permanently banned (Level 7+) due to repeated security violations. These bans do not expire automatically and can only be removed manually.</p>
            <p><strong>⚠️ Warning:</strong> Deleting permanent bans will immediately restore access for these clients. Only remove bans if you're certain the threat has been resolved.</p>
        </div>
    </div>
    
    <!-- Permanent Bans Table -->
    <div class="bans-panel">
        <div class="panel-header">
            <h2>Permanent Security Bans</h2>
            <span class="ban-count"><?php echo count($permanent_bans); ?> bans shown</span>
        </div>
        
        <div class="panel-content">
            <table class="wp-list-table widefat fixed striped bans-table">
                <thead>
                    <tr>
                        <th>Banned Target</th>
                        <th>Scope & Details</th>
                        <th>Level</th>
                        <th>Ban Type</th>
                        <th>Reason</th>
                        <th>Date Banned</th>
                        <th>User Agent</th>
                        <th>Actions</th>
                    </tr>
                </thead>
                <tbody>
                    <?php if (empty($permanent_bans)) : ?>
                        <tr>
                            <td colspan="8" class="no-bans">
                                <span class="dashicons dashicons-yes-alt"></span>
                                <p>No permanent bans found. Your security system is working well!</p>
                            </td>
                        </tr>
                    <?php else : ?>
                        <?php foreach ($permanent_bans as $ban) : ?>
                            <tr class="ban-row level-<?php echo esc_attr($ban->ban_level); ?>">
                                <td class="ban-target">
                                    <?php
                                    // Show the actual banned value and scope
                                    $ban_scope = $ban->ban_scope ?: 'client';
                                    $banned_value = $ban->banned_value ?: $ban->client_id;
                                    
                                    echo '<strong>' . ucfirst($ban_scope) . ':</strong><br>';
                                    echo '<code title="' . esc_attr($banned_value) . '">';
                                    
                                    if ($ban_scope === 'client') {
                                        echo esc_html(substr($banned_value, 0, 16)) . '...';
                                    } elseif ($ban_scope === 'ip') {
                                        echo esc_html($banned_value);
                                    } elseif ($ban_scope === 'domain') {
                                        echo esc_html($banned_value);
                                    }
                                    
                                    echo '</code>';
                                    ?>
                                </td>
                                
                                <td class="ban-scope-details">
                                    <?php
                                    echo '<div class="scope-info">';
                                    echo '<small><strong>IP:</strong> ' . esc_html($ban->client_ip) . '</small><br>';
                                    
                                    if ($ban->fingerprint_hash && $ban_scope !== 'client') {
                                        echo '<small><strong>Client:</strong> ' . esc_html(substr($ban->client_id, 0, 12)) . '...</small>';
                                    }
                                    
                                    if (!empty($ban->banned_value) && $ban->banned_value !== $ban->client_id && $ban_scope === 'client') {
                                        echo '<br><small><strong>Value:</strong> ' . esc_html(substr($ban->banned_value, 0, 20)) . '...</small>';
                                    }
                                    echo '</div>';
                                    ?>
                                </td>
                                
                                <td class="ban-level">
                                    <span class="level-badge level-<?php echo esc_attr($ban->ban_level); ?>">
                                        Level <?php echo esc_html($ban->ban_level); ?>
                                    </span>
                                </td>
                                
                                <td class="ban-type">
                                    <?php
                                    $block_type = !empty($ban->block_type) ? $ban->block_type : 'endpoint';
                                    $ban_scope = !empty($ban->ban_scope) ? $ban->ban_scope : 'client';
                                    
                                    if ($block_type === 'full') {
                                        echo '<span class="ban-type-badge full">🔒 Full Block</span>';
                                    } else {
                                        echo '<span class="ban-type-badge endpoint">🚫 Endpoint</span>';
                                    }
                                    
                                    echo '<br><small class="ban-scope">' . ucfirst($ban_scope);
                                    if (!empty($ban->banned_value) && $ban->banned_value !== $ban->client_id) {
                                        echo ': ' . substr($ban->banned_value, 0, 20) . '...';
                                    }
                                    echo '</small>';
                                    ?>
                                </td>
                                
                                <td class="ban-reason">
                                    <strong><?php echo esc_html(format_ban_reason($ban->reason)); ?></strong>
                                </td>
                                
                                <td class="ban-date">
                                    <?php
                                    $created = strtotime($ban->created_at);
                                    echo '<strong>' . esc_html(date('Y-m-d', $created)) . '</strong><br>';
                                    echo '<small>' . esc_html(date('H:i:s', $created)) . '</small>';
                                    ?>
                                </td>
                                
                                <td class="ban-user-agent">
                                    <?php if ($ban->user_agent) : ?>
                                        <span title="<?php echo esc_attr($ban->user_agent); ?>">
                                            <?php echo esc_html(substr($ban->user_agent, 0, 40) . (strlen($ban->user_agent) > 40 ? '...' : '')); ?>
                                        </span>
                                    <?php else : ?>
                                        <em class="no-data">No data</em>
                                    <?php endif; ?>
                                </td>
                                
                                <td class="ban-actions">
                                    <form method="post" style="display: inline;" onsubmit="return confirm('Are you sure you want to delete this permanent ban? This will immediately restore access for this client.')">
                                        <?php wp_nonce_field('arcanov_security_delete_ban'); ?>
                                        <input type="hidden" name="ban_id" value="<?php echo esc_attr($ban->id); ?>">
                                        <button type="submit" name="delete_ban" class="button button-small button-link-delete">
                                            🗑️ Delete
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
.ban-stats-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
    gap: 20px;
    margin: 20px 0;
}

.ban-stats-grid .stat-card {
    background: #fff;
    border: 1px solid #ccd0d4;
    border-radius: 8px;
    padding: 20px;
    display: flex;
    align-items: center;
    gap: 15px;
    box-shadow: 0 2px 4px rgba(0,0,0,0.05);
}

.ban-stats-grid .stat-card.total {
    border-left: 4px solid #d63638;
}

.ban-stats-grid .stat-card.recent {
    border-left: 4px solid #dba617;
}

.ban-stats-grid .stat-card.weekly {
    border-left: 4px solid #135e96;
}

.ban-stats-grid .stat-icon {
    font-size: 24px;
    color: #646970;
}

.ban-stats-grid .stat-content h3 {
    margin: 0 0 5px 0;
    font-size: 28px;
    font-weight: 600;
    color: #1d2327;
}

.ban-stats-grid .stat-content p {
    margin: 0;
    color: #646970;
    font-size: 14px;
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

.bans-panel {
    background: #fff;
    border: 1px solid #ccd0d4;
    border-radius: 8px;
    margin-top: 20px;
}

.bans-panel .panel-header {
    background: #f6f7f7;
    border-bottom: 1px solid #ccd0d4;
    padding: 20px 25px;
    display: flex;
    justify-content: space-between;
    align-items: center;
}

.bans-panel .panel-header h2 {
    margin: 0;
    color: #1d2327;
}

.ban-count {
    color: #646970;
    font-weight: 500;
}

.bans-table .level-badge {
    display: inline-block;
    padding: 4px 8px;
    border-radius: 4px;
    font-size: 11px;
    font-weight: 600;
    text-transform: uppercase;
}

.bans-table .level-badge.level-7 {
    background: #d63638;
    color: white;
}

.bans-table .level-badge.level-8,
.bans-table .level-badge.level-9,
.bans-table .level-badge.level-10 {
    background: #8a2424;
    color: white;
}

.bans-table .no-bans {
    text-align: center;
    padding: 40px;
    color: #646970;
}

.bans-table .no-bans .dashicons {
    font-size: 48px;
    color: #46b450;
    margin-bottom: 10px;
}

.bans-table .fingerprint-info {
    color: #646970;
}

.bans-table .no-data {
    color: #a7aaad;
    font-style: italic;
}

.bans-table .button-link-delete {
    color: #b32d2e;
    text-decoration: none;
    border: none;
    background: none;
    cursor: pointer;
    padding: 4px 8px;
    border-radius: 3px;
    transition: all 0.2s ease;
}

.bans-table .button-link-delete:hover {
    background: #b32d2e;
    color: white;
}

/* Ban Type Badges */
.ban-type-badge {
    display: inline-block;
    padding: 3px 8px;
    border-radius: 12px;
    font-size: 11px;
    font-weight: 600;
    white-space: nowrap;
}

.ban-type-badge.full {
    background: #f5c6cb;
    color: #721c24;
    border: 1px solid #f1aeb5;
}

.ban-type-badge.endpoint {
    background: #fdeaea;
    color: #d63638;
    border: 1px solid #f5c6cb;
}

.ban-scope {
    color: #666;
    font-size: 10px;
}
</style>