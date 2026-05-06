<?php
/**
 * All Bans View
 * Shows all bans with manual delete option
 */

// Get bans data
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
        echo '<div class="notice notice-success is-dismissible"><p>Ban deleted successfully.</p></div>';
        
        // Log the manual deletion with full admin info
        Arcanov_Security_Logger::log(
            'admin_ban_deleted',
            'Ban manually deleted by admin',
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
        echo '<div class="notice notice-error is-dismissible"><p>Failed to delete ban.</p></div>';
    }
}

// Get filter parameters  
$status_filter = isset($_GET['status']) ? sanitize_text_field($_GET['status']) : 'all';

// Build query based on filter
$where_clause = '';
$current_time_mysql = current_time('mysql');

switch ($status_filter) {
    case 'all':
        // No filter - show all bans
        break;
    case 'active':
    default:
        $where_clause = $wpdb->prepare('WHERE (b.expires_at IS NULL OR b.expires_at > %s)', $current_time_mysql);
        break;
    case 'temporary':
        $where_clause = $wpdb->prepare('WHERE b.ban_type = "temporary" AND b.expires_at IS NOT NULL AND b.expires_at > %s', $current_time_mysql);
        break;
    case 'expired':
        $where_clause = $wpdb->prepare('WHERE b.ban_type = "temporary" AND b.expires_at IS NOT NULL AND b.expires_at <= %s', $current_time_mysql);
        break;
    case 'permanent':
        $where_clause = 'WHERE (b.ban_level >= ' . Arcanov_Security_IP_Blocker::get_max_level() . ' OR b.ban_type = "permanent")';
        break;
}

// Get all bans with active/expired status and filtering
$all_bans_query = $wpdb->prepare("
    SELECT
        b.*,
        CASE
            WHEN b.expires_at IS NULL THEN 'permanent'
            WHEN b.expires_at > %s THEN 'active'
            ELSE 'expired'
        END as ban_status,
        CASE
            WHEN b.expires_at IS NULL THEN NULL
            WHEN b.expires_at > %s THEN TIMESTAMPDIFF(SECOND, %s, b.expires_at)
            ELSE TIMESTAMPDIFF(SECOND, b.expires_at, %s)
        END as time_diff_seconds
    FROM {$wpdb->prefix}arcanov_security_bans b
    {$where_clause}
    ORDER BY
        CASE
            WHEN b.expires_at IS NULL THEN 1  -- Permanent first
            WHEN b.expires_at > %s THEN 2  -- Active temporary second
            ELSE 3                            -- Expired last
        END,
        b.created_at DESC
    LIMIT 200
", $current_time_mysql, $current_time_mysql, $current_time_mysql, $current_time_mysql, $current_time_mysql);

$all_bans = $wpdb->get_results($all_bans_query);

// Calculate statistics for all bans with status breakdown
$max_level = Arcanov_Security_IP_Blocker::get_max_level();
$security_retention_days = 90; // From Database Manager cleanup logic
$current_time_mysql = current_time('mysql');
$time_24h_ago = date('Y-m-d H:i:s', current_time('timestamp') - (24 * 3600));

$stats = [
    'total_bans' => $wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->prefix}arcanov_security_bans"),
    'active_bans' => $wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM {$wpdb->prefix}arcanov_security_bans WHERE (expires_at IS NULL OR expires_at > %s)", $current_time_mysql)),
    'permanent_bans' => $wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->prefix}arcanov_security_bans WHERE (ban_level >= {$max_level} OR ban_type = 'permanent')"),
    'temporary_bans' => $wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM {$wpdb->prefix}arcanov_security_bans WHERE ban_type = 'temporary' AND expires_at IS NOT NULL AND expires_at > %s", $current_time_mysql)),
    'expired_bans' => $wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM {$wpdb->prefix}arcanov_security_bans WHERE ban_type = 'temporary' AND expires_at IS NOT NULL AND expires_at <= %s", $current_time_mysql)),
    'last_24h' => $wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM {$wpdb->prefix}arcanov_security_bans WHERE created_at > %s", $time_24h_ago)),
    'retention_days' => $security_retention_days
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
        All Bans
        <span class="title-subtitle">Complete ban management overview</span>
    </h1>
    
    <!-- Statistics Dashboard -->
    <div class="ban-stats-grid">
        <a href="<?php echo esc_url(add_query_arg('status', 'all', remove_query_arg('paged'))); ?>" class="stat-card total">
            <div class="stat-icon">
                <span class="dashicons dashicons-hammer"></span>
            </div>
            <div class="stat-content">
                <h3><?php echo number_format($stats['total_bans']); ?></h3>
                <p>Total Bans</p>
            </div>
        </a>
        
        <a href="<?php echo esc_url(add_query_arg('status', 'active', remove_query_arg('paged'))); ?>" class="stat-card active">
            <div class="stat-icon">
                <span class="dashicons dashicons-shield-alt"></span>
            </div>
            <div class="stat-content">
                <h3><?php echo number_format($stats['active_bans']); ?></h3>
                <p>Active Bans</p>
            </div>
        </a>
        
        <a href="<?php echo esc_url(add_query_arg('status', 'temporary', remove_query_arg('paged'))); ?>" class="stat-card temporary">
            <div class="stat-icon">
                <span class="dashicons dashicons-clock"></span>
            </div>
            <div class="stat-content">
                <h3><?php echo number_format($stats['temporary_bans']); ?></h3>
                <p>Temporary Bans</p>
            </div>
        </a>
        
        <a href="<?php echo esc_url(add_query_arg('status', 'permanent', remove_query_arg('paged'))); ?>" class="stat-card permanent">
            <div class="stat-icon">
                <span class="dashicons dashicons-lock"></span>
            </div>
            <div class="stat-content">
                <h3><?php echo number_format($stats['permanent_bans']); ?></h3>
                <p>Permanent Bans</p>
            </div>
        </a>
        
        <a href="<?php echo esc_url(add_query_arg('status', 'expired', remove_query_arg('paged'))); ?>" class="stat-card expired">
            <div class="stat-icon">
                <span class="dashicons dashicons-clock"></span>
            </div>
            <div class="stat-content">
                <h3><?php echo number_format($stats['expired_bans']); ?></h3>
                <p>Expired Bans</p>
                <small>Cleaned after <?php echo $stats['retention_days']; ?> days</small>
            </div>
        </a>
    </div>
    
    <!-- Info Panel -->
    <div class="arcanov-panel info-panel">
        <div class="panel-content">
            <h3>ℹ️ About Permanent Bans</h3>
            <p>This page shows clients that have been permanently banned (Max level+) due to repeated security violations. These bans do not expire automatically and can only be removed manually.</p>
            <p><strong>⚠️ Warning:</strong> Deleting permanent bans will immediately restore access for these clients. Only remove bans if you're certain the threat has been resolved.</p>
        </div>
    </div>
    
    <!-- Permanent Bans Table -->
    <div class="bans-panel">
        <div class="panel-header">
            <h2>
                <?php
                $filter_labels = [
                    'active' => 'Active Security Bans',
                    'all' => 'All Security Bans', 
                    'temporary' => 'Temporary Security Bans',
                    'permanent' => 'Permanent Security Bans',
                    'expired' => 'Expired Security Bans'
                ];
                echo $filter_labels[$status_filter] ?? 'All Security Bans';
                ?>
            </h2>
            <span class="ban-count"><?php echo count($all_bans); ?> bans shown</span>
        </div>
        
        <div class="panel-body">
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
                        <?php if (empty($all_bans)) : ?>
                            <tr>
                                <td colspan="8" class="no-bans">
                                    <span class="dashicons dashicons-yes-alt"></span>
                                    <p>No bans found. Your security system is working well!</p>
                                </td>
                            </tr>
                        <?php else : ?>
                            <?php foreach ($all_bans as $ban) : ?>
                                <tr class="ban-row level-<?php echo esc_attr($ban->ban_level); ?> <?php echo esc_attr($ban->ban_status); ?>">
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
                                        }
                                        
                                        echo '</code>';
                                        ?>
                                    </td>
                                    
                                    <td class="ban-scope-details">
                                        <?php
                                        echo '<div class="scope-info">';
                                        echo '<small><strong>IP:</strong> ' . esc_html($ban->client_ip) . '</small><br>';
                                        
                                        if ($ban->fingerprint_hash && $ban_scope !== 'client' && $ban->client_id) {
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
                                        <span class="ban-status-badge <?php echo esc_attr($ban->ban_status); ?>">
                                            <?php 
                                            echo ucfirst($ban->ban_status);
                                            if ($ban->ban_status === 'active' && $ban->time_diff_seconds) {
                                                if ($ban->time_diff_seconds < 3600) {
                                                    echo ' (' . ceil($ban->time_diff_seconds / 60) . 'm)';
                                                } elseif ($ban->time_diff_seconds < 86400) {
                                                    echo ' (' . ceil($ban->time_diff_seconds / 3600) . 'h)';
                                                } else {
                                                    echo ' (' . ceil($ban->time_diff_seconds / 86400) . 'd)';
                                                }
                                            }
                                            ?>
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
                                        echo '<strong>' . esc_html(date_i18n('Y-m-d', $created)) . '</strong><br>';
                                        echo '<small>' . esc_html(date_i18n('H:i:s', $created)) . '</small>';
                                        ?>
                                    </td>
                                    
                                    <td class="ban-user-agent">
                                        <?php if (!empty($ban->user_agent)) : ?>
                                            <span title="<?php echo esc_attr($ban->user_agent); ?>">
                                                <?php echo esc_html(strlen($ban->user_agent) > 40 ? substr($ban->user_agent, 0, 120) . '...' : $ban->user_agent); ?>
                                            </span>
                                        <?php else : ?>
                                            <em class="no-data">No data</em>
                                        <?php endif; ?>
                                    </td>
                                    
                                    <td class="ban-actions">
                                        <form method="post" style="display: inline;" onsubmit="return confirm('Are you sure you want to delete this ban? This will immediately restore access for this client.')">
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
    
    /* Clickable styling from Client Management */
    text-decoration: none;
    transition: transform 0.2s ease, box-shadow 0.2s ease, border-color 0.2s ease;
    cursor: pointer;
    color: inherit;
}

/* Hover effect - lift card like Client Management */
.ban-stats-grid .stat-card:hover {
    transform: translateY(-2px);
    box-shadow: 0 4px 10px rgba(0,0,0,0.1);
    border-color: #2271b1;
    text-decoration: none;
}

/* Focus effect for accessibility */
.ban-stats-grid .stat-card:focus {
    outline: 2px solid #2271b1;
    box-shadow: 0 0 0 4px rgba(34, 113, 177, 0.2);
}

/* Preserve text colors inside links */
.ban-stats-grid .stat-card .stat-content h3 {
    color: #1d2327;
}

.ban-stats-grid .stat-card .stat-content p {
    color: #646970;
}

.ban-stats-grid .stat-card.total {
    border-left: 4px solid #d63638;
}

.ban-stats-grid .stat-card.active {
    border-left: 4px solid #46b450;
}

.ban-stats-grid .stat-card.temporary {
    border-left: 4px solid #dba617;
}

.ban-stats-grid .stat-card.permanent {
    border-left: 4px solid #d63638;
}

.ban-stats-grid .stat-card.expired {
    border-left: 4px solid #a7aaad;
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

/* Ban Status Row Styling */
.ban-row.expired {
    opacity: 0.6;
    background-color: #f6f7f7 !important;
}

.ban-row.active {
    /* Normal styling for active bans */
}

.ban-row.permanent {
    border-left: 3px solid #d63638;
}

/* Ban Status Badges */
.ban-status-badge {
    display: inline-block;
    padding: 3px 8px;
    border-radius: 3px;
    font-size: 10px;
    font-weight: 600;
    text-transform: uppercase;
    margin-left: 8px;
}

.ban-status-badge.permanent {
    background: #d63638;
    color: white;
}

.ban-status-badge.active {
    background: #46b450;
    color: white;
}

.ban-status-badge.expired {
    background: #a7aaad;
    color: white;
}

/* Table Header Context */
.table-context {
    background: #f8f9fa;
    padding: 15px 20px;
    border-bottom: 1px solid #ccd0d4;
    font-size: 14px;
    color: #646970;
}

.table-context strong {
    color: #1d2327;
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