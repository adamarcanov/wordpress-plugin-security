<?php
/**
 * Client Management View - NEW DASHBOARD
 */

// Get client analytics data
global $wpdb;

// Handle actions first
if (isset($_POST['unban_client']) && check_admin_referer('arcanov_security_client_action')) {
    $client_id = sanitize_text_field($_POST['client_id']);
    
    if (Arcanov_Security_IP_Blocker::unban($client_id)) {
        echo '<div class="notice notice-success is-dismissible"><p>Client unbanned successfully.</p></div>';
    } else {
        echo '<div class="notice notice-error is-dismissible"><p>Failed to unban client.</p></div>';
    }
}

if (isset($_POST['add_to_whitelist']) && check_admin_referer('arcanov_security_client_action')) {
    $client_ip = sanitize_text_field($_POST['client_ip']);
    $client_id = sanitize_text_field($_POST['client_id']); // This is fingerprint hash
    
    require_once ARCANOV_SECURITY_PATH . 'includes/class-whitelist-manager.php';
    
    $result = Arcanov_Security_Whitelist_Manager::add(
        Arcanov_Security_Whitelist_Manager::TYPE_FINGERPRINT,
        $client_id, // Fingerprint hash
        "Added from Client Management - Trusted device",
        [
            'client_ip' => $client_ip,
            'fingerprint_hash' => $client_id
        ]
    );
    
    if (!is_wp_error($result)) {
        echo '<div class="notice notice-success is-dismissible"><p>Client fingerprint added to whitelist successfully.</p></div>';
    } else {
        echo '<div class="notice notice-error is-dismissible"><p>Failed to add fingerprint to whitelist: ' . $result->get_error_message() . '</p></div>';
    }
}

// Get filter parameters
$status_filter = isset($_GET['status']) ? sanitize_text_field($_GET['status']) : 'all';
$verification_filter = isset($_GET['verification']) ? sanitize_text_field($_GET['verification']) : 'all';

// Build comprehensive client query
$where_conditions = ['1=1'];
$query_params = [];

// Status filter
if ($status_filter === 'banned') {
    $current_wp_mysql_time = current_time('mysql');
    $where_conditions[] = "b.id IS NOT NULL AND (b.expires_at IS NULL OR b.expires_at > %s)";
    $query_params[] = $current_wp_mysql_time;
} elseif ($status_filter === 'clean') {
    $current_wp_mysql_time = current_time('mysql');
    $where_conditions[] = "(b.id IS NULL OR (b.expires_at IS NOT NULL AND b.expires_at <= %s))";
    $query_params[] = $current_wp_mysql_time;
}

// Verification filter
if ($verification_filter === 'verified') {
    $where_conditions[] = "f.request_count >= 5"; // Assume verified if they made requests
} elseif ($verification_filter === 'unverified') {
    $where_conditions[] = "(f.request_count IS NULL OR f.request_count < 5)";
}

$where_sql = implode(' AND ', $where_conditions);

// Main client query - combining fingerprints with bans and activity
$clients_query = "
    SELECT 
        f.fingerprint_hash as client_id,
        f.client_ip,
        f.first_seen,
        f.last_seen,
        f.request_count,
        b.ban_level,
        b.ban_type,
        b.reason as ban_reason,
        b.expires_at as ban_expires_at,
        b.created_at as ban_created_at,
        w.id as is_whitelisted,
        wf.id as is_fingerprint_whitelisted,
        COUNT(l.id) as recent_events
    FROM {$wpdb->prefix}arcanov_security_fingerprints f
    LEFT JOIN {$wpdb->prefix}arcanov_security_bans b ON f.fingerprint_hash = b.client_id 
        AND (b.expires_at IS NULL OR b.expires_at > %s)
    LEFT JOIN {$wpdb->prefix}arcanov_security_whitelist w ON f.client_ip = w.client_ip AND w.whitelist_type = 'ip'
    LEFT JOIN {$wpdb->prefix}arcanov_security_whitelist wf ON f.fingerprint_hash = wf.whitelist_value AND wf.whitelist_type = 'fingerprint'
    LEFT JOIN {$wpdb->prefix}arcanov_security_log l ON f.fingerprint_hash = l.client_id 
        AND l.created_at > DATE_SUB(%s, INTERVAL 24 HOUR)
    WHERE $where_sql
    GROUP BY f.fingerprint_hash
    ORDER BY f.last_seen DESC
    LIMIT 50
";

$current_time = current_time('mysql');
$all_params = array_merge([$current_time, $current_time], $query_params);

if (!empty($query_params)) {
    $clients = $wpdb->get_results($wpdb->prepare($clients_query, ...$all_params));
} else {
    $clients = $wpdb->get_results($wpdb->prepare($clients_query, $current_time, $current_time));
}

// Calculate statistics
$stats = [
    'total_clients' => $wpdb->get_var("SELECT COUNT(DISTINCT fingerprint_hash) FROM {$wpdb->prefix}arcanov_security_fingerprints"),
    'verified_clients' => $wpdb->get_var("SELECT COUNT(DISTINCT fingerprint_hash) FROM {$wpdb->prefix}arcanov_security_fingerprints WHERE request_count >= 5"),
    'banned_clients' => $wpdb->get_var($wpdb->prepare(
        "SELECT COUNT(DISTINCT client_id) FROM {$wpdb->prefix}arcanov_security_bans WHERE (expires_at IS NULL OR expires_at > %s)",
        current_time('mysql')
    )),
    'whitelisted_ips' => $wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->prefix}arcanov_security_whitelist"),
];

?>

<div class="wrap arcanov-security-admin">
    <h1>
        <span class="dashicons dashicons-groups"></span>
        Client Management
        <span class="title-subtitle">Advanced client analytics & management</span>
    </h1>
    
    <!-- Statistics Dashboard -->
    <div class="client-stats-grid">
        <div class="stat-card total">
            <div class="stat-icon">
                <span class="dashicons dashicons-admin-users"></span>
            </div>
            <div class="stat-content">
                <h3><?php echo number_format($stats['total_clients']); ?></h3>
                <p>Total Clients</p>
            </div>
        </div>
        
        <div class="stat-card verified">
            <div class="stat-icon">
                <span class="dashicons dashicons-yes-alt"></span>
            </div>
            <div class="stat-content">
                <h3><?php echo number_format($stats['verified_clients']); ?></h3>
                <p>Verified</p>
            </div>
        </div>
        
        <div class="stat-card banned">
            <div class="stat-icon">
                <span class="dashicons dashicons-warning"></span>
            </div>
            <div class="stat-content">
                <h3><?php echo number_format($stats['banned_clients']); ?></h3>
                <p>Banned</p>
            </div>
        </div>
        
        <div class="stat-card whitelisted">
            <div class="stat-icon">
                <span class="dashicons dashicons-shield"></span>
            </div>
            <div class="stat-content">
                <h3><?php echo number_format($stats['whitelisted_ips']); ?></h3>
                <p>Whitelisted</p>
            </div>
        </div>
    </div>
    
    <!-- Filters -->
    <div class="client-filters">
        <form method="get" class="filter-form">
            <input type="hidden" name="page" value="arcanov-security-clients">
            
            <div class="filter-group">
                <label>Status:</label>
                <select name="status">
                    <option value="all" <?php selected($status_filter, 'all'); ?>>All Clients</option>
                    <option value="clean" <?php selected($status_filter, 'clean'); ?>>Clean (No Bans)</option>
                    <option value="banned" <?php selected($status_filter, 'banned'); ?>>Currently Banned</option>
                </select>
            </div>
            
            <div class="filter-group">
                <label>Verification:</label>
                <select name="verification">
                    <option value="all" <?php selected($verification_filter, 'all'); ?>>All</option>
                    <option value="verified" <?php selected($verification_filter, 'verified'); ?>>Verified Only</option>
                    <option value="unverified" <?php selected($verification_filter, 'unverified'); ?>>Unverified Only</option>
                </select>
            </div>
            
            <button type="submit" class="button">Apply Filters</button>
            
            <?php if ($status_filter !== 'all' || $verification_filter !== 'all') : ?>
                <a href="?page=arcanov-security-clients" class="button">Clear Filters</a>
            <?php endif; ?>
        </form>
    </div>
    
    <!-- Client Management Table -->
    <div class="client-management-panel">
        <div class="panel-header">
            <h2>Client Analytics</h2>
            <span class="client-count"><?php echo count($clients); ?> clients shown</span>
        </div>
        
        <div class="panel-content">
            <table class="wp-list-table widefat fixed striped client-table">
                <thead>
                    <tr>
                        <th style="width: 200px;">Client Fingerprint</th>
                        <th style="width: 120px;">IP Address</th>
                        <th style="width: 100px;">Status</th>
                        <th style="width: 100px;">Verification</th>
                        <th style="width: 140px;">Activity</th>
                        <th style="width: 130px;">Time to Decay</th>
                        <th style="width: 150px;">Last Seen</th>
                        <th style="width: 200px;">Actions</th>
                    </tr>
                </thead>
                <tbody>
                    <?php if (empty($clients)) : ?>
                        <tr>
                            <td colspan="8" class="no-clients">
                                <span class="dashicons dashicons-search"></span>
                                <p>No clients found matching your filters.</p>
                            </td>
                        </tr>
                    <?php else : ?>
                        <?php foreach ($clients as $client) : ?>
                            <?php
                            // Determine status
                            $is_banned = !empty($client->ban_level);
                            $is_whitelisted = !empty($client->is_whitelisted);
                            $is_verified = ($client->request_count >= 5);
                            
                            // NEW: Calculate additional stats
                            $client->max_hits_per_minute = calculate_max_hits_per_minute($client->client_id);  
                            $client->time_to_decay = $is_banned ? calculate_time_to_decay($client) : null;
                            
                            // Ban status
                            if ($is_banned) {
                                $status_class = 'banned';
                                $status_text = 'Level ' . $client->ban_level . ' Ban';
                                $status_icon = '🚫';
                            } elseif ($is_whitelisted) {
                                $status_class = 'whitelisted';
                                $status_text = 'Whitelisted';
                                $status_icon = '✅';
                            } else {
                                $status_class = 'clean';
                                $status_text = 'Clean';
                                $status_icon = '🟢';
                            }
                            ?>
                            <tr class="client-row <?php echo esc_attr($status_class); ?>">
                                <td class="client-fingerprint">
                                    <code><?php echo esc_html(substr($client->client_id, 0, 16)); ?>...</code>
                                    <div class="client-meta">
                                        <small>First seen: <?php echo esc_html(date('M j, H:i', strtotime($client->first_seen))); ?></small>
                                    </div>
                                </td>
                                
                                <td class="client-ip">
                                    <code><?php echo esc_html($client->client_ip); ?></code>
                                </td>
                                
                                <td class="client-status">
                                    <span class="status-badge <?php echo esc_attr($status_class); ?>">
                                        <?php echo $status_icon; ?> <?php echo esc_html($status_text); ?>
                                    </span>
                                    
                                    <?php if ($is_banned && $client->ban_expires_at) : ?>
                                        <div class="ban-timer">
                                            <?php
                                            $expires = strtotime($client->ban_expires_at);
                                            $now = current_time('timestamp');
                                            if ($expires > $now) {
                                                $time_left = human_time_diff($now, $expires);
                                                echo '<small>' . esc_html($time_left . ' left') . '</small>';
                                            }
                                            ?>
                                        </div>
                                    <?php endif; ?>
                                </td>
                                
                                <td class="client-verification">
                                    <?php if ($is_verified) : ?>
                                        <span class="verification-badge verified">✓ Verified</span>
                                    <?php else : ?>
                                        <span class="verification-badge unverified">⚠ Unverified</span>
                                    <?php endif; ?>
                                </td>
                                
                                <td class="client-activity">
                                    <div class="activity-summary">
                                        <div class="activity-row">
                                            <strong><?php echo number_format($client->request_count); ?></strong> total requests
                                        </div>
                                        <div class="activity-row">
                                            <small><?php echo number_format($client->recent_events); ?> recent events</small>
                                        </div>
                                        <div class="activity-row max-hits">
                                            <small title="Maximum requests per minute (all time)">
                                                <strong><?php echo $client->max_hits_per_minute; ?></strong> / min
                                            </small>
                                        </div>
                                    </div>
                                </td>
                                
                                <td class="client-decay">
                                    <?php if ($is_banned && $client->time_to_decay !== null) : ?>
                                        <div class="decay-timer">
                                            <?php if ($client->time_to_decay > 0) : ?>
                                                <?php
                                                $decay_time = $client->time_to_decay;
                                                if ($decay_time < 3600) {
                                                    // Less than 1 hour - show minutes
                                                    $minutes = ceil($decay_time / 60);
                                                    echo '<span class="decay-countdown">' . $minutes . 'm</span>';
                                                    echo '<small> to Level ' . max(1, $client->ban_level - 1) . '</small>';
                                                } elseif ($decay_time < 86400) {
                                                    // Less than 24 hours - show hours  
                                                    $hours = ceil($decay_time / 3600);
                                                    echo '<span class="decay-countdown">' . $hours . 'h</span>';
                                                    echo '<small> to Level ' . max(1, $client->ban_level - 1) . '</small>';
                                                } else {
                                                    // 24+ hours - show days
                                                    $days = ceil($decay_time / 86400);
                                                    echo '<span class="decay-countdown">' . $days . 'd</span>';
                                                    echo '<small> to Level ' . max(1, $client->ban_level - 1) . '</small>';
                                                }
                                                ?>
                                            <?php else : ?>
                                                <span class="decay-ready">Ready to decay!</span>
                                                <small>to Level <?php echo max(1, $client->ban_level - 1); ?></small>
                                            <?php endif; ?>
                                        </div>
                                    <?php elseif ($client->ban_level >= 7) : ?>
                                        <span class="no-decay">No decay</span>
                                        <small>Permanent</small>
                                    <?php else : ?>
                                        <span class="no-ban">No ban</span>
                                    <?php endif; ?>
                                </td>
                                
                                <td class="client-last-seen">
                                    <?php echo esc_html(human_time_diff(strtotime($client->last_seen), current_time('timestamp'))); ?> ago
                                </td>
                                
                                <td class="client-actions">
                                    <div class="action-buttons">
                                        <button class="button button-small button-primary view-details" 
                                                data-client-id="<?php echo esc_attr($client->client_id); ?>">
                                            📊 Details
                                        </button>
                                        
                                        <?php if ($is_banned) : ?>
                                            <form method="post" style="display: inline;">
                                                <?php wp_nonce_field('arcanov_security_client_action'); ?>
                                                <input type="hidden" name="client_id" value="<?php echo esc_attr($client->client_id); ?>">
                                                <button type="submit" name="unban_client" class="button button-small button-secondary">
                                                    🔓 Unban
                                                </button>
                                            </form>
                                        <?php endif; ?>
                                        
                                        <?php if (!$is_whitelisted) : ?>
                                            <form method="post" style="display: inline;">
                                                <?php wp_nonce_field('arcanov_security_client_action'); ?>
                                                <input type="hidden" name="client_ip" value="<?php echo esc_attr($client->client_ip); ?>">
                                                <input type="hidden" name="client_id" value="<?php echo esc_attr($client->client_id); ?>">
                                                <button type="submit" name="add_to_whitelist" class="button button-small">
                                                    ✅ Whitelist
                                                </button>
                                            </form>
                                        <?php endif; ?>
                                    </div>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                </tbody>
            </table>
        </div>
    </div>
</div>


<?php
/**
 * Calculate max hits per minute (ALL TIME)
 */
function calculate_max_hits_per_minute($client_id) {
    global $wpdb;
    
    $hits_per_minute = $wpdb->get_results($wpdb->prepare("
        SELECT COUNT(*) as hits
        FROM {$wpdb->prefix}arcanov_security_log 
        WHERE client_id = %s 
        GROUP BY DATE_FORMAT(created_at, '%%Y-%%m-%%d %%H:%%i:00')
        ORDER BY hits DESC
        LIMIT 1
    ", $client_id));
    
    return !empty($hits_per_minute) ? (int) $hits_per_minute[0]->hits : 0;
}

/**
 * Calculate time until ban level decays
 */
function calculate_time_to_decay($client) {
    if (!$client->ban_level || !$client->ban_created_at) {
        return null;
    }
    
    $ban_ladder = [
        1 => 120,      // 2 minutes
        2 => 300,      // 5 minutes
        3 => 900,      // 15 minutes
        4 => 10800,    // 3 hours
        5 => 86400,    // 24 hours
        6 => 2592000,  // 30 days
        7 => null      // Permanent
    ];
    
    $ban_level = (int) $client->ban_level;
    $ban_reason = $client->ban_reason;
    $ban_created = strtotime($client->ban_created_at);
    $current_time = current_time('timestamp');
    $time_since_ban = $current_time - $ban_created;
    
    // Security threats = 24h decay, others = 2x ban duration
    $security_threats = ['sql_injection', 'xss_attempt', 'path_traversal', 'command_injection', 'threat_detected'];
    
    if (in_array($ban_reason, $security_threats)) {
        $decay_time = 86400; // 24 hours
    } else {
        $ban_duration = $ban_ladder[$ban_level] ?? 120;
        $decay_time = $ban_duration * 2;
    }
    
    $time_remaining = $decay_time - $time_since_ban;
    return max(0, $time_remaining);
}
?>

<style>
.title-subtitle {
    font-size: 14px;
    font-weight: normal;
    color: #666;
    margin-left: 10px;
}

.client-stats-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
    gap: 20px;
    margin: 20px 0;
}

.stat-card {
    background: #fff;
    border: 1px solid #ccd0d4;
    border-radius: 8px;
    padding: 20px;
    display: flex;
    align-items: center;
    gap: 15px;
    box-shadow: 0 2px 4px rgba(0,0,0,0.05);
}

.stat-card.total .stat-icon { background: #2271b1; color: #fff; }
.stat-card.verified .stat-icon { background: #00a32a; color: #fff; }
.stat-card.banned .stat-icon { background: #d63638; color: #fff; }
.stat-card.whitelisted .stat-icon { background: #00a0d2; color: #fff; }

.stat-icon {
    width: 50px;
    height: 50px;
    border-radius: 50%;
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: 20px;
}

.stat-content h3 {
    margin: 0;
    font-size: 28px;
    font-weight: 600;
}

.stat-content p {
    margin: 5px 0 0;
    color: #666;
    font-size: 14px;
}

.client-filters {
    background: #f9f9f9;
    padding: 15px;
    border: 1px solid #ddd;
    border-radius: 6px;
    margin-bottom: 20px;
}

.filter-form {
    display: flex;
    align-items: center;
    gap: 20px;
    flex-wrap: wrap;
}

.filter-group {
    display: flex;
    align-items: center;
    gap: 8px;
}

.filter-group label {
    font-weight: 600;
    color: #333;
}

.client-management-panel {
    background: #fff;
    border: 1px solid #ccd0d4;
    border-radius: 8px;
}

.panel-header {
    padding: 15px 20px;
    border-bottom: 1px solid #ddd;
    background: #f9f9f9;
    display: flex;
    justify-content: space-between;
    align-items: center;
}

.panel-header h2 {
    margin: 0;
    font-size: 18px;
}

.client-count {
    color: #666;
    font-size: 14px;
}

.client-table .client-fingerprint code {
    font-weight: 600;
    background: #f0f0f0;
    padding: 3px 6px;
    border-radius: 3px;
}

.client-meta small {
    color: #666;
}

.status-badge {
    display: inline-block;
    padding: 4px 10px;
    border-radius: 12px;
    font-size: 12px;
    font-weight: 600;
    white-space: nowrap;
}

.status-badge.clean { background: #e7f5e7; color: #2e7d2e; }
.status-badge.banned { background: #fdeaea; color: #d63638; }
.status-badge.whitelisted { background: #e7f2fa; color: #135e96; }

.verification-badge {
    display: inline-block;
    padding: 3px 8px;
    border-radius: 10px;
    font-size: 11px;
    font-weight: 600;
}

.verification-badge.verified { background: #e7f5e7; color: #2e7d2e; }
.verification-badge.unverified { background: #fff3cd; color: #856404; }

.action-buttons {
    display: flex;
    gap: 5px;
    flex-wrap: wrap;
}

.action-buttons .button {
    font-size: 11px;
    padding: 3px 8px;
    height: auto;
}

.ban-timer small {
    color: #d63638;
    font-weight: 600;
}

/* NEW STYLES FOR ENHANCED FEATURES */
.activity-row {
    margin: 2px 0;
    line-height: 1.2;
}

/* .activity-row.max-hits strong {
    color: #d63638;
} */

.decay-timer {
    /* text-align: center; */
}

.decay-countdown {
    font-weight: bold;
    /* color: #ffb900; */
}

.decay-ready {
    font-weight: bold;
    color: #46b450;
}

.no-decay {
    color: #999;
    font-style: italic;
}

.no-ban {
    color: #999;
    font-style: italic;
}

.no-clients {
    text-align: center;
    padding: 60px 20px;
    color: #666;
}

.no-clients .dashicons {
    font-size: 48px;
    margin-bottom: 10px;
    opacity: 0.5;
}

@media (max-width: 1200px) {
    .client-stats-grid {
        grid-template-columns: repeat(2, 1fr);
    }
}

@media (max-width: 782px) {
    .client-stats-grid {
        grid-template-columns: 1fr;
    }
    
    .filter-form {
        flex-direction: column;
        align-items: stretch;
    }
    
    .action-buttons {
        flex-direction: column;
    }
}

/* CLIENT DETAILS MODAL */
.client-details-modal {
    max-width: 900px !important;
    width: 95% !important;
    max-height: 90vh !important;
}

.client-details-modal .modal-body {
    max-height: 70vh;
    overflow-y: auto;
}

.client-info-section, .ip-history-section, .security-timeline-section {
    margin-bottom: 30px;
    padding-bottom: 20px;
    border-bottom: 1px solid #e5e5e5;
}

.client-info-section:last-child, .ip-history-section:last-child, .security-timeline-section:last-child {
    border-bottom: none;
}

.client-info-section h3, .ip-history-section h3, .security-timeline-section h3 {
    margin: 0 0 15px 0;
    font-size: 18px;
    color: #1d2327;
    display: flex;
    align-items: center;
    gap: 10px;
}

.client-info-section h3::before { content: "👤"; }
.ip-history-section h3::before { content: "🌐"; }
.security-timeline-section h3::before { content: "🛡️"; }

.info-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
    gap: 15px;
}

.info-grid > div {
    padding: 10px;
    background: #f8f9fa;
    border-radius: 4px;
}

.ip-history-list {
    max-height: 200px;
    overflow-y: auto;
}

.ip-entry {
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding: 8px 12px;
    margin-bottom: 5px;
    background: #f8f9fa;
    border-radius: 4px;
}

.ip-dates {
    font-size: 12px;
    color: #666;
}

.timeline-container {
    max-height: 500px;
    overflow-y: auto;
}

.timeline-event {
    background: #fff;
    border: 1px solid #e5e5e5;
    border-radius: 6px;
    margin-bottom: 15px;
    overflow: hidden;
}

.timeline-event.critical { border-left: 4px solid #dc3232; }
.timeline-event.high { border-left: 4px solid #ff8800; }
.timeline-event.medium { border-left: 4px solid #ffb900; }
.timeline-event.low { border-left: 4px solid #00a0d2; }
.timeline-event.info { border-left: 4px solid #46b450; }

.event-header {
    padding: 15px;
    background: #f8f9fa;
    display: flex;
    align-items: center;
    gap: 15px;
    flex-wrap: wrap;
}

.event-type {
    font-weight: 600;
    color: #1d2327;
}

.event-time {
    font-size: 12px;
    color: #666;
    font-family: monospace;
}

.event-message {
    padding: 15px;
    color: #333;
}

.threat-details {
    padding: 15px;
    background: #f9f9f9;
    border-top: 1px solid #e5e5e5;
}

.threat-details h4 {
    margin: 0 0 10px 0;
    font-size: 16px;
    color: #dc3232;
}

.threat-info {
    margin-bottom: 15px;
    line-height: 1.6;
}

.payload-section, .headers-section {
    margin-top: 15px;
}

.payload-section h5, .headers-section h5 {
    margin: 0 0 8px 0;
    font-size: 14px;
    font-weight: 600;
    color: #1d2327;
}

.payload-content, .headers-content {
    background: #2d2d2d;
    color: #f8f8f2;
    padding: 15px;
    border-radius: 4px;
    overflow: auto;
    max-height: 200px;
    font-size: 12px;
    line-height: 1.4;
    margin: 0;
    word-break: break-all;
}

.no-events {
    text-align: center;
    padding: 40px;
    color: #666;
    font-style: italic;
}

.spinner {
    border: 4px solid #f3f3f3;
    border-top: 4px solid #2271b1;
    border-radius: 50%;
    width: 40px;
    height: 40px;
    animation: spin 1s linear infinite;
    margin: 0 auto;
}

@keyframes spin {
    0% { transform: rotate(0deg); }
    100% { transform: rotate(360deg); }
}
</style>

<script>
jQuery(document).ready(function($) {
    // Confirm actions
    $('.action-buttons form').on('submit', function() {
        const action = $(this).find('button[type="submit"]').text().trim();
        return confirm(`Are you sure you want to ${action.toLowerCase()} this client?`);
    });
    
    // Details button - open modal
    $('.view-details').on('click', function() {
        const clientId = $(this).data('client-id');
        openClientDetailsModal(clientId);
    });
    
    // Close modal functionality
    $(document).on('click', '.close-modal, .modal-backdrop', function() {
        $('#client-details-modal').remove();
    });
    
    // ESC key to close modal
    $(document).on('keyup', function(e) {
        if (e.key === 'Escape') {
            $('#client-details-modal').remove();
        }
    });

    function openClientDetailsModal(clientId) {
        // Show loading modal first
        const loadingModal = `
            <div id="client-details-modal" style="display: block;">
                <div class="modal-backdrop"></div>
                <div class="modal-content">
                    <div class="modal-header">
                        <h2>Client Details</h2>
                        <button type="button" class="close-modal">&times;</button>
                    </div>
                    <div class="modal-body">
                        <div style="text-align: center; padding: 40px;">
                            <div class="spinner"></div>
                            <p>Loading client details...</p>
                        </div>
                    </div>
                </div>
            </div>
        `;
        $('body').append(loadingModal);
        
        // Fetch client details via AJAX
        $.ajax({
            url: '<?php echo admin_url("admin-ajax.php"); ?>',
            method: 'POST',
            data: {
                action: 'arcanov_get_client_details',
                nonce: '<?php echo wp_create_nonce("arcanov_client_details"); ?>',
                client_id: clientId
            },
            success: function(response) {
                if (response.success) {
                    showClientDetailsModal(response.data);
                } else {
                    showError('Failed to load client details: ' + response.data);
                }
            },
            error: function() {
                showError('Network error occurred while loading client details.');
            }
        });
    }
    
    function showClientDetailsModal(data) {
        let modalContent = `
            <div id="client-details-modal" style="display: block;">
                <div class="modal-backdrop"></div>
                <div class="modal-content client-details-modal">
                    <div class="modal-header">
                        <h2>Client Details - ${data.fingerprint_hash.substring(0, 16)}...</h2>
                        <button type="button" class="close-modal">&times;</button>
                    </div>
                    <div class="modal-body">
                        <!-- Client Info Section -->
                        <div class="client-info-section">
                            <h3>Client Information</h3>
                            <div class="info-grid">
                                <div><strong>Fingerprint:</strong> <code>${data.fingerprint_hash}</code></div>
                                <div><strong>Current IP:</strong> <code>${data.current_ip}</code></div>
                                <div><strong>First Seen:</strong> ${data.first_seen}</div>
                                <div><strong>Last Seen:</strong> ${data.last_seen}</div>
                                <div><strong>Total Requests:</strong> ${data.request_count}</div>
                            </div>
                        </div>
                        
                        <!-- IP History Section -->
                        <div class="ip-history-section">
                            <h3>IP History</h3>
                            <div class="ip-history-list">`;
        
        data.ip_history.forEach(ip => {
            modalContent += `
                                <div class="ip-entry">
                                    <code>${ip.ip}</code> 
                                    <span class="ip-dates">${ip.first_seen} - ${ip.last_seen}</span>
                                </div>`;
        });
        
        modalContent += `
                            </div>
                        </div>
                        
                        <!-- Security Events Timeline -->
                        <div class="security-timeline-section">
                            <h3>Security Events Timeline</h3>
                            <div class="timeline-container">`;
        
        if (data.security_events.length === 0) {
            modalContent += '<p class="no-events">No security events found for this client.</p>';
        } else {
            data.security_events.forEach(event => {
                modalContent += `
                                <div class="timeline-event ${event.severity}">
                                    <div class="event-header">
                                        <span class="event-type">${event.event_type_display}</span>
                                        <span class="event-time">${event.created_at}</span>
                                        <span class="severity-badge severity-${event.severity}">${event.severity}</span>
                                    </div>
                                    <div class="event-message">${event.message}</div>`;
                
                if (event.threat_details) {
                    modalContent += `
                                    <div class="threat-details">
                                        <h4>Threat Details</h4>
                                        <div class="threat-info">
                                            <strong>Parameter:</strong> <code>${event.threat_details.parameter_name}</code><br>
                                            <strong>Method:</strong> ${event.threat_details.request_method}<br>
                                            <strong>Pattern:</strong> <code>${event.threat_details.matched_patterns.pattern}</code>
                                        </div>
                                        <div class="payload-section">
                                            <h5>Full Payload:</h5>
                                            <pre class="payload-content">${event.threat_details.full_payload}</pre>
                                        </div>
                                        <div class="headers-section">
                                            <h5>Request Headers:</h5>
                                            <pre class="headers-content">${JSON.stringify(event.threat_details.request_headers, null, 2)}</pre>
                                        </div>
                                    </div>`;
                }
                
                modalContent += '</div>';
            });
        }
        
        modalContent += `
                            </div>
                        </div>
                    </div>
                </div>
            </div>
        `;
        
        // Remove existing modal and add new one
        $('#client-details-modal').remove();
        $('body').append(modalContent);
    }
    
    function showError(message) {
        $('#client-details-modal .modal-body').html(`
            <div style="text-align: center; padding: 40px;">
                <span class="dashicons dashicons-warning" style="font-size: 48px; color: #dc3232;"></span>
                <p style="color: #dc3232; margin-top: 10px;">${message}</p>
            </div>
        `);
    }
});
</script>