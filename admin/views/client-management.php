<?php
/**
 * Client Management View - NEW DASHBOARD
 */

// Pagination parameters
$per_page = isset($_GET['per_page']) ? (int)$_GET['per_page'] : 50;
$per_page = in_array($per_page, [2, 5, 10, 20, 50, 100]) ? $per_page : 50; // Added test values
$current_page = isset($_GET['paged']) ? max(1, (int)$_GET['paged']) : 1;
$offset = ($current_page - 1) * $per_page;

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
        // Log admin action
        Arcanov_Security_Logger::log(
            'admin_whitelist_added',
            'Fingerprint added to whitelist from Client Management',
            'info',
            [
                'admin_user_id' => get_current_user_id(),
                'admin_username' => wp_get_current_user()->user_login,
                'admin_display_name' => wp_get_current_user()->display_name,
                'whitelist_type' => 'fingerprint',
                'whitelist_value' => $client_id,
                'client_ip' => $client_ip,
                'reason' => 'Added from Client Management - Trusted device',
                'whitelist_id' => $result
            ]
        );
        
        echo '<div class="notice notice-success is-dismissible"><p>Client fingerprint added to whitelist successfully.</p></div>';
    } else {
        echo '<div class="notice notice-error is-dismissible"><p>Failed to add fingerprint to whitelist: ' . $result->get_error_message() . '</p></div>';
    }
}

// Handle manual ban action
if (isset($_POST['manual_ban']) && check_admin_referer('arcanov_security_manual_ban')) {
    $ban_scope = sanitize_text_field($_POST['ban_scope']); // client, ip
    $ban_duration = sanitize_text_field($_POST['ban_duration']); // permanent or temporary level
    $ban_reason = sanitize_textarea_field($_POST['ban_reason']);
    $block_type = sanitize_text_field($_POST['block_type']); // endpoint or full
    $client_id = sanitize_text_field($_POST['client_id']);
    $client_ip = sanitize_text_field($_POST['client_ip']);
    
    // Determine banned_value and client_id based on scope
    switch ($ban_scope) {
        case 'ip':
            $banned_value = $client_ip;
            $ban_client_id = null; // IP bans don't belong to specific client
            break;
        case 'client':
        default:
            $banned_value = $client_id;
            $ban_client_id = $client_id; // Client ban belongs to this client
            break;
    }
    
    // Determine ban level
    if ($ban_duration === 'permanent') {
        $ban_level = Arcanov_Security_IP_Blocker::get_max_level(); // Dynamic max level
    } else {
        $ban_level = intval($ban_duration); // Temporary level from ban_ladder
    }
    
    // Get ban ladder from Settings Manager (single source of truth)
    require_once ARCANOV_SECURITY_PATH . 'admin/class-settings-manager.php';
    $ban_ladder = Arcanov_Security_Settings_Manager::DEFAULTS['ban_ladder'];
    $max_level = Arcanov_Security_IP_Blocker::get_max_level();
    
    global $wpdb;
    
    // Calculate expiry
    if ($ban_level >= $max_level) {
        $ban_type = 'permanent';
        $expires_at = null;
    } else {
        $ban_type = 'temporary';
        $duration = $ban_ladder[$ban_level];
        $current_wp_timestamp = current_time('timestamp');
        $expires_at = date('Y-m-d H:i:s', $current_wp_timestamp + $duration);
    }
    
    // Check if there's already an active ban for this scope/value combination
    $existing_ban = $wpdb->get_row($wpdb->prepare(
        "SELECT id, ban_level FROM {$wpdb->prefix}arcanov_security_bans 
         WHERE banned_value = %s AND ban_scope = %s 
         AND (expires_at IS NULL OR expires_at > %s)
         ORDER BY created_at DESC LIMIT 1",
        $banned_value, $ban_scope, current_time('mysql')
    ));
    
    if ($existing_ban) {
        // UPDATE existing ban
        $result = $wpdb->update(
            $wpdb->prefix . 'arcanov_security_bans',
            [
                'ban_type' => $ban_type,
                'ban_level' => $ban_level,
                'reason' => 'manual_admin_ban',
                'ban_reason' => $ban_reason,
                'action_type' => 'manual_ban_update',
                'expires_at' => $expires_at,
                'created_at' => current_time('mysql'), // Update timestamp
                'block_type' => $block_type,
                'created_by' => get_current_user_id(),
                'user_agent' => isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field($_SERVER['HTTP_USER_AGENT']) : ''
            ],
            ['id' => $existing_ban->id],
            [
                '%s', '%d', '%s', '%s', '%s', '%s', '%s', '%s', '%d', '%s'
            ],
            ['%d']
        );
        
        $action_type = 'updated';
        $previous_level = $existing_ban->ban_level;
    } else {
        // INSERT new ban
        $result = $wpdb->insert(
            $wpdb->prefix . 'arcanov_security_bans',
            [
                'client_id' => $ban_client_id,
                'client_ip' => $client_ip,
                'fingerprint_hash' => $client_id,
                'ban_type' => $ban_type,
                'ban_level' => $ban_level,
                'reason' => 'manual_admin_ban',
                'ban_reason' => $ban_reason,
                'action_type' => 'manual_ban',
                'expires_at' => $expires_at,
                'created_at' => current_time('mysql'),
                'block_type' => $block_type,
                'ban_scope' => $ban_scope,
                'banned_value' => $banned_value,
                'created_by' => get_current_user_id(),
                'user_agent' => isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field($_SERVER['HTTP_USER_AGENT']) : ''
            ],
            [
                '%s', '%s', '%s', '%s', '%d', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%d', '%s'
            ]
        );
        
        $action_type = 'created';
        $previous_level = null;
    }
    
    if ($result !== false) {
        // Log admin action with update/create context
        Arcanov_Security_Logger::log(
            'admin_manual_ban',
            "Manual ban {$action_type} via Client Management",
            'info',
            [
                'admin_user_id' => get_current_user_id(),
                'admin_username' => wp_get_current_user()->user_login,
                'admin_display_name' => wp_get_current_user()->display_name,
                'action_type' => $action_type, // 'created' or 'updated'
                'previous_level' => $previous_level,
                'ban_scope' => $ban_scope,
                'banned_value' => $banned_value,
                'ban_level' => $ban_level,
                'ban_duration' => $ban_duration,
                'ban_reason' => $ban_reason,
                'client_id' => $client_id,
                'client_ip' => $client_ip
            ]
        );
        
        $scope_label = ucfirst($ban_scope);
        $duration_label = $ban_duration === 'permanent' ? 'Permanent' : "Level {$ban_level}";
        $action_label = $action_type === 'updated' ? 'updated' : 'applied';
        echo '<div class="notice notice-success is-dismissible"><p>Manual ban ' . $action_label . ' successfully! ' . $scope_label . ' banned with ' . $duration_label . ' restriction.</p></div>';
    } else {
        echo '<div class="notice notice-error is-dismissible"><p>Failed to apply manual ban. Please try again.</p></div>';
    }
}

// Get filter parameters
$status_filter = isset($_GET['status']) ? sanitize_text_field($_GET['status']) : 'all';
$verification_filter = isset($_GET['verification']) ? sanitize_text_field($_GET['verification']) : 'all';

// Get log retention setting for activity period (default 30 days)
$log_retention_days = (int) get_option('arcanov_security_log_retention_days', 30);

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
} elseif ($status_filter === 'whitelisted') {
    // Filter for whitelisted clients (IP or Fingerprint whitelist)
    $where_conditions[] = "(w.id IS NOT NULL OR wf.id IS NOT NULL)";
}

// Verification filter - now uses is_verified column
if ($verification_filter === 'verified') {
    $where_conditions[] = "f.is_verified = 1";
} elseif ($verification_filter === 'unverified') {
    $where_conditions[] = "f.is_verified = 0";
}

$where_sql = implode(' AND ', $where_conditions);

// Main client query - simplified with is_verified column
$clients_query = "
    SELECT 
        f.id as record_id,
        f.fingerprint_hash as client_id,
        f.session_id,
        f.client_ip,
        f.first_seen,
        f.last_seen,
        f.request_count,
        f.is_verified,
        f.fingerprint_data,
        b.ban_level,
        b.ban_type,
        b.reason as ban_reason,
        b.expires_at as ban_expires_at,
        b.created_at as ban_created_at,
        b.block_type,
        b.ban_scope,
        b.banned_value,
        w.id as is_whitelisted,
        wf.id as is_fingerprint_whitelisted,
        COUNT(CASE WHEN l.created_at > DATE_SUB(%s, INTERVAL %d DAY) THEN l.id END) as recent_events,
        -- Simplified max hits per minute (to be calculated in PHP if needed)
        0 as max_hits_per_minute,
        -- Additional info for unverified clients
        MAX(CASE WHEN l.event_type LIKE '%unverified%' THEN l.event_type END) as unverified_event_type,
        MAX(CASE WHEN l.event_type LIKE '%unverified%' THEN
            JSON_UNQUOTE(JSON_EXTRACT(l.event_data, '$.route'))
        END) as target_endpoint,
        MAX(CASE WHEN l.event_type LIKE '%unverified%' THEN
            JSON_UNQUOTE(JSON_EXTRACT(l.event_data, '$.channel'))
        END) as access_channel,
        MAX(l.user_agent) as user_agent,
        -- Unique IPs tracking
        GROUP_CONCAT(DISTINCT l.client_ip ORDER BY l.created_at DESC SEPARATOR ',') as unique_ips_raw,
        COUNT(DISTINCT l.client_ip) as total_unique_ips
    FROM {$wpdb->prefix}arcanov_security_fingerprints f
    LEFT JOIN (
        SELECT b1.*
        FROM {$wpdb->prefix}arcanov_security_bans b1
        INNER JOIN (
            SELECT client_id, MAX(created_at) as max_created_at
            FROM {$wpdb->prefix}arcanov_security_bans
            GROUP BY client_id
        ) b2 ON b1.client_id = b2.client_id AND b1.created_at = b2.max_created_at
    ) b ON f.fingerprint_hash = b.client_id
    LEFT JOIN {$wpdb->prefix}arcanov_security_whitelist w ON f.client_ip = w.whitelist_value AND w.whitelist_type = 'ip'
    LEFT JOIN {$wpdb->prefix}arcanov_security_whitelist wf ON f.fingerprint_hash = wf.whitelist_value AND wf.whitelist_type = 'fingerprint'
    LEFT JOIN {$wpdb->prefix}arcanov_security_log l ON f.fingerprint_hash = l.client_id
    WHERE $where_sql
    GROUP BY f.fingerprint_hash
    ORDER BY f.last_seen DESC
    LIMIT %d OFFSET %d
";

$current_time = current_time('mysql');
$all_params = array_merge([$current_time, $log_retention_days], $query_params, [$per_page, $offset]);

$clients = $wpdb->get_results($wpdb->prepare($clients_query, ...$all_params));
// if (!empty($query_params)) {
//     $clients = $wpdb->get_results($wpdb->prepare($clients_query, ...$all_params));
// } else {
//     $clients = $wpdb->get_results($wpdb->prepare($clients_query, $current_time, $log_retention_days, $current_time, $per_page, $offset));
// }

// // DEBUG: Log display query details
// error_log("PAGINATION DEBUG - Display Query Params: " . json_encode($all_params));
// error_log("PAGINATION DEBUG - Per Page: " . $per_page . ", Offset: " . $offset);
// error_log("PAGINATION DEBUG - SQL Query: " . $wpdb->last_query);

// // Safety check: ensure $clients is always an array
// if (!is_array($clients)) {
//     error_log("PAGINATION DEBUG - ERROR: \$clients is not an array, setting to empty array");
//     $clients = [];
// }

// ATOMIC CHANGE: Add domain resolution and user-agent extraction for each client
foreach ($clients as $client) {
    // DNS LOOKUP DISABLED - will be handled async via JavaScript
    $client->domain = null; // Will be populated async

    // Process unique IPs - last 20 + total counter
    $client->unique_ips = [];
    $client->total_unique_ips = (int) ($client->total_unique_ips ?? 0);
    if (!empty($client->unique_ips_raw)) {
        $all_ips = array_filter(array_unique(explode(',', $client->unique_ips_raw)));
        $client->unique_ips = array_slice($all_ips, 0, 20); // Last 20 IPs
        // If query returned accurate count, use it; otherwise count from array
        if ($client->total_unique_ips === 0) {
            $client->total_unique_ips = count($all_ips);
        }
    }
    unset($client->unique_ips_raw); // Clean up raw data

    // Extract user-agent from fingerprint_data
    $client->user_agent_display = null;
    $client->browser_name = null;
    $client->browser_version = null;
    $client->os = null;
    $client->os_version = null;
    $client->last_url = null;
    $client->last_method = null;

    if ($client->fingerprint_data) {
        $fingerprint_data = json_decode($client->fingerprint_data, true);
        $ua = $fingerprint_data['last_user_agent'] ?? $fingerprint_data['user_agent'] ?? $fingerprint_data['userAgent'] ?? null;

        // browserName/browserVersion are legacy keys — new records use browser_name/browser_version
        $client->browser_name = $fingerprint_data['browser_name'] ?? $fingerprint_data['browserName'] ?? null; // browserName for older versions
        $client->browser_version = $fingerprint_data['browser_version'] ?? $fingerprint_data['browserVersion'] ?? null; // browserVersion for older versions
        
        $client->last_url = $fingerprint_data['last_url'] ?? null;
        $client->last_method = $fingerprint_data['last_method'] ?? null;
        $client->badges = $fingerprint_data['badges'] ?? [];

        // Parse OS from UA
        if ($ua) {
            $os_info = parse_os_from_ua($ua);
            if ($os_info) {
                $client->os = $os_info['os'];
                $client->os_version = $os_info['os_version'];
            }

            // Shorten long user agents
            if (strlen($ua) > 50) {
                $ua = substr($ua, 0, 47) . '...';
            }
            $client->user_agent_display = $ua;
        }
    }
}

// Get total count for pagination - create identical query structure
$count_query = "
    SELECT COUNT(DISTINCT f.fingerprint_hash)
    FROM {$wpdb->prefix}arcanov_security_fingerprints f
    LEFT JOIN (
        SELECT b1.*
        FROM {$wpdb->prefix}arcanov_security_bans b1
        INNER JOIN (
            SELECT client_id, MAX(created_at) as max_created_at
            FROM {$wpdb->prefix}arcanov_security_bans
            GROUP BY client_id
        ) b2 ON b1.client_id = b2.client_id AND b1.created_at = b2.max_created_at
    ) b ON f.fingerprint_hash = b.client_id
    LEFT JOIN {$wpdb->prefix}arcanov_security_whitelist w ON f.client_ip = w.whitelist_value AND w.whitelist_type = 'ip'
    LEFT JOIN {$wpdb->prefix}arcanov_security_whitelist wf ON f.fingerprint_hash = wf.whitelist_value AND wf.whitelist_type = 'fingerprint'
    LEFT JOIN {$wpdb->prefix}arcanov_security_log l ON f.fingerprint_hash = l.client_id
    WHERE $where_sql
";

// // Debug: Log the count query and conditions
// error_log("PAGINATION DEBUG - Count Query: " . $count_query);
// error_log("PAGINATION DEBUG - WHERE SQL: " . $where_sql);
// error_log("PAGINATION DEBUG - Query Params: " . json_encode($query_params));

// Count query doesn't use $current_time or $log_retention_days in WHERE clause
// Only pass actual query params if they exist
if (!empty($query_params)) {
    $total_clients = $wpdb->get_var($wpdb->prepare($count_query, ...$query_params));
} else {
    // No placeholders in count query when no filters - don't use prepare()
    $total_clients = $wpdb->get_var($count_query);
}

// error_log("PAGINATION DEBUG - Total Clients Count: " . $total_clients);
// error_log("PAGINATION DEBUG - Actual Records Returned: " . (is_array($clients) ? count($clients) : 0));

// Calculate pagination info
$total_pages = ceil($total_clients / $per_page);
$showing_start = $offset + 1;
$showing_end = min($offset + $per_page, $total_clients);

// Calculate statistics
$stats = [
    'total_clients' => $wpdb->get_var("SELECT COUNT(DISTINCT fingerprint_hash) FROM {$wpdb->prefix}arcanov_security_fingerprints"),
    'verified_clients' => $wpdb->get_var("SELECT COUNT(DISTINCT fingerprint_hash) FROM {$wpdb->prefix}arcanov_security_fingerprints WHERE is_verified = 1"),
    'banned_clients' => $wpdb->get_var($wpdb->prepare(
        "SELECT COUNT(DISTINCT client_id) FROM {$wpdb->prefix}arcanov_security_bans WHERE (expires_at IS NULL OR expires_at > %s)",
        current_time('mysql')
    )),
    'whitelisted_clients' => $wpdb->get_var("
        SELECT COUNT(DISTINCT f.fingerprint_hash) 
        FROM {$wpdb->prefix}arcanov_security_fingerprints f
        LEFT JOIN {$wpdb->prefix}arcanov_security_whitelist w ON f.client_ip = w.whitelist_value AND w.whitelist_type = 'ip'
        LEFT JOIN {$wpdb->prefix}arcanov_security_whitelist wf ON f.fingerprint_hash = wf.whitelist_value AND wf.whitelist_type = 'fingerprint'
        WHERE w.id IS NOT NULL OR wf.id IS NOT NULL
    "),
];

?>

<div class="wrap arcanov-security-admin">
    <h1>
        <span class="dashicons dashicons-groups"></span>
        Client Management
        <span class="title-subtitle"></span>
    </h1>
    
    <!-- Statistics Dashboard -->
    <div class="client-stats-grid">
        <a href="<?php echo admin_url('admin.php?page=arcanov-security-clients&status=all&verification=all'); ?>" class="stat-card total">
            <div class="stat-icon">
                <span class="dashicons dashicons-admin-users"></span>
            </div>
            <div class="stat-content">
                <h3><?php echo number_format($stats['total_clients']); ?></h3>
                <p>Total Clients</p>
            </div>
        </a>
        
        <a href="<?php echo admin_url('admin.php?page=arcanov-security-clients&status=all&verification=verified'); ?>" class="stat-card verified">
            <div class="stat-icon">
                <span class="dashicons dashicons-yes-alt"></span>
            </div>
            <div class="stat-content">
                <h3><?php echo number_format($stats['verified_clients']); ?></h3>
                <p>Verified</p>
            </div>
        </a>
        
        <a href="<?php echo admin_url('admin.php?page=arcanov-security-clients&status=banned&verification=all'); ?>" class="stat-card banned">
            <div class="stat-icon">
                <span class="dashicons dashicons-warning"></span>
            </div>
            <div class="stat-content">
                <h3><?php echo number_format($stats['banned_clients']); ?></h3>
                <p>Banned</p>
            </div>
        </a>
        
        <a href="<?php echo admin_url('admin.php?page=arcanov-security-clients&status=whitelisted&verification=all'); ?>" class="stat-card whitelisted">
            <div class="stat-icon">
                <span class="dashicons dashicons-shield"></span>
            </div>
            <div class="stat-content">
                <h3><?php echo number_format($stats['whitelisted_clients']); ?></h3>
                <p>Whitelisted</p>
            </div>
        </a>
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
                    <option value="whitelisted" <?php selected($status_filter, 'whitelisted'); ?>>Whitelisted</option>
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
        
        <!-- Pagination Controls (Top) -->
        <div class="panel-body">
            <div class="pagination-module">
                <div class="pagination-info">
                    <span>Showing <?php echo number_format($showing_start); ?>-<?php echo number_format($showing_end); ?> of <?php echo number_format($total_clients); ?> clients</span>
                </div>
                
                <?php if ($total_pages > 1): ?>
                <div class="pagination-controls">
                    <?php
                    // Previous page
                    if ($current_page > 1): ?>
                        <a href="?<?php echo http_build_query(array_merge($_GET, ['paged' => $current_page - 1])); ?>" class="button button-secondary">‹ Previous</a>
                    <?php endif; ?>
                    
                    <?php
                    // Page numbers
                    $start_page = max(1, $current_page - 2);
                    $end_page = min($total_pages, $current_page + 2);
                    
                    if ($start_page > 1): ?>
                        <a href="?<?php echo http_build_query(array_merge($_GET, ['paged' => 1])); ?>" class="button button-secondary">1</a>
                        <?php if ($start_page > 2): ?><span>...</span><?php endif; ?>
                    <?php endif; ?>
                    
                    <?php for ($i = $start_page; $i <= $end_page; $i++): ?>
                        <?php if ($i == $current_page): ?>
                            <span class="button button-primary"><?php echo $i; ?></span>
                        <?php else: ?>
                            <a href="?<?php echo http_build_query(array_merge($_GET, ['paged' => $i])); ?>" class="button button-secondary"><?php echo $i; ?></a>
                        <?php endif; ?>
                    <?php endfor; ?>
                    
                    <?php if ($end_page < $total_pages): ?>
                        <?php if ($end_page < $total_pages - 1): ?><span>...</span><?php endif; ?>
                        <a href="?<?php echo http_build_query(array_merge($_GET, ['paged' => $total_pages])); ?>" class="button button-secondary"><?php echo $total_pages; ?></a>
                    <?php endif; ?>
                    
                    <?php
                    // Next page  
                    if ($current_page < $total_pages): ?>
                        <a href="?<?php echo http_build_query(array_merge($_GET, ['paged' => $current_page + 1])); ?>" class="button button-secondary">Next ›</a>
                    <?php endif; ?>
                </div>
                <?php endif; ?>

                <div class="pagination-options">
                    <label for="per-page-select">Per page:</label>
                    <select id="per-page-select" onchange="changePage(1, this.value)">
                        <option value="2" <?php selected($per_page, 2); ?>>2 (test)</option>
                        <option value="5" <?php selected($per_page, 5); ?>>5 (test)</option>
                        <option value="10" <?php selected($per_page, 10); ?>>10 (test)</option>
                        <option value="20" <?php selected($per_page, 20); ?>>20</option>
                        <option value="50" <?php selected($per_page, 50); ?>>50</option>
                        <option value="100" <?php selected($per_page, 100); ?>>100</option>
                    </select>
                </div>
            </div>
        
            <div class="panel-content">
                <table class="wp-list-table widefat fixed striped client-table">
                    <thead>
                        <tr>
                            <th>Record ID</th>
                            <th>Client Fingerprint</th>
                            <th>IP Address</th>
                            <th>Status</th>
                            <th>Verification</th>
                            <th>Activity (last <?php echo $log_retention_days; ?> days)</th>
                            <th>Time to Decay</th>
                            <th>Origin</th>
                            <th>Last Seen</th>
                            <th>Actions</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php if (empty($clients)) : ?>
                            <tr>
                                <td colspan="9" class="no-clients">
                                    <span class="dashicons dashicons-search"></span>
                                    <p>No clients found matching your filters.</p>
                                </td>
                            </tr>
                        <?php else : ?>
                            <?php foreach ($clients as $client) : ?>
                                <?php
                                // Determine status - check if ban is currently active
                                $ban_is_active = false;
                                if (!empty($client->ban_level)) {
                                    // Permanent bans are always active
                                    if ($client->ban_type === 'permanent' || empty($client->ban_expires_at)) {
                                        $ban_is_active = true;
                                    }
                                    // Temporary bans: check if not yet expired
                                    elseif (!empty($client->ban_expires_at)) {
                                        $ban_is_active = (strtotime($client->ban_expires_at) > current_time('timestamp'));
                                    }
                                }
                                $is_banned = $ban_is_active;
                                
                                // error_log('DEBUG Client object' . print_r($client, true));

                                // Enhanced whitelist checking - check all types
                                $is_ip_whitelisted = !empty($client->is_whitelisted);
                                $is_fingerprint_whitelisted = !empty($client->is_fingerprint_whitelisted);
                                
                                // ANY type of whitelist counts as whitelisted
                                $is_whitelisted = $is_ip_whitelisted || $is_fingerprint_whitelisted;
                                
                                // Check actual verification status from database column
                                $is_verified = !empty($client->is_verified);
                                
                                // NEW: Calculate additional stats
                                $client->max_hits_per_minute = calculate_max_hits_per_minute($client->client_id);
                                // Calculate current ban level with decay applied (can be 0)
                                $client->current_ban_level = calculate_current_ban_level($client);
                                // Calculate time to decay if client has ban_level (even if ban expired)
                                $client->time_to_decay = calculate_time_to_decay($client);
                                
                                // Check for bans affecting this client (IP/client) 
                                $affecting_ban = check_full_ban_for_client($client);
                                $is_affected_by_ban = $affecting_ban !== null;
                                
                                // Enhanced status logic with ban scope display
                                if ($is_banned || $is_affected_by_ban) {
                                    $ban_info = '';
                                    
                                    // Determine which ban to show (direct client ban has priority)
                                    $display_ban = $is_banned ? $client : $affecting_ban;
                                    
                                    error_log('DEBUG is_banned: ' . print_r($is_banned, true));
                                    error_log('DEBUG affecting_ban: ' . print_r($affecting_ban, true));
                                    
                                    // Check if it's a full ban 
                                    if ($display_ban->block_type === 'full') {
                                        $status_class = 'full-banned';
                                        $status_icon = '🔒';
                                        $ban_info = 'FULL BAN';
                                    } else {
                                        $status_class = 'banned';
                                        $status_icon = '🚫';
                                        $ban_info = 'BANNED';
                                    }
                                    
                                    // Determine what type of ban to display
                                    $primary_ban = null;
                                    $display_scope = null;
                                    $display_value = null;
                                    
                                    if ($is_banned && $client->ban_scope && $client->banned_value) {
                                        // Direct ban - check if it matches client or is scope-based
                                        $primary_ban = $client;
                                        if ($client->ban_scope === 'client' && $client->banned_value === $client->client_id) {
                                            // True client ban
                                            $display_scope = 'client';
                                            $display_value = $client->client_id;
                                        } else {
                                            // Scope ban IP that this client is caught by
                                            $display_scope = $client->ban_scope;
                                            $display_value = $client->banned_value;
                                        }
                                    } elseif ($is_affected_by_ban) {
                                        // Indirect ban via IP
                                        $primary_ban = $affecting_ban;
                                        $display_scope = $affecting_ban->ban_scope;
                                        $display_value = $affecting_ban->banned_value;
                                    }
                                    
                                    // Show appropriate ban information
                                    if ($primary_ban->block_type === 'full') {
                                        $ban_info .= ' (';
                                        switch ($display_scope) {
                                            case 'ip':
                                                $ban_info .= 'IP: ' . substr($display_value, 0, 15);
                                                break;
                                            default:
                                                $ban_info .= 'Client';
                                                break;
                                        }
                                        $ban_info .= ')';
                                        $status_text = $ban_info;
                                    } else {
                                        // For endpoint bans, show scope info or level
                                        if ($display_scope === 'client') {
                                            // Use current ban level (with decay applied) for display
                                            $display_level = $primary_ban === $client ? $client->current_ban_level : ($primary_ban->ban_level ?? $client->current_ban_level);
                                            $status_text = 'Level ' . $display_level . ' Ban';
                                        } else {
                                            // IP ban - show scope
                                            $ban_info .= ' (IP: ' . substr($display_value, 0, 15) . ')';
                                            $status_text = $ban_info;
                                        }
                                    }
                                    
                                    // Show if banned client is also whitelisted (unusual situation)
                                    if ($is_whitelisted) {
                                        if ($is_fingerprint_whitelisted) {
                                            $status_text .= ' (Whitelisted User)';
                                        } elseif ($is_ip_whitelisted) {
                                            $status_text .= ' (Whitelisted IP)';
                                        }
                                        $status_class .= ' whitelisted-banned';
                                    }
                                } elseif ($is_whitelisted) {
                                    $status_class = 'whitelisted';
                                    $status_icon = '✅';
                                    
                                    // Determine specific whitelist type with priority order
                                    if ($is_fingerprint_whitelisted) {
                                        $status_text = 'Whitelisted User';
                                        $status_icon = '👤';
                                        $status_class .= ' user';
                                    } elseif ($is_ip_whitelisted) {
                                        $status_text = 'Whitelisted IP';
                                        $status_icon = '🌐';
                                        $status_class .= ' ip';
                                    }
                                } else {
                                    $status_class = 'clean';
                                    $status_text = 'Clean';
                                    $status_icon = '🟢';
                                }
                                ?>
                                <tr class="client-row <?php echo esc_attr($status_class); ?>">
                                    <td class="client-record-id">
                                        <strong>#<?php echo esc_html($client->record_id); ?></strong>
                                        <?php if ($client->session_id): ?>
                                            <div class="session-info">
                                                <small>Session: <code><?php echo esc_html(substr($client->session_id, 0, 8)); ?>...</code></small>
                                            </div>
                                        <?php else: ?>
                                            <div class="session-info">
                                                <small style="color: #d63638;">No session</small>
                                            </div>
                                        <?php endif; ?>
                                    </td>
                                    
                                    <td class="client-fingerprint">
                                        <code><?php echo esc_html(substr($client->client_id, 0, 16)); ?>...</code>
                                        <div class="client-meta">
                                            <small>First seen: <?php echo esc_html(date_i18n('M j, Y H:i', strtotime($client->first_seen))); ?></small>
                                        </div>
                                    </td>
                                    
                                    <td class="client-ip">
                                        <code><?php echo esc_html($client->client_ip); ?></code>
                                    </td>
                                    
                                    <td class="client-status">
                                        <span class="status-badge <?php echo esc_attr($status_class); ?>">
                                            <?php echo $status_icon; ?> <?php echo esc_html($status_text); ?>
                                        </span>
                                        
                                        <?php 
                                        // Show ban timer for ANY active ban (client/IP)
                                        $timer_expires_at = null;
                                        $timer_ban_scope = null;
                                        
                                        if ($is_banned && $client->ban_expires_at) {
                                            // Direct client ban
                                            $timer_expires_at = $client->ban_expires_at;
                                            $timer_ban_scope = 'client';
                                        } elseif ($is_affected_by_ban && $affecting_ban && $affecting_ban->expires_at) {
                                            // IP ban affecting this client
                                            $timer_expires_at = $affecting_ban->expires_at;
                                            $timer_ban_scope = $affecting_ban->ban_scope;
                                        }
                                        
                                        if ($timer_expires_at) :
                                        ?>
                                            <div class="ban-timer">
                                                <?php
                                                $expires = strtotime($timer_expires_at);
                                                $now = current_time('timestamp');
                                                if ($expires > $now) {
                                                    $time_left = human_time_diff($now, $expires);
                                                    $scope_label = ucfirst($timer_ban_scope);
                                                    if ($timer_ban_scope === 'client') {
                                                        echo '<small>' . esc_html($time_left . ' left') . '</small>';
                                                    } else {
                                                        echo '<small>' . esc_html($time_left . ' left (' . $scope_label . ' ban)') . '</small>';
                                                    }
                                                }
                                                ?>
                                            </div>
                                        <?php endif; ?>
                                    </td>
                                    
                                    <td class="client-verification">
                                        <?php
                                        $badges = $client->badges ?? [];

                                        if ($is_verified) :
                                            $verified_ts = isset($badges['verified']) ? date_i18n('M j, H:i', $badges['verified']) : null;
                                        ?>
                                            <span class="verification-badge verified" <?php if ($verified_ts) echo 'title="' . esc_attr($verified_ts) . '"'; ?>>
                                                ✓ Verified
                                            </span>
                                        <?php else : ?>
                                            <span class="verification-badge unverified">⚠ Unverified</span>
                                        <?php endif; ?>

                                        <?php if (!empty($badges['csrf'])) : ?>
                                            <span class="verification-badge badge-csrf" title="<?php echo esc_attr(date_i18n('M j, H:i', $badges['csrf'])); ?>">
                                                CSRF
                                            </span>
                                        <?php endif; ?>

                                        <?php if (!empty($badges['recaptcha'])) :
                                            $rc = $badges['recaptcha'];
                                            $rc_score = isset($rc['score']) ? number_format((float)$rc['score'], 1) : '?';
                                            $rc_ts = isset($rc['ts']) ? date_i18n('M j, H:i', $rc['ts']) : null;
                                        ?>
                                            <span class="verification-badge badge-recaptcha" <?php if ($rc_ts) echo 'title="' . esc_attr($rc_ts) . '"'; ?>>
                                                reCAPTCHA <?php echo esc_html($rc_score); ?>
                                            </span>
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
                                                <small title="Maximum requests per minute (last <?php echo $log_retention_days; ?> days)">
                                                    <strong><?php echo number_format($client->max_hits_per_minute); ?></strong> / min peak
                                                </small>
                                            </div>
                                        </div>
                                    </td>
                                    
                                    <td class="client-decay">
                                        <?php if ($client->time_to_decay !== null) : ?>
                                            <div class="decay-timer">
                                                <?php if ($client->time_to_decay > 0) : ?>
                                                    <?php
                                                    $decay_time = $client->time_to_decay;
                                                    $next_level = $client->current_ban_level - 1;
                                                    $decay_label = $next_level > 0 ? 'to Level ' . $next_level : 'to Clear';

                                                    if ($decay_time < 3600) {
                                                        // Less than 1 hour - show minutes
                                                        $minutes = ceil($decay_time / 60);
                                                        echo '<span class="decay-countdown">' . $minutes . 'm</span>';
                                                        echo '<small> ' . $decay_label . '</small>';
                                                    } elseif ($decay_time < 86400) {
                                                        // Less than 24 hours - show hours
                                                        $hours = ceil($decay_time / 3600);
                                                        echo '<span class="decay-countdown">' . $hours . 'h</span>';
                                                        echo '<small> ' . $decay_label . '</small>';
                                                    } else {
                                                        // 24+ hours - show days
                                                        $days = ceil($decay_time / 86400);
                                                        echo '<span class="decay-countdown">' . $days . 'd</span>';
                                                        echo '<small> ' . $decay_label . '</small>';
                                                    }
                                                    ?>
                                                <?php else : ?>
                                                    <?php
                                                    $next_level = $client->current_ban_level - 1;
                                                    $decay_label = $next_level > 0 ? 'to Level ' . $next_level : 'to Clear';
                                                    ?>
                                                    <span class="decay-ready">Ready to decay!</span>
                                                    <small><?php echo $decay_label; ?></small>
                                                <?php endif; ?>
                                            </div>
                                        <?php elseif ($client->current_ban_level >= Arcanov_Security_IP_Blocker::get_max_level()) : ?>
                                            <span class="no-decay">No decay</span>
                                            <small>Permanent</small>
                                        <?php else : ?>
                                            <span class="no-ban">No ban</span>
                                        <?php endif; ?>
                                    </td>
                                    
                                    <td class="client-domain">
                                        <div class="domain-info">
                                            <div class="dns-lookup" data-ip="<?php echo esc_attr($client->client_ip); ?>">
                                                <button class="button button-small dns-lookup__button">Request to check Domain</button>
                                                <small class="dns-loading" style="display:none; color: #666;">Loading DNS...</small>
                                                <small class="dns-result" style="display:none; color: #444;"></small>
                                            </div>
                                            
                                            <?php if ($client->domain) : ?>
                                                <div class="domain-main">
                                                    <strong><?php echo esc_html($client->domain); ?></strong>
                                                </div>
                                            <?php endif; ?>

                                            <?php
                                            // Show last URL for all clients (not just unverified)
                                            $display_url = $client->last_url ?? $client->target_endpoint ?? null;
                                            if ($display_url || $client->browser_name || $client->os) : ?>
                                                <div class="bot-details">
                                                    <?php if ($display_url) : ?>
                                                        <div class="detail-item">
                                                            <small>
                                                                <strong>Last:</strong>
                                                                <?php echo esc_html($display_url); ?>
                                                                <?php if ($client->last_method) : ?>
                                                                    <span style="color: #666;">(<?php echo esc_html($client->last_method); ?>)</span>
                                                                <?php endif; ?>
                                                            </small>
                                                        </div>
                                                    <?php endif; ?>

                                                    <?php
                                                    // Show Browser + OS info
                                                    $browser_os_info = [];
                                                    if ($client->browser_name) {
                                                        $browser_info = $client->browser_name;
                                                        if ($client->browser_version) {
                                                            $browser_info .= ' ' . $client->browser_version;
                                                        }
                                                        $browser_os_info[] = $browser_info;
                                                    }
                                                    if ($client->os) {
                                                        $os_info = $client->os;
                                                        if ($client->os_version) {
                                                            $os_info .= ' ' . $client->os_version;
                                                        }
                                                        $browser_os_info[] = $os_info;
                                                    }

                                                    if (!empty($browser_os_info)) : ?>
                                                        <div class="detail-item">
                                                            <small title="<?php echo esc_attr(implode(' | ', $browser_os_info)); ?>">
                                                                <strong>Client:</strong> <?php echo esc_html(implode(' | ', $browser_os_info)); ?>
                                                            </small>
                                                        </div>
                                                    <?php endif; ?>
                                                </div>
                                                <?php elseif ($is_verified) : ?>
                                                <small class="verified-note">✓ Verified Browser</small>
                                            <?php endif; ?>
                                            <?php if (!empty($client->browser_name)) : ?>
                                                <div class="browser-name">
                                                    <?php echo esc_html($client->browser_name); ?>
                                                    <?php if (!empty($client->browser_version)) : ?>
                                                        <?php echo esc_html($client->browser_version); ?>
                                                    <?php endif; ?>
                                                </div>
                                            <?php endif; ?>
                                        </div>
                                    </td>
                                    
                                    <td class="client-last-seen">
                                        <?php echo esc_html(human_time_diff(strtotime($client->last_seen), time())); ?> ago
                                    </td>
                                    
                                    <td class="client-actions">
                                        <div class="action-buttons">
                                            <button class="button button-small button-primary view-details" 
                                                    data-client-id="<?php echo esc_attr($client->client_id); ?>">
                                                📊 Details
                                            </button>
                                            
                                            <button class="button button-small button-ban ban-client" 
                                                    data-client-id="<?php echo esc_attr($client->client_id); ?>"
                                                    data-client-ip="<?php echo esc_attr($client->client_ip); ?>">
                                                🚫 Ban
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

            <!-- Pagination Controls (Bottom) -->
            <?php if ($total_pages > 1): ?>
            <div class="pagination-module pagination-module--center">
                <div class="pagination-controls">
                    <?php
                    // Previous page
                    if ($current_page > 1): ?>
                        <a href="?<?php echo http_build_query(array_merge($_GET, ['paged' => $current_page - 1])); ?>" class="button button-secondary">‹ Previous</a>
                    <?php endif; ?>
                    
                    <?php
                    // Page numbers (simplified for bottom)
                    $start_page = max(1, $current_page - 2);
                    $end_page = min($total_pages, $current_page + 2);
                    
                    for ($i = $start_page; $i <= $end_page; $i++): ?>
                        <?php if ($i == $current_page): ?>
                            <span class="button button-primary"><?php echo $i; ?></span>
                        <?php else: ?>
                            <a href="?<?php echo http_build_query(array_merge($_GET, ['paged' => $i])); ?>" class="button button-secondary"><?php echo $i; ?></a>
                        <?php endif; ?>
                    <?php endfor; ?>
                    
                    <?php
                    // Next page  
                    if ($current_page < $total_pages): ?>
                        <a href="?<?php echo http_build_query(array_merge($_GET, ['paged' => $current_page + 1])); ?>" class="button button-secondary">Next ›</a>
                    <?php endif; ?>
                    
                    <span class="pagination-page-info">
                        Page <?php echo $current_page; ?> of <?php echo $total_pages; ?>
                    </span>
                </div>
            </div>
            <?php endif; ?>
        </div>
    </div>
</div>


<?php
/**
 * Calculate max hits per minute (ALL TIME)
 */
/**
 * Calculate max hits per minute using rate limits data (REAL ACTIVITY)
 * 
 * This uses the rate_limits table which tracks actual request windows,
 * giving us precise minute-by-minute activity data instead of sparse logs.
 */
function calculate_max_hits_per_minute($client_id) {
    global $wpdb;
    
    // Method 1: Check rate limits table for highest recorded window
    $max_from_rate_limits = $wpdb->get_var($wpdb->prepare("
        SELECT MAX(request_count) as max_hits
        FROM {$wpdb->prefix}arcanov_security_rate_limits 
        WHERE client_id = %s
    ", $client_id));
    
    if ($max_from_rate_limits > 0) {
        // error_log("DEBUG - Client " . substr($client_id, 0, 16) . "... rate limits max: " . $max_from_rate_limits);
        return (int) $max_from_rate_limits;
    }
    
    // Method 2: Fallback to fingerprint-based estimation
    $fingerprint_data = $wpdb->get_row($wpdb->prepare("
        SELECT request_count, first_seen, last_seen 
        FROM {$wpdb->prefix}arcanov_security_fingerprints 
        WHERE fingerprint_hash = %s
    ", $client_id));
    
    if ($fingerprint_data && $fingerprint_data->request_count > 1) {
        $time_span_minutes = max(1, (strtotime($fingerprint_data->last_seen) - strtotime($fingerprint_data->first_seen)) / 60);
        $estimated_max = ceil($fingerprint_data->request_count / $time_span_minutes);
        
        return max(1, $estimated_max);
    }
    
    // Method 3: Check logs as last resort (original approach)
    $hits_from_logs = $wpdb->get_var($wpdb->prepare("
        SELECT MAX(minute_hits) 
        FROM (
            SELECT COUNT(*) as minute_hits
            FROM {$wpdb->prefix}arcanov_security_log 
            WHERE client_id = %s 
            GROUP BY DATE_FORMAT(created_at, '%%Y-%%m-%%d %%H:%%i')
        ) minute_counts
    ", $client_id));
    
    if ($hits_from_logs > 0) {
        // error_log("DEBUG - Client " . substr($client_id, 0, 16) . "... from logs: " . $hits_from_logs);
        return (int) $hits_from_logs;
    }
    
    // error_log("DEBUG - Client " . substr($client_id, 0, 16) . "... no activity data found");
    return 0;
}

/**
 * Parse OS from User-Agent string
 *
 * @param string $ua User-Agent string
 * @return array ['os' => 'macOS', 'os_version' => '10.15.7'] or null
 */
function parse_os_from_ua($ua) {
    if (empty($ua)) {
        return null;
    }

    $os = null;
    $os_version = null;

    // Windows
    if (preg_match('/Windows NT ([\d.]+)/', $ua, $matches)) {
        $os = 'Windows';
        $nt_version = $matches[1];
        // Map NT versions to Windows versions
        $windows_versions = [
            '10.0' => '10/11',
            '6.3' => '8.1',
            '6.2' => '8',
            '6.1' => '7',
            '6.0' => 'Vista',
            '5.1' => 'XP'
        ];
        $os_version = $windows_versions[$nt_version] ?? $nt_version;
    }
    // macOS
    elseif (preg_match('/Mac OS X ([\d_]+)/', $ua, $matches)) {
        $os = 'macOS';
        $os_version = str_replace('_', '.', $matches[1]);
    }
    // iOS
    elseif (preg_match('/iPhone OS ([\d_]+)/', $ua, $matches)) {
        $os = 'iOS';
        $os_version = str_replace('_', '.', $matches[1]);
    }
    elseif (preg_match('/iPad.*OS ([\d_]+)/', $ua, $matches)) {
        $os = 'iPadOS';
        $os_version = str_replace('_', '.', $matches[1]);
    }
    // Android
    elseif (preg_match('/Android ([\d.]+)/', $ua, $matches)) {
        $os = 'Android';
        $os_version = $matches[1];
    }
    // Linux
    elseif (preg_match('/Linux/', $ua)) {
        $os = 'Linux';
        // Try to get distro info
        if (preg_match('/Ubuntu/', $ua)) {
            $os = 'Ubuntu';
        } elseif (preg_match('/Debian/', $ua)) {
            $os = 'Debian';
        } elseif (preg_match('/Fedora/', $ua)) {
            $os = 'Fedora';
        }
    }
    // curl/wget
    elseif (preg_match('/(curl|wget)\/([\d.]+)/', $ua, $matches)) {
        $os = $matches[1];
        $os_version = $matches[2];
    }

    return $os ? ['os' => $os, 'os_version' => $os_version] : null;
}

/**
 * Calculate current effective ban level with decay applied
 * Wrapper for Arcanov_Security_Ban_Level_Calculator::get_current_level()
 *
 * @param object $client Client object with ban_level, ban_created_at, ban_reason
 * @return int Current ban level (0 if fully decayed, 1-7 otherwise)
 */
function calculate_current_ban_level($client) {
    return Arcanov_Security_Ban_Level_Calculator::get_current_level($client);
}

/**
 * Calculate time until ban level decays to next lower level
 * Wrapper for Arcanov_Security_Ban_Level_Calculator::get_time_to_next_decay()
 *
 * @param object $client Client object with ban_level, ban_created_at, ban_reason
 * @return int|null Seconds until next decay (0 if ready to decay, null if no ban)
 */
function calculate_time_to_decay($client) {
    return Arcanov_Security_Ban_Level_Calculator::get_time_to_next_decay($client);
}

/**
 * Check if client is affected by any full ban (IP/client)
 * 
 * @param object $client Client data with IP, client_id
 * @return object|null Full ban data if found
 */
function check_full_ban_for_client($client) {
    global $wpdb;
    
    $client_ip = $client->client_ip;
    $client_id = $client->client_id;
    
    // Check for active bans affecting this client (any block_type)
    $affecting_ban = $wpdb->get_row($wpdb->prepare("
        SELECT id, ban_scope, banned_value, block_type, ban_type, reason, ban_level, expires_at
        FROM {$wpdb->prefix}arcanov_security_bans 
        WHERE (expires_at IS NULL OR expires_at > NOW())
        AND (
            (ban_scope = 'client' AND banned_value = %s) OR
            (ban_scope = 'ip' AND banned_value = %s)
        )
        ORDER BY 
            CASE ban_scope 
                WHEN 'client' THEN 1  -- Client-specific bans have highest priority
                WHEN 'ip' THEN 2      -- IP bans have medium priority
            END,
            ban_level DESC            -- Higher level bans take precedence
        LIMIT 1
    ", $client_id, $client_ip));
    
    return $affecting_ban;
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
    
    /* NOWE STYLE DLA KLIKALNOŚCI */
    text-decoration: none; /* Usuwa podkreślenie linku */
    transition: transform 0.2s ease, box-shadow 0.2s ease, border-color 0.2s ease;
    cursor: pointer;
    color: inherit; /* Zachowuje kolory tekstu */
}

/* Efekt Hover - uniesienie karty */
.stat-card:hover {
    transform: translateY(-2px);
    box-shadow: 0 4px 10px rgba(0,0,0,0.1);
    border-color: #2271b1; /* Kolor główny WP */
    text-decoration: none;
}

/* Efekt Focus dla dostępności */
.stat-card:focus {
    outline: 2px solid #2271b1;
    box-shadow: 0 0 0 4px rgba(34, 113, 177, 0.2);
}

/* Nadpisanie kolorów tekstów wewnątrz linku (WordPress lubi narzucać niebieski) */
.stat-card .stat-content h3 {
    color: #1d2327; /* Standardowy ciemny kolor WP */
}
.stat-card .stat-content p {
    color: #666;
}

/* Zachowanie kolorów ikon (bez zmian, ale dla pewności) */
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
    padding: 6px;
    border: none;
    background: transparent;
    box-shadow: none;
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
    /* white-space: nowrap; */
}

.status-badge.clean { background: #e7f5e7; color: #2e7d2e; }
.status-badge.banned { background: #fdeaea; color: #d63638; }
.status-badge.full-banned { background: #f5c6cb; color: #721c24; font-weight: bold; }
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
.verification-badge.badge-csrf { background: #e8f0fe; color: #1a56db; }
.verification-badge.badge-recaptcha { background: #fef3c7; color: #92400e; }

.client-verification {
    display: flex;
    flex-direction: column;
    gap: 4px;
    align-items: flex-start;
}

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

/* Domain Column Styles - ATOMIC ADDITION */
.client-domain {
    font-size: 13px;
}

.domain-info .domain-main {
    margin-bottom: 4px;
}

.domain-info .domain-main strong {
    color: #135e96;
    font-family: monospace;
    font-size: 13px;
}

.browser-name {
    font-size: 12px;
    color: #135e96;
    font-weight: 600;
    margin-top: 2px;
}

.bot-details {
    padding-top: 4px;
    border-top: 1px solid #eee;
    margin-top: 4px;
}

.detail-item {
    margin-bottom: 2px;
}

.detail-item small {
    color: #666;
    font-size: 11px;
    line-height: 1.2;
}

.verified-note {
    color: #00a32a;
    font-style: italic;
    font-size: 11px;
}

</style>

<style>
/* MODAL OVERLAY & CONTAINER */
#client-details-modal {
    display: none;
    position: fixed;
    top: 0;
    left: 0;
    width: 100%;
    height: 100%;
    z-index: 100000;
    animation: fadeIn 0.2s ease-out;
}

#client-details-modal.show {
    display: flex !important;
    align-items: center;
    justify-content: center;
}

@keyframes fadeIn {
    from { opacity: 0; }
    to { opacity: 1; }
}

@keyframes fadeOut {
    from { opacity: 1; }
    to { opacity: 0; }
}

@keyframes slideIn {
    from { 
        opacity: 0;
        transform: translate(-50%, -48%) scale(0.95);
    }
    to { 
        opacity: 1;
        transform: translate(-50%, -50%) scale(1);
    }
}

#client-details-modal.closing {
    animation: fadeOut 0.2s ease-out forwards;
}

#client-details-modal.closing .modal-content {
    animation: slideOut 0.2s ease-out forwards;
}

@keyframes slideOut {
    from { 
        opacity: 1;
        transform: translate(-50%, -50%) scale(1);
    }
    to { 
        opacity: 0;
        transform: translate(-50%, -48%) scale(0.95);
    }
}

/* BACKDROP */
.modal-backdrop {
    position: fixed;
    top: 0;
    left: 0;
    width: 100%;
    height: 100%;
    background: rgba(0, 0, 0, 0.7);
    backdrop-filter: blur(4px);
    z-index: 100001;
    cursor: pointer;
}

/* MODAL CONTENT */
.modal-content {
    position: fixed;
    top: 50%;
    left: 50%;
    transform: translate(-50%, -50%);
    background: #fff;
    border-radius: 12px;
    box-shadow: 0 20px 60px rgba(0, 0, 0, 0.3);
    z-index: 100002;
    max-width: 900px;
    width: 90%;
    max-height: 90vh;
    display: flex;
    flex-direction: column;
    animation: slideIn 0.3s ease-out;
}

/* MODAL HEADER */
.modal-header {
    padding: 24px 30px;
    border-bottom: 1px solid #e5e5e5;
    background: #f9fafb;
    border-radius: 12px 12px 0 0;
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-shrink: 0;
}

.modal-header h2 {
    margin: 0;
    font-size: 20px;
    font-weight: 600;
    color: #1d2327;
    display: flex;
    align-items: center;
    gap: 10px;
}

.modal-header h2::before {
    content: "📊";
    font-size: 24px;
}

/* CLOSE BUTTON */
.close-modal {
    background: transparent;
    border: none;
    font-size: 28px;
    line-height: 1;
    color: #666;
    cursor: pointer;
    padding: 0;
    width: 32px;
    height: 32px;
    display: flex;
    align-items: center;
    justify-content: center;
    border-radius: 6px;
    transition: all 0.2s ease;
    flex-shrink: 0;
}
/* 
.close-modal:hover {
    background: #f0f0f0;
    color: #000;
    transform: rotate(90deg);
} */

.close-modal:active {
    transform: rotate(90deg) scale(0.95);
}

/* MODAL BODY */
.modal-body {
    padding: 30px;
    overflow-y: auto;
    flex: 1;
    min-height: 0;
}

/* Custom scrollbar for modal body */
.modal-body::-webkit-scrollbar {
    width: 8px;
}

.modal-body::-webkit-scrollbar-track {
    background: #f1f1f1;
    border-radius: 4px;
}

.modal-body::-webkit-scrollbar-thumb {
    background: #c1c1c1;
    border-radius: 4px;
}

/* .modal-body::-webkit-scrollbar-thumb:hover {
    background: #a8a8a8;
} */

.modal-footer {
    padding: 0 30px 30px;
}

/* LOADING STATE */
.modal-loading {
    text-align: center;
    padding: 60px 20px;
}

.modal-loading .spinner {
    border: 4px solid #f3f3f3;
    border-top: 4px solid #2271b1;
    border-radius: 50%;
    width: 50px;
    height: 50px;
    animation: spin 1s linear infinite;
    margin: 0 auto 20px;
}

@keyframes spin {
    0% { transform: rotate(0deg); }
    100% { transform: rotate(360deg); }
}

.modal-loading p {
    color: #666;
    font-size: 16px;
    margin: 0;
}

/* CLIENT INFO SECTIONS */
.client-info-section, 
.ip-history-section, 
.security-timeline-section {
    margin-bottom: 30px;
    padding-bottom: 25px;
    border-bottom: 2px solid #e5e5e5;
}

.client-info-section:last-child, 
.ip-history-section:last-child, 
.security-timeline-section:last-child {
    border-bottom: none;
    margin-bottom: 0;
    padding-bottom: 0;
}

.client-info-section h3, 
.ip-history-section h3, 
.security-timeline-section h3 {
    margin: 0 0 20px 0;
    font-size: 18px;
    font-weight: 600;
    color: #1d2327;
    display: flex;
    align-items: center;
    gap: 10px;
    padding-bottom: 10px;
    border-bottom: 1px solid #e5e5e5;
}

.client-info-section h3::before { content: "👤"; font-size: 20px; }
.ip-history-section h3::before { content: "🌐"; font-size: 20px; }
.security-timeline-section h3::before { content: "🛡️"; font-size: 20px; }

/* INFO GRID */
.info-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
    gap: 15px;
}

.client-info-section__fingerprint {
    margin-bottom: 15px;
}

.client-info-section__fingerprint,
.info-grid > div {
    padding: 15px;
    background: #f8f9fa;
    border-radius: 8px;
    border-left: 3px solid #2271b1;
}

.info-grid strong {
    display: block;
    margin-bottom: 5px;
    color: #1d2327;
    font-size: 13px;
    text-transform: uppercase;
    letter-spacing: 0.5px;
}

.info-grid code {
    background: #fff;
    padding: 4px 8px;
    border-radius: 4px;
    font-size: 13px;
    color: #d63638;
    border: 1px solid #e5e5e5;
}

/* IP HISTORY */
.ip-history-list {
    max-height: 250px;
    overflow-y: auto;
}

.ip-entry {
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding: 12px 15px;
    margin-bottom: 8px;
    background: #f8f9fa;
    border-radius: 8px;
    border-left: 3px solid #00a0d2;
    transition: all 0.2s ease;
}

/* .ip-entry:hover {
    background: #e7f2fa;
    transform: translateX(5px);
} */

.ip-entry code {
    font-weight: 600;
    font-size: 14px;
    color: #1d2327;
}

.ip-dates {
    font-size: 12px;
    color: #666;
    font-family: 'Courier New', monospace;
}

/* TOP URLs SECTION */
.top-urls-section {
    margin-top: 20px;
    padding-top: 20px;
    border-top: 1px solid #e5e5e5;
}

.urls-list {
    max-height: 400px;
    overflow-y: auto;
    padding-right: 5px;
}

.url-entry {
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding: 10px;
    margin-bottom: 8px;
    background: #f6f7f7;
    border-radius: 5px;
    border-left: 3px solid #135e96;
    transition: all 0.2s ease;
    gap: 15px;
}

.url-entry:hover {
    background: #e8f1f8;
    border-left-color: #0a4b7a;
}

.url-entry code {
    font-weight: 500;
    font-size: 13px;
    color: #1d2327;
    word-break: break-all;
}

.url-count {
    white-space: nowrap;
}

/* TIMELINE */
.timeline-container {
    max-height: 500px;
    overflow-y: auto;
    padding-right: 5px;
}

.timeline-event {
    background: #fff;
    border: 1px solid #e5e5e5;
    border-radius: 8px;
    margin-bottom: 15px;
    overflow: hidden;
    transition: all 0.2s ease;
}

/* .timeline-event:hover {
    box-shadow: 0 4px 12px rgba(0, 0, 0, 0.1);
    transform: translateY(-2px);
} */

.timeline-event.critical { border-left: 5px solid #dc3232; }
.timeline-event.high { border-left: 5px solid #ff8800; }
.timeline-event.medium { border-left: 5px solid #ffb900; }
.timeline-event.low { border-left: 5px solid #00a0d2; }
.timeline-event.info { border-left: 5px solid #46b450; }

.event-header {
    padding: 15px 20px;
    background: #f8f9fa;
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 10px;
}

.event-type {
    font-weight: 600;
    color: #1d2327;
    font-size: 14px;
}

.event-time {
    font-size: 12px;
    color: #666;
    font-family: 'Courier New', monospace;
    background: #fff;
    padding: 4px 8px;
    border-radius: 4px;
}

.severity-badge {
    padding: 4px 12px;
    border-radius: 12px;
    font-size: 11px;
    font-weight: 600;
    text-transform: uppercase;
}

.severity-badge.severity-critical { background: #fdeaea; color: #dc3232; }
.severity-badge.severity-high { background: #fff3e0; color: #ff8800; }
.severity-badge.severity-medium { background: #fffbea; color: #ffb900; }
.severity-badge.severity-low { background: #e7f2fa; color: #00a0d2; }
.severity-badge.severity-info { background: #e7f5e7; color: #46b450; }

.event-message {
    padding: 15px 20px;
    color: #333;
    line-height: 1.6;
}

.threat-details {
    padding: 20px;
    background: #f9f9f9;
    border-top: 1px solid #e5e5e5;
}

.threat-details h4 {
    margin: 0 0 15px 0;
    font-size: 16px;
    color: #dc3232;
    display: flex;
    align-items: center;
    gap: 8px;
}

.threat-details h4::before {
    content: "⚠️";
}

.threat-info {
    margin-bottom: 15px;
    line-height: 1.8;
    padding: 12px;
    background: #fff;
    border-radius: 6px;
    border-left: 3px solid #dc3232;
}

.payload-section, .headers-section {
    margin-top: 15px;
}

.payload-section h5, .headers-section h5 {
    margin: 0 0 10px 0;
    font-size: 14px;
    font-weight: 600;
    color: #1d2327;
    display: flex;
    align-items: center;
    gap: 6px;
}

.payload-section h5::before { content: "📦"; }
.headers-section h5::before { content: "📋"; }

.payload-content, .headers-content {
    background: #2d2d2d;
    color: #f8f8f2;
    padding: 15px;
    border-radius: 6px;
    overflow: auto;
    max-height: 250px;
    font-size: 12px;
    line-height: 1.5;
    margin: 0;
    word-break: break-all;
    font-family: 'Courier New', monospace;
    box-shadow: inset 0 2px 4px rgba(0, 0, 0, 0.2);
}

.no-events {
    text-align: center;
    padding: 60px 20px;
    color: #666;
}

.no-events::before {
    content: "🔍";
    display: block;
    font-size: 48px;
    margin-bottom: 15px;
    opacity: 0.5;
}

/* RESPONSIVE */
@media (max-width: 768px) {
    .modal-content {
        width: 95%;
        max-height: 95vh;
    }
    
    .modal-header {
        padding: 20px;
    }
    
    .modal-header h2 {
        font-size: 18px;
    }
    
    .modal-body {
        padding: 20px;
    }
    
    .info-grid {
        grid-template-columns: 1fr;
    }
}

/* Prevent body scroll when modal is open */
body.modal-open {
    overflow: hidden;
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
    
    // Close modal on X button click
    $(document).on('click', '.close-modal', function(e) {
        e.stopPropagation();
        closeModal();
    });
    
    // Close modal on backdrop click
    $(document).on('click', '.modal-backdrop', function() {
        closeModal();
    });
    
    // Prevent closing when clicking inside modal content
    $(document).on('click', '.modal-content', function(e) {
        e.stopPropagation();
    });
    
    // ESC key to close modal
    $(document).on('keyup', function(e) {
        if (e.key === 'Escape') {
            closeModal();
        }
    });

    function closeModal() {
        const $modal = $('#client-details-modal');
        if ($modal.length) {
            $modal.addClass('closing');
            $('body').removeClass('modal-open');
            
            setTimeout(function() {
                $modal.remove();
            }, 200); // Match animation duration
        }
    }

    function openClientDetailsModal(clientId) {
        // Prevent body scroll
        $('body').addClass('modal-open');
        
        // Show loading modal first
        const loadingModal = `
            <div id="client-details-modal" class="show">
                <div class="modal-backdrop"></div>
                <div class="modal-content">
                    <div class="modal-header">
                        <h2>Client Details</h2>
                        <button type="button" class="close-modal" aria-label="Close">&times;</button>
                    </div>
                    <div class="modal-body">
                        <div class="modal-loading">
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
                    console.log( 'DETAILS OBJECT:', response.data )
                    showClientDetailsModal(response.data);
                } else {
                    showError('Failed to load client details: ' + response.data);
                }
            },
            error: function(xhr, status, error) {
                showError('Network error occurred while loading client details.');
            }
        });
    }
    
    function showClientDetailsModal(data) {
        let modalContent = `
            <div id="client-details-modal" class="show">
                <div class="modal-backdrop"></div>
                <div class="modal-content">
                    <div class="modal-header">
                        <h2>Client Details</h2>
                        <button type="button" class="close-modal" aria-label="Close">&times;</button>
                    </div>
                    <div class="modal-body">
                        <!-- Client Info Section -->
                        <div class="client-info-section">
                            <h3>Client Information</h3>
                            <div class="client-info-section__fingerprint">
                                <strong>Fingerprint Hash</strong>
                                <code>${data.fingerprint_hash}</code>
                            </div>
                            <div class="info-grid">
                                <div>
                                    <strong>Current IP Address</strong>
                                    <code>${data.current_ip}</code>
                                </div>
                                <div>
                                    <strong>First Seen</strong>
                                    ${data.first_seen}
                                </div>
                                <div>
                                    <strong>Last Seen</strong>
                                    ${data.last_seen}
                                </div>
                                <div>
                                    <strong>Total Requests</strong>
                                    ${Number(data.request_count).toLocaleString()}
                                </div>
                            </div>
                        </div>
                        
                        <!-- IP History Section -->
                        <div class="ip-history-section">
                            <h3>IP Address History <span style="font-weight: normal; font-size: 14px;">(${data.total_unique_ips || 0} total unique)</span></h3>
                            <div class="ip-history-list">`;

        if (data.ip_history.length === 0) {
            modalContent += '<p class="no-events">No IP history found.</p>';
        } else {
            // Show message if there are more IPs than displayed
            if (data.total_unique_ips > data.ip_history.length) {
                modalContent += `<p style="margin-bottom: 10px; color: #666; font-size: 13px;">
                    Showing last ${data.ip_history.length} of ${data.total_unique_ips} unique IPs
                </p>`;
            }

            data.ip_history.forEach(ip => {
                modalContent += `
                                <div class="ip-entry">
                                    <code>${ip.ip}</code>
                                    <span class="ip-dates">${ip.first_seen} → ${ip.last_seen}</span>
                                </div>`;
            });
        }
        
        modalContent += `
                            </div>
                        </div>

                        <!-- Top URLs Section -->
                        <div class="top-urls-section">
                            <h3>Recently Visited URLs <span style="font-weight: normal; font-size: 14px;">(${data.total_urls || 0} total unique)</span></h3>
                            <div class="urls-list">`;

        if (!data.url_stats || Object.keys(data.url_stats).length === 0) {
            modalContent += '<p class="no-events">No URL data available.</p>';
        } else {
            const displayedCount = Object.keys(data.url_stats).length;
            if (data.total_urls > displayedCount) {
                modalContent += `<p style="margin-bottom: 10px; color: #666; font-size: 13px;">
                    Showing last ${displayedCount} of ${data.total_urls} unique URLs (most recent first)
                </p>`;
            }

            // Reverse to show most recent first (backend stores newest first, but ensure order)
            Object.entries(data.url_stats).reverse().forEach(([url, count]) => {
                modalContent += `
                                <div class="url-entry">
                                    <code style="flex: 1;">${url}</code>
                                    <span class="url-count" style="font-weight: bold; color: #135e96; min-width: 60px; text-align: right;">${Number(count).toLocaleString()} hits</span>
                                </div>`;
            });
        }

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
                                            <strong>Pattern:</strong> <code>${event.threat_details.matched_patterns.pattern || 'N/A'}</code>
                                        </div>
                                        <div class="payload-section">
                                            <h5>Full Payload</h5>
                                            <pre class="payload-content">${escapeHtml(event.threat_details.full_payload)}</pre>
                                        </div>
                                        <div class="headers-section">
                                            <h5>Request Headers</h5>
                                            <pre class="headers-content">${escapeHtml(JSON.stringify(event.threat_details.request_headers, null, 2))}</pre>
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
        const errorModal = `
            <div id="client-details-modal" class="show">
                <div class="modal-backdrop"></div>
                <div class="modal-content">
                    <div class="modal-header">
                        <h2>Error</h2>
                        <button type="button" class="close-modal" aria-label="Close">&times;</button>
                    </div>
                    <div class="modal-body">
                        <div style="text-align: center; padding: 40px;">
                            <span style="font-size: 48px; color: #dc3232;">⚠️</span>
                            <p style="color: #dc3232; margin-top: 10px; font-size: 16px;">${message}</p>
                        </div>
                    </div>
                </div>
            </div>
        `;
        
        $('#client-details-modal').remove();
        $('body').append(errorModal);
    }
    
    function escapeHtml(text) {
        const map = {
            '&': '&amp;',
            '<': '&lt;',
            '>': '&gt;',
            '"': '&quot;',
            "'": '&#039;'
        };
        return text.replace(/[&<>"']/g, m => map[m]);
    }
});
</script>

<style>
/* Enhanced status badges for different whitelist types */
.status-badge.whitelisted {
    background: #d4edda;
    color: #155724;
    border: 1px solid #c3e6cb;
    font-weight: 600;
}

/* Specific whitelist type badges */
.status-badge.whitelisted.search-bot {
    background: #e7f3ff;
    color: #004085;
    border: 1px solid #b8daff;
}

.status-badge.whitelisted.user {
    background: #f3e5f5;
    color: #4a148c;
    border: 1px solid #e1bee7;
}

.status-badge.whitelisted.ip {
    background: #e8f5e8;
    color: #1b5e20;
    border: 1px solid #c8e6c9;
}

.status-badge.whitelisted.domain {
    background: #fff3e0;
    color: #e65100;
    border: 1px solid #ffcc02;
}

.status-badge.whitelisted-banned {
    background: linear-gradient(135deg, #d4edda 50%, #f8d7da 50%);
    color: #721c24;
    border: 1px solid #f5c6cb;
    font-weight: bold;
}

/* Improved client row styling for different whitelist types */
.client-row.whitelisted {
    background-color: #f8fff9;
}

.client-row.whitelisted.search-bot {
    background-color: #f8fbff;
    border-left: 3px solid #007bff;
}

.client-row.whitelisted.user {
    background-color: #fdf8ff;
    border-left: 3px solid #9c27b0;
}

.client-row.whitelisted.ip {
    background-color: #f8fff8;
    border-left: 3px solid #4caf50;
}

.client-row.whitelisted.domain {
    background-color: #fffdf8;
    border-left: 3px solid #ff9800;
}

.client-row.whitelisted-banned {
    background-color: #fff8f8;
    border-left: 3px solid #dc3545;
}

/* Enhanced filter styling */
.filter-group select option[value="whitelisted"] {
    color: #28a745;
    font-weight: bold;
}

/* Stat card for whitelisted clients */
.stat-card.whitelisted .stat-icon {
    background: #28a745;
    color: white;
}

/* Whitelist type indicators */
.whitelist-type-indicator {
    display: inline-block;
    padding: 2px 6px;
    border-radius: 3px;
    font-size: 10px;
    font-weight: bold;
    text-transform: uppercase;
    margin-left: 4px;
}

.whitelist-type-indicator.search-bot {
    background: #007bff;
    color: white;
}

.whitelist-type-indicator.user {
    background: #9c27b0;
    color: white;
}

.whitelist-type-indicator.ip {
    background: #4caf50;
    color: white;
}

.whitelist-type-indicator.domain {
    background: #ff9800;
    color: white;
}

/* Ban Button Styling */
.button-ban {
    border-color: #dc3545 !important;
}

/* Ban Modal Styling */
#ban-modal .modal-content {
    max-width: 500px;
}

.ban-form-group {
    margin-bottom: 15px;
}

.ban-form-group label {
    display: block;
    font-weight: bold;
    margin-bottom: 5px;
}

.ban-form-group select,
.ban-form-group input,
.ban-form-group textarea {
    width: 100%;
    padding: 8px;
    border: 1px solid #ddd;
    border-radius: 4px;
}

.ban-form-group.radio-group {
    display: flex;
    gap: 20px;
    flex-wrap: wrap;
}

.ban-form-group.radio-group label {
    display: flex;
    align-items: center;
    font-weight: normal;
    margin-bottom: 0;
}

.ban-form-group.radio-group input[type="radio"] {
    width: auto;
    margin-right: 8px;
}

.ban-warning {
    background: #fff3cd;
    border: 1px solid #ffeaa7;
    border-radius: 4px;
    padding: 12px;
    margin: 15px 0;
    color: #856404;
}

.ban-warning.danger {
    background: #f8d7da;
    border-color: #f5c6cb;
    color: #721c24;
}
</style>

<!-- Ban Modal -->
<div id="ban-modal" class="modal" style="display: none;">
    <div class="modal-backdrop"></div>
    <div class="modal-content">
        <div class="modal-header">
            <h2>Ban Client</h2>
            <button type="button" class="close-modal">&times;</button>
        </div>
        <div class="modal-body">
            <form id="ban-form">
                <div class="ban-form-group radio-group">
                    <label>Ban Type:</label>
                    <div>
                        <label>
                            <input type="radio" name="block_type" value="endpoint" checked>
                            Endpoints Only (API, forms, admin actions)
                        </label>
                        <label>
                            <input type="radio" name="block_type" value="full">
                            🔒 Complete HTTP Block (403 immediately)
                        </label>
                    </div>
                </div>
                
                <div class="ban-form-group radio-group">
                    <label>Ban Scope:</label>
                    <div>
                        <label>
                            <input type="radio" name="ban_scope" value="client" checked>
                            Client Fingerprint
                        </label>
                        <label>
                            <input type="radio" name="ban_scope" value="ip">
                            IP Address
                        </label>
                    </div>
                </div>
                
                <div class="ban-form-group radio-group">
                    <label>Duration:</label>
                    <div>
                        <label>
                            <input type="radio" name="ban_type" value="temporary">
                            Temporary (Level based)
                        </label>
                        <label>
                            <input type="radio" name="ban_type" value="permanent" checked>
                            Permanent
                        </label>
                    </div>
                </div>
                
                <div class="ban-form-group" id="ban-level-group" style="display: none;">
                    <label for="ban_level">Ban Level:</label>
                    <select name="ban_level" id="ban_level">
                        <?php 
                        // Generate options dynamically from Settings Manager
                        require_once ARCANOV_SECURITY_PATH . 'admin/class-settings-manager.php';
                        $ban_ladder = Arcanov_Security_Settings_Manager::DEFAULTS['ban_ladder'];
                        $max_level = Arcanov_Security_IP_Blocker::get_max_level();
                        
                        foreach ($ban_ladder as $level => $duration) {
                            if ($level >= $max_level) continue; // Skip permanent level
                            
                            // Convert duration to human readable
                            $duration_text = '';
                            if ($duration < 60) {
                                $duration_text = $duration . ' seconds';
                            } elseif ($duration < 3600) {
                                $minutes = $duration / 60;
                                $duration_text = $minutes . ' minutes';
                            } elseif ($duration < 86400) {
                                $hours = $duration / 3600;
                                $duration_text = $hours . ' hours';
                            } else {
                                $days = $duration / 86400;
                                $duration_text = $days . ' days';
                            }
                            
                            echo '<option value="' . $level . '">Level ' . $level . ' - ' . $duration_text . '</option>';
                        }
                        ?>
                    </select>
                </div>
                
                <div class="ban-form-group">
                    <label for="ban_reason">Reason:</label>
                    <textarea name="ban_reason" id="ban_reason" rows="3" placeholder="DDoS Attack / Malicious Behavior / Manual Admin Decision"></textarea>
                </div>
                
                <div class="ban-warning" id="ban-warning">
                    <strong>Warning:</strong> This will ban the selected scope. Choose carefully.
                </div>
                
                <input type="hidden" name="banned_value" id="banned_value">
            </form>
        </div>
        <div class="modal-footer">
            <button type="button" class="button" id="cancel-ban">Cancel</button>
            <button type="button" class="button button-primary" id="confirm-ban">Create Ban</button>
        </div>
    </div>
</div>

<script>
jQuery(document).ready(function($) {
    // Ban client button click
    $('.ban-client').on('click', function(e) {
        e.preventDefault();
        
        const clientId = $(this).data('client-id');
        const clientIp = $(this).data('client-ip');
        
        // Store data for form
        window.banClientData = {
            clientId: clientId,
            clientIp: clientIp
        };
        
        // Reset form to defaults
        $('#ban-form')[0].reset();
        $('input[name="block_type"][value="endpoint"]').prop('checked', true);
        $('input[name="ban_scope"][value="client"]').prop('checked', true);
        $('input[name="ban_type"][value="permanent"]').prop('checked', true);
        $('#ban-level-group').hide();
        
        // Update banned value
        updateBannedValue();
        
        // Show modal
        $('#ban-modal').show().addClass('show');
        $('body').addClass('modal-open');
    });
    
    // Update banned value when scope changes
    $('input[name="ban_scope"]').on('change', function() {
        updateBannedValue();
        updateWarning();
    });
    
    // Show/hide level selection for temporary bans
    $('input[name="ban_type"]').on('change', function() {
        if ($(this).val() === 'temporary') {
            $('#ban-level-group').show();
        } else {
            $('#ban-level-group').hide();
        }
        updateWarning();
    });
    
    // Update warning when block type changes
    $('input[name="block_type"]').on('change', function() {
        updateWarning();
    });
    
    function updateBannedValue() {
        const scope = $('input[name="ban_scope"]:checked').val();
        let value = '';
        
        switch (scope) {
            case 'client':
                value = window.banClientData.clientId;
                break;
            case 'ip':
                value = window.banClientData.clientIp;
                break;
        }
        
        $('#banned_value').val(value);
    }
    
    function updateWarning() {
        const blockType = $('input[name="block_type"]:checked').val();
        const banType = $('input[name="ban_type"]:checked').val();
        const scope = $('input[name="ban_scope"]:checked').val();
        
        let warning = '';
        let isError = false;
        
        if (blockType === 'full') {
            warning = '<strong>FULL BLOCK:</strong> This will completely block HTTP access (403 error) for all ';
            isError = true;
        } else {
            warning = '<strong>ENDPOINT BLOCK:</strong> This will block API/form access for all ';
        }
        
        switch (scope) {
            case 'client':
                warning += 'requests from this client fingerprint.';
                break;
            case 'ip':
                warning += 'requests from this IP address.';
                break;
        }
        
        if (banType === 'permanent') {
            warning += ' <strong>PERMANENT</strong> - will not expire automatically.';
            isError = true;
        }
        
        const warningEl = $('#ban-warning');
        warningEl.html(warning);
        
        if (isError) {
            warningEl.addClass('danger');
        } else {
            warningEl.removeClass('danger');
        }
    }
    
    // Close modal handlers (X button and backdrop)
    $('#cancel-ban, .close-modal').on('click', function() {
        $('#ban-modal').removeClass('show').hide();
        $('body').removeClass('modal-open');
    });
    
    // Close ban modal on backdrop click (same as details modal)
    $(document).on('click', '#ban-modal .modal-backdrop', function() {
        $('#ban-modal').removeClass('show').hide();
        $('body').removeClass('modal-open');
    });
    
    // Prevent closing when clicking inside ban modal content
    $(document).on('click', '#ban-modal .modal-content', function(e) {
        e.stopPropagation();
    });
    
    // ESC key to close ban modal (consistency with details modal)
    $(document).on('keyup', function(e) {
        if (e.key === 'Escape' && $('#ban-modal').is(':visible')) {
            $('#ban-modal').removeClass('show').hide();
            $('body').removeClass('modal-open');
        }
    });
    
    // Confirm ban
    $('#confirm-ban').on('click', function() {
        // Create hidden form with all data
        const banScope = $('input[name="ban_scope"]:checked').val();
        const banType = $('input[name="ban_type"]:checked').val();
        const blockType = $('input[name="block_type"]:checked').val(); // ETAP 2
        const banDuration = banType === 'permanent' ? 'permanent' : $('#ban_level').val();
        const banReason = $('#ban_reason').val() || 'Manual admin ban';
        const bannedValue = $('#banned_value').val();
        
        // Create form dynamically 
        const form = $('<form>', {
            method: 'POST',
            action: window.location.href
        });
        
        // Add nonce
        form.append($('<input>', {
            type: 'hidden',
            name: '_wpnonce',
            value: '<?php echo wp_create_nonce('arcanov_security_manual_ban'); ?>'
        }));
        
        // Add form fields
        form.append($('<input>', {type: 'hidden', name: 'manual_ban', value: '1'}));
        form.append($('<input>', {type: 'hidden', name: 'ban_scope', value: banScope}));
        form.append($('<input>', {type: 'hidden', name: 'ban_duration', value: banDuration}));
        form.append($('<input>', {type: 'hidden', name: 'ban_reason', value: banReason}));
        form.append($('<input>', {type: 'hidden', name: 'block_type', value: blockType})); // ETAP 2
        form.append($('<input>', {type: 'hidden', name: 'client_id', value: window.banClientData.clientId}));
        form.append($('<input>', {type: 'hidden', name: 'client_ip', value: window.banClientData.clientIp}));
        
        // Submit form
        $('body').append(form);
        form.submit();
    });

});

// Global pagination helper function (outside jQuery scope)
function changePage(page, perPage) {
    const url = new URL(window.location);
    url.searchParams.set('paged', page);
    if (perPage) {
        url.searchParams.set('per_page', perPage);
    }
    window.location.href = url.toString();
}
</script>