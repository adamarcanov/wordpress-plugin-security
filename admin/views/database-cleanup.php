<?php
/**
 * Database Cleanup View
 * 
 * Shows cleanup history and allows manual cleanup
 */

global $wpdb;

// Handle manual cleanup
if (isset($_POST['run_cleanup_now']) && check_admin_referer('arcanov_security_manual_cleanup')) {
    require_once ARCANOV_SECURITY_PATH . 'includes/class-database-manager.php';
    
    $cleanup_result = Arcanov_Security_Database_Manager::cleanup_old_records();
    
    if ($cleanup_result) {
        $total_deleted = array_sum($cleanup_result);
        echo '<div class="notice notice-success is-dismissible"><p>✅ Manual cleanup completed! Deleted ' . number_format($total_deleted) . ' records total.</p></div>';
    } else {
        echo '<div class="notice notice-error is-dismissible"><p>❌ Cleanup failed. Check error logs for details.</p></div>';
    }
}

// Handle trim URL stats
if (isset($_POST['trim_url_stats']) && check_admin_referer('arcanov_security_manual_cleanup')) {
    require_once ARCANOV_SECURITY_PATH . 'includes/class-database-manager.php';

    $updated = Arcanov_Security_Database_Manager::trim_url_stats();
    echo '<div class="notice notice-success is-dismissible"><p>✅ URL stats trimmed! Updated ' . number_format($updated) . ' fingerprint records.</p></div>';
}

// Handle purge fingerprint scope from storage
if (isset($_POST['purge_fingerprint_scope']) && check_admin_referer('arcanov_security_manual_cleanup')) {
    require_once ARCANOV_SECURITY_PATH . 'includes/class-database-manager.php';

    $deleted = Arcanov_Security_Database_Manager::purge_fingerprint_scope();
    echo '<div class="notice notice-success is-dismissible"><p>✅ Fingerprint scope cleared! Deleted ' . number_format($deleted) . ' storage records.</p></div>';
}

// Handle purge unverified fingerprints
if (isset($_POST['purge_unverified']) && check_admin_referer('arcanov_security_manual_cleanup')) {
    require_once ARCANOV_SECURITY_PATH . 'includes/class-database-manager.php';

    $deleted = Arcanov_Security_Database_Manager::purge_unverified_fingerprints();
    echo '<div class="notice notice-success is-dismissible"><p>✅ Unverified fingerprints purged! Deleted ' . number_format($deleted) . ' records.</p></div>';
}

// Get cleanup logs from Logger
$cleanup_logs = Arcanov_Security_Logger::get_logs([
    'event_type' => 'database_cleanup',
    'limit' => 30,
    'order' => 'DESC'
]);

// Get next cleanup time
$last_cleanup = get_option('arcanov_security_last_cleanup', 0);
$next_cleanup_time = $last_cleanup + (24 * 60 * 60); // +24 hours
$time_until_next = $next_cleanup_time - time();

// Get current database stats
$current_stats = [
    'total_logs' => $wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->prefix}arcanov_security_log"),
    'total_rates' => $wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->prefix}arcanov_security_rate_limits"),
    'total_storage' => $wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->prefix}arcanov_security_storage"),
    'total_threats' => $wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->prefix}arcanov_security_threat_details")
];

// Get database size information
$db_name = DB_NAME;

// Total size of all security plugin tables
$security_tables_size = $wpdb->get_results($wpdb->prepare("
    SELECT
        table_name,
        ROUND(((data_length + index_length) / 1024 / 1024), 2) AS size_mb
    FROM information_schema.TABLES
    WHERE table_schema = %s
    AND table_name LIKE %s
    ORDER BY (data_length + index_length) DESC
", $db_name, $wpdb->prefix . 'arcanov_security_%'));

// Calculate total security tables size
$total_security_size_mb = 0;
foreach ($security_tables_size as $table) {
    $total_security_size_mb += $table->size_mb;
}

// Get total WordPress database size
$total_db_size = $wpdb->get_row($wpdb->prepare("
    SELECT
        ROUND(SUM(data_length + index_length) / 1024 / 1024, 2) AS size_mb
    FROM information_schema.TABLES
    WHERE table_schema = %s
", $db_name));

$total_db_size_mb = $total_db_size ? $total_db_size->size_mb : 0;

// Calculate percentage
$security_percentage = $total_db_size_mb > 0 ? round(($total_security_size_mb / $total_db_size_mb) * 100, 2) : 0;

?>

<div class="wrap arcanov-security-admin">
    <h1>
        <span class="dashicons dashicons-database-remove"></span>
        Database Cleanup
    </h1>
    
    <!-- Current Status Panel -->
    <?php if (!empty($cleanup_logs)): ?>
    <div class="arcanov-stats-grid" style="margin: 20px 0;">
        <div class="arcanov-stat-card">
            <div class="stat-icon info">
                <span class="dashicons dashicons-clock"></span>
            </div>
            <div class="stat-content">
                <h3><?php echo $time_until_next > 0 ? human_time_diff(time(), $next_cleanup_time) : 'Overdue'; ?></h3>
                <p><?php echo $time_until_next > 0 ? 'Until Next Cleanup' : 'Next cleanup pending'; ?></p>
            </div>
        </div>
        
        <div class="arcanov-stat-card">
            <div class="stat-icon <?php echo $current_stats['total_logs'] > 10000 ? 'error' : ($current_stats['total_logs'] > 1000 ? 'warning' : 'info'); ?>">
                <span class="dashicons dashicons-admin-post"></span>
            </div>
            <div class="stat-content">
                <h3><?php echo number_format($current_stats['total_logs']); ?></h3>
                <p>Total Log Entries</p>
            </div>
        </div>
        
        <div class="arcanov-stat-card">
            <div class="stat-icon <?php echo $current_stats['total_rates'] > 5000 ? 'warning' : 'info'; ?>">
                <span class="dashicons dashicons-performance"></span>
            </div>
            <div class="stat-content">
                <h3><?php echo number_format($current_stats['total_rates']); ?></h3>
                <p>Rate Limit Records</p>
            </div>
        </div>
        
        <div class="arcanov-stat-card">
            <div class="stat-icon <?php echo $current_stats['total_threats'] > 100 ? 'error' : ($current_stats['total_threats'] > 10 ? 'warning' : 'success'); ?>">
                <span class="dashicons dashicons-shield-alt"></span>
            </div>
            <div class="stat-content">
                <h3><?php echo number_format($current_stats['total_threats']); ?></h3>
                <p>Threat Details</p>
            </div>
        </div>
    </div>

    <!-- Database Size Statistics -->
    <div class="arcanov-stats-grid" style="margin: 20px 0;">
        <div class="arcanov-stat-card">
            <div class="stat-icon info">
                <span class="dashicons dashicons-database"></span>
            </div>
            <div class="stat-content">
                <h3><?php echo number_format($total_db_size_mb, 2); ?> MB</h3>
                <p>Total WordPress Database</p>
            </div>
        </div>

        <div class="arcanov-stat-card">
            <div class="stat-icon <?php echo $total_security_size_mb > 100 ? 'warning' : ($total_security_size_mb > 50 ? 'info' : 'success'); ?>">
                <span class="dashicons dashicons-shield"></span>
            </div>
            <div class="stat-content">
                <h3><?php echo number_format($total_security_size_mb, 2); ?> MB</h3>
                <p>Security Plugin Tables (<?php echo $security_percentage; ?>%)</p>
            </div>
        </div>

        <div class="arcanov-stat-card">
            <div class="stat-icon info">
                <span class="dashicons dashicons-list-view"></span>
            </div>
            <div class="stat-content">
                <h3><?php echo count($security_tables_size); ?></h3>
                <p>Security Tables</p>
            </div>
        </div>

        <div class="arcanov-stat-card">
            <div class="stat-icon <?php
                $avg_size = count($security_tables_size) > 0 ? $total_security_size_mb / count($security_tables_size) : 0;
                echo $avg_size > 20 ? 'warning' : 'success';
            ?>">
                <span class="dashicons dashicons-chart-bar"></span>
            </div>
            <div class="stat-content">
                <h3><?php
                    $avg_size = count($security_tables_size) > 0 ? $total_security_size_mb / count($security_tables_size) : 0;
                    echo number_format($avg_size, 2);
                ?> MB</h3>
                <p>Average Table Size</p>
            </div>
        </div>
    </div>
    <?php endif; ?>
    
    <!-- Manual Cleanup Panel -->
    <div class="arcanov-panel" style="margin-top: 20px;">
        <div class="panel-header">
            <h2>Manual Cleanup</h2>
        </div>
        <div class="panel-body">
            <div class="panel-content">
                <?php if (empty($cleanup_logs)): ?>
                    <div class="notice notice-info inline" style="margin: 0 0 15px 0;">
                        <p><strong>No cleanup history found.</strong> Database cleanup runs automatically every 24 hours or can be triggered manually below. Once cleanup runs, you'll see detailed statistics and history here.</p>
                    </div>
                <?php endif; ?>
                
                <p>
                    <strong>Automatic cleanup runs every 24 hours.</strong> 
                    <?php if ($time_until_next > 0): ?>
                        Next automatic cleanup in <strong><?php echo human_time_diff(time(), $next_cleanup_time); ?></strong>.
                    <?php else: ?>
                        <span style="color: #d63638;">Next cleanup is overdue and will run on the next request.</span>
                    <?php endif; ?>
                </p>
                
                <form method="post" style="margin-top: 15px;">
                    <?php wp_nonce_field('arcanov_security_manual_cleanup'); ?>
                    <button type="submit" name="run_cleanup_now" class="button button-secondary"
                            onclick="return confirm('Are you sure you want to run database cleanup now? This will delete old records according to retention settings.')">
                        🗑️ Run Cleanup Now
                    </button>
                    <button type="submit" name="trim_url_stats" class="button button-secondary" style="margin-left: 8px;"
                            onclick="return confirm('Trim all fingerprint URL stats to last 50 URLs?')">
                        ✂️ Trim URL Stats
                    </button>
                    <button type="submit" name="purge_fingerprint_scope" class="button button-secondary" style="margin-left: 8px;"
                            onclick="return confirm('Delete all storage records with scope fingerprint? This scope is no longer used.')">
                        🗑️ Clear Fingerprint Scope
                    </button>
                    <button type="submit" name="purge_unverified" class="button button-secondary" style="margin-left: 8px;"
                            onclick="return confirm('Delete all unverified fingerprint records with no active ban?')">
                        🧹 Purge Unverified Fingerprints
                    </button>
                </form>
            </div>
        </div>
    </div>

    <!-- Storage Table Analysis -->
    <?php
    // Get storage statistics
    $storage_stats = $wpdb->get_row("
        SELECT
            COUNT(*) as total_records,
            COUNT(CASE WHEN expires_at < NOW() THEN 1 END) as expired_records,
            COUNT(CASE WHEN expires_at >= NOW() THEN 1 END) as active_records
        FROM {$wpdb->prefix}arcanov_security_storage
    ");

    $storage_by_scope = $wpdb->get_results("
        SELECT
            scope,
            COUNT(*) as count,
            COUNT(CASE WHEN expires_at < NOW() THEN 1 END) as expired,
            AVG(LENGTH(storage_value)) as avg_size_bytes
        FROM {$wpdb->prefix}arcanov_security_storage
        GROUP BY scope
        ORDER BY count DESC
    ");
    ?>

    <?php if ($storage_stats && $storage_stats->total_records > 0): ?>
    <div class="arcanov-panel" style="margin-top: 20px;">
        <div class="panel-header">
            <h2>Storage Table Analysis</h2>
            <span class="actions-count"><?php echo number_format($storage_stats->total_records); ?> records</span>
        </div>
        <div class="panel-content">
            <?php if ($storage_stats->expired_records > 0): ?>
                <div class="notice notice-warning inline" style="margin: 0 0 15px 0;">
                    <p>
                        <strong>⚠️ <?php echo number_format($storage_stats->expired_records); ?> expired records found!</strong>
                        These should be cleaned up automatically.
                        <?php if ($storage_stats->expired_records > 100): ?>
                            <strong>High count detected - consider running manual cleanup.</strong>
                        <?php endif; ?>
                    </p>
                </div>
            <?php endif; ?>

            <table class="arcanov-log-table">
                <thead>
                    <tr>
                        <th>Scope</th>
                        <th style="text-align: right;">Total Records</th>
                        <th style="text-align: right;">Expired</th>
                        <th style="text-align: right;">Active</th>
                        <th style="text-align: right;">Avg Size</th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ($storage_by_scope as $scope):
                        $active = $scope->count - $scope->expired;
                        $size_formatted = $scope->avg_size_bytes < 1024
                            ? number_format($scope->avg_size_bytes) . ' B'
                            : number_format($scope->avg_size_bytes / 1024, 2) . ' KB';
                    ?>
                        <tr>
                            <td><code><?php echo esc_html($scope->scope); ?></code></td>
                            <td style="text-align: right;"><?php echo number_format($scope->count); ?></td>
                            <td style="text-align: right; <?php echo $scope->expired > 0 ? 'color: #d63638; font-weight: bold;' : ''; ?>">
                                <?php echo number_format($scope->expired); ?>
                            </td>
                            <td style="text-align: right; color: #46b450;">
                                <?php echo number_format($active); ?>
                            </td>
                            <td style="text-align: right;"><?php echo $size_formatted; ?></td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
                <tfoot>
                    <tr style="background: #f0f0f1; font-weight: bold;">
                        <td>TOTAL</td>
                        <td style="text-align: right;"><?php echo number_format($storage_stats->total_records); ?></td>
                        <td style="text-align: right; <?php echo $storage_stats->expired_records > 0 ? 'color: #d63638;' : ''; ?>">
                            <?php echo number_format($storage_stats->expired_records); ?>
                        </td>
                        <td style="text-align: right; color: #46b450;">
                            <?php echo number_format($storage_stats->active_records); ?>
                        </td>
                        <td style="text-align: right;">-</td>
                    </tr>
                </tfoot>
            </table>

            <?php if ($storage_stats->expired_records > 0): ?>
                <p style="margin-top: 15px; color: #666; font-size: 13px;">
                    💡 <strong>Tip:</strong> Expired storage entries are automatically cleaned during the next scheduled cleanup.
                    Run manual cleanup above to remove them immediately.
                </p>
            <?php endif; ?>
        </div>
    </div>
    <?php endif; ?>

    <!-- Table Size Details -->
    <div class="arcanov-panel" style="margin-top: 20px;">
        <div class="panel-header">
            <h2>Security Tables Size Breakdown</h2>
            <span class="actions-count"><?php echo count($security_tables_size); ?> tables</span>
        </div>
        <div class="panel-content" style="padding: 0;">
            <?php if (!empty($security_tables_size)): ?>
                <table class="arcanov-log-table">
                    <thead>
                        <tr>
                            <th style="width: 50%;">Table Name</th>
                            <th style="width: 20%; text-align: right;">Size (MB)</th>
                            <th style="width: 15%; text-align: right;">Records</th>
                            <th style="width: 15%; text-align: right;">% of Plugin</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php foreach ($security_tables_size as $table):
                            $table_name_short = str_replace($wpdb->prefix . 'arcanov_security_', '', $table->table_name);
                            $table_percentage = $total_security_size_mb > 0 ? round(($table->size_mb / $total_security_size_mb) * 100, 1) : 0;

                            // Get record count for this table
                            $record_count = $wpdb->get_var("SELECT COUNT(*) FROM {$table->table_name}");

                            // Color coding based on size
                            $size_class = '';
                            if ($table->size_mb > 50) {
                                $size_class = 'style="color: #d63638; font-weight: bold;"';
                            } elseif ($table->size_mb > 20) {
                                $size_class = 'style="color: #dba617; font-weight: bold;"';
                            }
                        ?>
                            <tr>
                                <td>
                                    <code style="font-size: 12px;"><?php echo esc_html($table_name_short); ?></code>
                                </td>
                                <td style="text-align: right;" <?php echo $size_class; ?>>
                                    <?php echo number_format($table->size_mb, 2); ?> MB
                                </td>
                                <td style="text-align: right;">
                                    <?php echo number_format($record_count); ?>
                                </td>
                                <td style="text-align: right;">
                                    <div style="display: flex; align-items: center; justify-content: flex-end; gap: 8px;">
                                        <div style="flex: 0 0 60px; height: 8px; background: #e0e0e0; border-radius: 4px; overflow: hidden;">
                                            <div style="width: <?php echo min(100, $table_percentage); ?>%; height: 100%; background: <?php
                                                echo $table_percentage > 50 ? '#d63638' : ($table_percentage > 25 ? '#dba617' : '#46b450');
                                            ?>;"></div>
                                        </div>
                                        <span style="font-size: 11px; color: #666;"><?php echo $table_percentage; ?>%</span>
                                    </div>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    </tbody>
                    <tfoot>
                        <tr style="background: #f0f0f1; font-weight: bold;">
                            <td>TOTAL</td>
                            <td style="text-align: right;"><?php echo number_format($total_security_size_mb, 2); ?> MB</td>
                            <td style="text-align: right;"><?php
                                $total_records = array_sum(array_map(function($t) use ($wpdb) {
                                    return (int) $wpdb->get_var("SELECT COUNT(*) FROM {$t->table_name}");
                                }, $security_tables_size));
                                echo number_format($total_records);
                            ?></td>
                            <td style="text-align: right;">100%</td>
                        </tr>
                    </tfoot>
                </table>
            <?php else: ?>
                <div style="padding: 20px; text-align: center; color: #666;">
                    No security tables found.
                </div>
            <?php endif; ?>
        </div>
    </div>

    <!-- Cleanup History -->
    <div class="arcanov-panel" style="margin-top: 20px;">
        <div class="panel-header">
            <h2>Cleanup History</h2>
            <span class="actions-count"><?php echo count($cleanup_logs); ?> recent cleanups</span>
        </div>
        
        <div class="panel-content" style="padding: 0;">
            <table class="wp-list-table widefat fixed striped">
                <thead>
                    <tr>
                        <th style="width: 180px;">Date & Time</th>
                        <th style="width: 150px;">Triggered By</th>
                        <th style="width: 80px;">Status</th>
                        <th>Records Deleted</th>
                        <th style="width: 120px;">Total Deleted</th>
                    </tr>
                </thead>
                <tbody>
                    <?php if (empty($cleanup_logs)): ?>
                        <tr>
                            <td colspan="5" style="text-align: center; padding: 40px;">
                                <span class="dashicons dashicons-database" style="font-size: 48px; color: #00a0d2;"></span>
                                <p style="margin-top: 10px;">
                                    No cleanup history found. Database cleanup will create entries here when it runs.
                                </p>
                            </td>
                        </tr>
                    <?php else: ?>
                        <?php foreach ($cleanup_logs as $log): ?>
                            <?php
                            $event_data = json_decode($log->event_data, true);
                            $total_deleted = 0;
                            if ($event_data) {
                                $total_deleted = ($event_data['noise_logs_deleted'] ?? 0) + 
                                            ($event_data['security_logs_deleted'] ?? 0) + 
                                            ($event_data['rates_deleted'] ?? 0) + 
                                            ($event_data['bans_deleted'] ?? 0) + 
                                            ($event_data['storage_deleted'] ?? 0) + 
                                            ($event_data['threat_details_deleted'] ?? 0);
                            }
                            
                            // Determine trigger source
                            $trigger_source = 'Unknown';
                            $trigger_icon = '❓';
                            if ($log->client_ip === '127.0.0.1' || $log->client_ip === 'localhost') {
                                $trigger_source = '🤖 Automatic';
                            } elseif ($log->client_ip) {
                                $trigger_source = '👤 Manual (' . $log->client_ip . ')';
                                $trigger_icon = '👤';
                            }
                            ?>
                            <tr>
                                <td>
                                    <strong><?php echo esc_html(date('M j, Y H:i:s', strtotime($log->created_at))); ?></strong>
                                    <br>
                                    <small style="color: #666;">
                                        <?php echo esc_html(human_time_diff(strtotime($log->created_at), current_time('timestamp'))); ?> ago
                                    </small>
                                </td>
                                
                                <td>
                                    <?php echo esc_html($trigger_source); ?>
                                </td>
                                
                                <td>
                                    <?php if ($log->severity === 'info'): ?>
                                        <span class="status-badge success">✅ Success</span>
                                    <?php elseif ($log->severity === 'error'): ?>
                                        <span class="status-badge error">❌ Error</span>
                                    <?php else: ?>
                                        <span class="status-badge warning">⚠️ <?php echo ucfirst($log->severity); ?></span>
                                    <?php endif; ?>
                                </td>
                                
                                <td>
                                    <?php if ($event_data): ?>
                                        <div class="cleanup-details">
                                            <?php if (!empty($event_data['noise_logs_deleted'])): ?>
                                                <span class="cleanup-item">📝 <?php echo number_format($event_data['noise_logs_deleted']); ?> noise logs</span>
                                            <?php endif; ?>
                                            <?php if (!empty($event_data['security_logs_deleted'])): ?>
                                                <span class="cleanup-item">🚨 <?php echo number_format($event_data['security_logs_deleted']); ?> security logs</span>
                                            <?php endif; ?>
                                            <?php if (!empty($event_data['rates_deleted'])): ?>
                                                <span class="cleanup-item">⏱️ <?php echo number_format($event_data['rates_deleted']); ?> rate limits</span>
                                            <?php endif; ?>
                                            <?php if (!empty($event_data['storage_deleted'])): ?>
                                                <span class="cleanup-item">💾 <?php echo number_format($event_data['storage_deleted']); ?> storage</span>
                                            <?php endif; ?>
                                            <?php if (!empty($event_data['bans_deleted'])): ?>
                                                <span class="cleanup-item">🚫 <?php echo number_format($event_data['bans_deleted']); ?> bans</span>
                                            <?php endif; ?>
                                            <?php if (!empty($event_data['threat_details_deleted'])): ?>
                                                <span class="cleanup-item">⚡ <?php echo number_format($event_data['threat_details_deleted']); ?> threats</span>
                                            <?php endif; ?>
                                        </div>
                                    <?php else: ?>
                                        <em>No details available</em>
                                    <?php endif; ?>
                                </td>
                                
                                <td>
                                    <strong><?php echo number_format($total_deleted); ?></strong>
                                    <?php if ($event_data && isset($event_data['log_retention_days'])): ?>
                                        <br><small style="color: #666;">
                                            (<?php echo $event_data['log_retention_days']; ?>d retention)
                                        </small>
                                    <?php endif; ?>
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
.cleanup-details {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
}

.cleanup-item {
    display: inline-block;
    background: #f0f0f1;
    padding: 2px 6px;
    border-radius: 3px;
    font-size: 11px;
    white-space: nowrap;
}

.status-badge {
    display: inline-block;
    padding: 4px 8px;
    border-radius: 3px;
    font-size: 11px;
    font-weight: 600;
    text-align: center;
}

.status-badge.success {
    background: #d1e7dd;
    color: #0f5132;
}

.status-badge.error {
    background: #f8d7da;
    color: #721c24;
}

.status-badge.warning {
    background: #fff3cd;
    color: #856404;
}

.arcanov-stats-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
    gap: 20px;
    margin: 20px 0;
}

.arcanov-stat-card {
    background: #fff;
    border: 1px solid #c3c4c7;
    border-radius: 4px;
    padding: 20px;
    display: flex;
    align-items: center;
    gap: 15px;
}

.stat-icon {
    width: 50px;
    height: 50px;
    border-radius: 50%;
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: 20px;
}

.stat-icon.info { background: #e7f3ff; color: #0073aa; }
.stat-icon.success { background: #d1e7dd; color: #0f5132; }
.stat-icon.warning { background: #fff3cd; color: #856404; }
.stat-icon.error { background: #f8d7da; color: #721c24; }

.stat-content h3 {
    margin: 0;
    font-size: 24px;
    font-weight: 600;
    color: #1d2327;
}

.stat-content p {
    margin: 5px 0 0 0;
    color: #646970;
    font-size: 14px;
}
</style>