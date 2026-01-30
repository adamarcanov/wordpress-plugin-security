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
                </form>
            </div>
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