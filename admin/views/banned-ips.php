<?php
/**
 * Banned IPs View
 */

// Get all active bans
$active_bans = Arcanov_Security_IP_Blocker::get_all_active_bans();

// Get recent bans (last 2 hours, including expired ones)
global $wpdb;
$two_hours_ago = date('Y-m-d H:i:s', current_time('timestamp') - 7200); // 2 hours ago

$recent_bans = $wpdb->get_results($wpdb->prepare(
    "SELECT * FROM {$wpdb->prefix}arcanov_security_bans 
     WHERE created_at > %s
     ORDER BY created_at DESC 
     LIMIT 20",
    $two_hours_ago
));

// DEBUG: Get all bans info for troubleshooting
$current_wp_mysql_time = current_time('mysql');
$debug_info = [
    'total_bans_all_time' => $wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->prefix}arcanov_security_bans"),
    'active_bans_count' => $wpdb->get_var($wpdb->prepare(
        "SELECT COUNT(*) FROM {$wpdb->prefix}arcanov_security_bans WHERE (expires_at IS NULL OR expires_at > %s)",
        $current_wp_mysql_time
    )),
    'recent_bans_count' => count($recent_bans),
    'current_time_php' => date('Y-m-d H:i:s'),
    'current_time_mysql' => $wpdb->get_var("SELECT NOW()"),
    'wordpress_timezone' => get_option('timezone_string', 'UTC'),
    'php_timezone' => date_default_timezone_get(),
    'wordpress_gmt_offset' => get_option('gmt_offset', 0),
    'wordpress_current_time' => current_time('mysql'),
    'wordpress_current_time_gmt' => current_time('mysql', true),
];

// Handle unban action
if (isset($_POST['unban_client']) && check_admin_referer('arcanov_security_unban')) {
    $client_id = sanitize_text_field($_POST['client_id']);
    
    if (Arcanov_Security_IP_Blocker::unban($client_id)) {
        echo '<div class="notice notice-success is-dismissible"><p>Client unbanned successfully.</p></div>';
        // Refresh bans list
        $active_bans = Arcanov_Security_IP_Blocker::get_all_active_bans();
    } else {
        echo '<div class="notice notice-error is-dismissible"><p>Failed to unban client.</p></div>';
    }
}

?>

<div class="wrap arcanov-security-admin">
    <h1>
        <span class="dashicons dashicons-warning"></span>
        Banned Clients
    </h1>
    
    <!-- Debug Info Panel -->
    <div class="arcanov-panel" style="margin: 20px 0; border-left: 4px solid #00a0d2;">
        <div class="panel-header">
            <h2>Debug Information</h2>
            <small style="color: #666;">Database status and timing</small>
        </div>
        <div class="panel-content">
            <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 15px;">
                <div>
                    <strong>Total Bans (All Time):</strong><br>
                    <?php echo $debug_info['total_bans_all_time']; ?>
                </div>
                <div>
                    <strong>Active Bans:</strong><br>
                    <?php echo $debug_info['active_bans_count']; ?>
                </div>
                <div>
                    <strong>Recent Bans (2h):</strong><br>
                    <?php echo $debug_info['recent_bans_count']; ?>
                </div>
                <div>
                    <strong>PHP Time:</strong><br>
                    <?php echo $debug_info['current_time_php']; ?>
                </div>
                <div>
                    <strong>MySQL Time:</strong><br>
                    <?php echo $debug_info['current_time_mysql']; ?>
                </div>
                <div>
                    <strong>WordPress Time:</strong><br>
                    <?php echo $debug_info['wordpress_current_time']; ?>
                </div>
                <div>
                    <strong>WordPress GMT:</strong><br>
                    <?php echo $debug_info['wordpress_current_time_gmt']; ?>
                </div>
                <div>
                    <strong>WP Timezone:</strong><br>
                    <?php echo $debug_info['wordpress_timezone'] ?: 'Not Set'; ?>
                </div>
                <div>
                    <strong>PHP Timezone:</strong><br>
                    <?php echo $debug_info['php_timezone']; ?>
                </div>
                <div>
                    <strong>GMT Offset:</strong><br>
                    <?php echo $debug_info['wordpress_gmt_offset']; ?> hours
                </div>
                <div>
                    <strong>Time Difference:</strong><br>
                    <?php 
                    $php_time = strtotime($debug_info['current_time_php']);
                    $mysql_time = strtotime($debug_info['current_time_mysql']);
                    $wp_time = strtotime($debug_info['wordpress_current_time']);
                    $diff = abs($php_time - $mysql_time);
                    $wp_diff = abs($wp_time - $mysql_time);
                    echo "PHP-MySQL: {$diff}s<br>";
                    echo "WP-MySQL: {$wp_diff}s";
                    if ($diff > 60 || $wp_diff > 60) echo ' ⚠️';
                    ?>
                </div>
            </div>
        </div>
    </div>
    
    <!-- Statistics -->
    <div class="arcanov-stats-grid" style="margin: 20px 0;">
        <div class="arcanov-stat-card">
            <div class="stat-icon warning">
                <span class="dashicons dashicons-shield-alt"></span>
            </div>
            <div class="stat-content">
                <h3><?php echo count($active_bans); ?></h3>
                <p>Active Bans</p>
            </div>
        </div>
        
        <div class="arcanov-stat-card">
            <div class="stat-icon critical">
                <span class="dashicons dashicons-lock"></span>
            </div>
            <div class="stat-content">
                <h3>
                    <?php 
                    $permanent = array_filter($active_bans, function($ban) {
                        return $ban->ban_type === 'permanent';
                    });
                    echo count($permanent);
                    ?>
                </h3>
                <p>Permanent Bans</p>
            </div>
        </div>
        
        <div class="arcanov-stat-card">
            <div class="stat-icon info">
                <span class="dashicons dashicons-clock"></span>
            </div>
            <div class="stat-content">
                <h3>
                    <?php 
                    $temporary = array_filter($active_bans, function($ban) {
                        return $ban->ban_type === 'temporary';
                    });
                    echo count($temporary);
                    ?>
                </h3>
                <p>Temporary Bans</p>
            </div>
        </div>
    </div>
    
    <!-- Bans Table -->
    <div class="arcanov-panel">
        <div class="panel-header">
            <h2>Active Bans</h2>
        </div>
        <div class="panel-content" style="padding: 0;">
            <table class="wp-list-table widefat fixed striped">
                <thead>
                    <tr>
                        <th style="width: 120px;">IP Address</th>
                        <th style="width: 100px;">Ban Level</th>
                        <th style="width: 100px;">Type</th>
                        <th>Reason</th>
                        <th style="width: 150px;">Expires</th>
                        <th style="width: 150px;">Created</th>
                        <th style="width: 100px;">Actions</th>
                    </tr>
                </thead>
                <tbody>
                    <?php if (empty($active_bans)) : ?>
                        <tr>
                            <td colspan="7" style="text-align: center; padding: 40px;">
                                <span class="dashicons dashicons-smiley" style="font-size: 48px; color: #46b450;"></span>
                                <p style="margin-top: 10px;">No active bans. Your site is clean!</p>
                            </td>
                        </tr>
                    <?php else : ?>
                        <?php foreach ($active_bans as $ban) : ?>
                            <tr>
                                <td>
                                    <code><?php echo esc_html($ban->client_ip ?: 'N/A'); ?></code>
                                    <?php if ($ban->fingerprint_hash) : ?>
                                        <br>
                                        <small title="<?php echo esc_attr($ban->fingerprint_hash); ?>">
                                            Fingerprint: <?php echo esc_html(substr($ban->fingerprint_hash, 0, 12)); ?>...
                                        </small>
                                    <?php endif; ?>
                                </td>
                                <td>
                                    <span class="ban-level-badge level-<?php echo esc_attr($ban->ban_level); ?>">
                                        Level <?php echo esc_html($ban->ban_level); ?>
                                    </span>
                                </td>
                                <td>
                                    <?php if ($ban->ban_type === 'permanent') : ?>
                                        <span class="ban-type-badge permanent">Permanent</span>
                                    <?php else : ?>
                                        <span class="ban-type-badge temporary">Temporary</span>
                                    <?php endif; ?>
                                </td>
                                <td>
                                    <strong><?php echo esc_html(ucwords(str_replace('_', ' ', $ban->reason))); ?></strong>
                                </td>
                                <td>
                                    <?php if ($ban->expires_at) : ?>
                                        <?php
                                        $expires = strtotime($ban->expires_at);
                                        $now = current_time('timestamp');
                                        if ($expires > $now) {
                                            $time_left = human_time_diff($now, $expires);
                                            echo esc_html($time_left . ' remaining');
                                        } else {
                                            echo '<em>Expired (cleaning up...)</em>';
                                        }
                                        ?>
                                    <?php else : ?>
                                        <em>Never</em>
                                    <?php endif; ?>
                                </td>
                                <td>
                                    <?php echo esc_html(
                                        human_time_diff(strtotime($ban->created_at), current_time('timestamp'))
                                    ); ?> ago
                                </td>
                                <td>
                                    <form method="post" style="display: inline;">
                                        <?php wp_nonce_field('arcanov_security_unban'); ?>
                                        <input type="hidden" name="client_id" value="<?php echo esc_attr($ban->client_id); ?>">
                                        <button type="submit" name="unban_client" class="button button-small unban-ip">
                                            Unban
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
    
    <!-- Recent Bans (including expired) -->
    <div class="arcanov-panel" style="margin-top: 20px;">
        <div class="panel-header">
            <h2>Recent Bans (Last 2 Hours)</h2>
            <span style="color: #666; font-size: 14px;">Including expired bans for debugging</span>
        </div>
        <div class="panel-content" style="padding: 0;">
            <table class="wp-list-table widefat fixed striped">
                <thead>
                    <tr>
                        <th style="width: 120px;">Client ID</th>
                        <th style="width: 80px;">Level</th>
                        <th style="width: 80px;">Status</th>
                        <th>Reason</th>
                        <th style="width: 150px;">Duration</th>
                        <th style="width: 150px;">Created</th>
                    </tr>
                </thead>
                <tbody>
                    <?php if (empty($recent_bans)) : ?>
                        <tr>
                            <td colspan="6" style="text-align: center; padding: 40px;">
                                <span class="dashicons dashicons-clock" style="font-size: 48px; color: #666;"></span>
                                <p style="margin-top: 10px;">No bans in the last 2 hours</p>
                            </td>
                        </tr>
                    <?php else : ?>
                        <?php foreach ($recent_bans as $ban) : ?>
                            <?php
                            $is_expired = $ban->expires_at && strtotime($ban->expires_at) < current_time('timestamp');
                            $is_active = !$is_expired && ($ban->expires_at === null || strtotime($ban->expires_at) > current_time('timestamp'));
                            ?>
                            <tr class="<?php echo $is_expired ? 'ban-expired' : ($is_active ? 'ban-active' : 'ban-unknown'); ?>">
                                <td>
                                    <code><?php echo esc_html(substr($ban->client_id, 0, 16)); ?>...</code>
                                    <?php if ($ban->fingerprint_hash) : ?>
                                        <br>
                                        <small title="<?php echo esc_attr($ban->fingerprint_hash); ?>">
                                            FP: <?php echo esc_html(substr($ban->fingerprint_hash, 0, 12)); ?>...
                                        </small>
                                    <?php endif; ?>
                                </td>
                                <td>
                                    <span class="ban-level-badge level-<?php echo esc_attr($ban->ban_level); ?>">
                                        Level <?php echo esc_html($ban->ban_level); ?>
                                    </span>
                                </td>
                                <td>
                                    <?php if ($is_expired) : ?>
                                        <span class="ban-status-badge expired">Expired</span>
                                    <?php elseif ($is_active) : ?>
                                        <span class="ban-status-badge active">Active</span>
                                    <?php else : ?>
                                        <span class="ban-status-badge unknown">Unknown</span>
                                    <?php endif; ?>
                                </td>
                                <td>
                                    <strong><?php echo esc_html(ucwords(str_replace('_', ' ', $ban->reason))); ?></strong>
                                </td>
                                <td>
                                    <?php if ($ban->expires_at) : ?>
                                        <?php
                                        $expires = strtotime($ban->expires_at);
                                        $created = strtotime($ban->created_at);
                                        $duration_seconds = $expires - $created;
                                        $duration_minutes = round($duration_seconds / 60);
                                        
                                        if ($duration_minutes < 60) {
                                            echo $duration_minutes . ' min';
                                        } else {
                                            $duration_hours = round($duration_minutes / 60, 1);
                                            echo $duration_hours . ' hours';
                                        }
                                        ?>
                                        
                                        <?php if (!$is_expired) : ?>
                                            <br>
                                            <small style="color: #666;">
                                                <?php
                                                $now = current_time('timestamp');
                                                if ($expires > $now) {
                                                    $time_left = human_time_diff($now, $expires);
                                                    echo esc_html($time_left . ' left');
                                                }
                                                ?>
                                            </small>
                                        <?php endif; ?>
                                    <?php else : ?>
                                        <em>Permanent</em>
                                    <?php endif; ?>
                                </td>
                                <td>
                                    <?php echo esc_html(date('H:i:s', strtotime($ban->created_at))); ?>
                                    <br>
                                    <small style="color: #666;">
                                        <?php echo esc_html(
                                            human_time_diff(strtotime($ban->created_at), current_time('timestamp'))
                                        ); ?> ago
                                    </small>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                </tbody>
            </table>
        </div>
    </div>
    
    <!-- Ban Ladder Info -->
    <div class="arcanov-panel" style="margin-top: 20px;">
        <div class="panel-header">
            <h2>Ban Ladder Configuration</h2>
        </div>
        <div class="panel-content">
            <p>Strike levels and their corresponding ban durations:</p>
            <table class="wp-list-table widefat fixed">
                <thead>
                    <tr>
                        <th>Level</th>
                        <th>Duration</th>
                        <th>Description</th>
                    </tr>
                </thead>
                <tbody>
                    <tr>
                        <td><span class="ban-level-badge level-1">1</span></td>
                        <td>2 minutes</td>
                        <td>First offense - very short timeout</td>
                    </tr>
                    <tr>
                        <td><span class="ban-level-badge level-2">2</span></td>
                        <td>5 minutes</td>
                        <td>Second offense - short timeout</td>
                    </tr>
                    <tr>
                        <td><span class="ban-level-badge level-3">3</span></td>
                        <td>15 minutes</td>
                        <td>Third offense - moderate timeout</td>
                    </tr>
                    <tr>
                        <td><span class="ban-level-badge level-4">4</span></td>
                        <td>3 hours</td>
                        <td>Fourth offense - significant timeout</td>
                    </tr>
                    <tr>
                        <td><span class="ban-level-badge level-5">5</span></td>
                        <td>24 hours</td>
                        <td>Fifth offense - day-long ban</td>
                    </tr>
                    <tr>
                        <td><span class="ban-level-badge level-6">6</span></td>
                        <td>Permanent</td>
                        <td>Sixth offense - permanent ban</td>
                    </tr>
                </tbody>
            </table>
            
            <p style="margin-top: 15px;">
                <em>Note: Ban levels reset after 7 days of good behavior.</em>
            </p>
        </div>
    </div>
    
</div>

<style>
.ban-level-badge {
    display: inline-block;
    padding: 4px 10px;
    border-radius: 12px;
    font-size: 11px;
    font-weight: 600;
    color: #fff;
}

.ban-level-badge.level-1 { background: #46b450; }
.ban-level-badge.level-2 { background: #00a0d2; }
.ban-level-badge.level-3 { background: #ffb900; }
.ban-level-badge.level-4 { background: #ff8800; }
.ban-level-badge.level-5 { background: #dc3232; }
.ban-level-badge.level-6 { background: #000; }

.ban-type-badge {
    display: inline-block;
    padding: 4px 8px;
    border-radius: 3px;
    font-size: 11px;
    font-weight: 600;
    text-transform: uppercase;
}

.ban-type-badge.permanent {
    background: #f5c6cb;
    color: #721c24;
}

.ban-type-badge.temporary {
    background: #fff3cd;
    color: #856404;
}

/* Ban status badges */
.ban-status-badge {
    display: inline-block;
    padding: 4px 8px;
    border-radius: 3px;
    font-size: 11px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.5px;
}

.ban-status-badge.active {
    background: #f8d7da;
    color: #721c24;
}

.ban-status-badge.expired {
    background: #e2e3e5;
    color: #6c757d;
}

.ban-status-badge.unknown {
    background: #fff3cd;
    color: #856404;
}

/* Row styling based on ban status */
tr.ban-expired {
    opacity: 0.6;
}

tr.ban-active {
    background: rgba(248, 215, 218, 0.1);
}

</style>

<script>
jQuery(document).ready(function($) {
    $('.unban-ip').closest('form').on('submit', function() {
        return confirm('Are you sure you want to unban this client?');
    });
});
</script>