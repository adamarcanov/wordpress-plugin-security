<?php
/**
 * Banned IPs View
 */

// Get all active bans
$active_bans = Arcanov_Security_IP_Blocker::get_all_active_bans();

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
        Banned IPs
    </h1>
    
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
</style>

<script>
jQuery(document).ready(function($) {
    $('.unban-ip').closest('form').on('submit', function() {
        return confirm('Are you sure you want to unban this client?');
    });
});
</script>