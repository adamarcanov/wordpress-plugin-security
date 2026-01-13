<?php
/**
 * Admin Dashboard View
 */

// Get statistics
$stats = Arcanov_Security_Dashboard_Stats::get_stats();
$recent_threats = Arcanov_Security_Dashboard_Stats::get_recent_threats(5);

?>

<div class="wrap arcanov-security-admin">
    <h1>
        <span class="dashicons dashicons-shield"></span>
        Arcanov Security Dashboard
    </h1>
    
    <!-- Statistics Cards -->
    <div class="arcanov-stats-grid">
        
        <!-- Blocked Today -->
        <div class="arcanov-stat-card">
            <div class="stat-icon blocked">
                <span class="dashicons dashicons-dismiss"></span>
            </div>
            <div class="stat-content">
                <h3 id="blocked-today"><?php echo esc_html($stats['blocked_today']); ?></h3>
                <p>Blocked Today</p>
            </div>
        </div>
        
        <!-- Blocked This Week -->
        <div class="arcanov-stat-card">
            <div class="stat-icon info">
                <span class="dashicons dashicons-calendar-alt"></span>
            </div>
            <div class="stat-content">
                <h3><?php echo esc_html($stats['blocked_week']); ?></h3>
                <p>Blocked This Week</p>
            </div>
        </div>
        
        <!-- Active Bans -->
        <div class="arcanov-stat-card">
            <div class="stat-icon warning">
                <span class="dashicons dashicons-warning"></span>
            </div>
            <div class="stat-content">
                <h3 id="total-bans"><?php echo esc_html($stats['active_bans']); ?></h3>
                <p>Active Bans</p>
            </div>
        </div>
        
        <!-- Top Threat -->
        <div class="arcanov-stat-card">
            <div class="stat-icon critical">
                <span class="dashicons dashicons-shield-alt"></span>
            </div>
            <div class="stat-content">
                <h3 id="top-threat"><?php echo esc_html($stats['top_threat']); ?></h3>
                <p>Top Threat Type</p>
            </div>
        </div>
        
    </div>
    
    <!-- Main Content Grid -->
    <div class="arcanov-dashboard-grid">
        
        <!-- Recent Threats -->
        <div class="arcanov-panel">
            <div class="panel-header">
                <h2>Recent Threats</h2>
                <a href="<?php echo esc_url(admin_url('admin.php?page=arcanov-security-logs&severity=high')); ?>" class="button button-small">
                    View All
                </a>
            </div>
            <div class="panel-content">
                <?php if (empty($recent_threats)) : ?>
                    <p class="no-data">No recent threats detected. Your site is secure! ðŸŽ‰</p>
                <?php else : ?>
                    <table class="wp-list-table widefat fixed striped">
                        <thead>
                            <tr>
                                <th>Time</th>
                                <th>Event</th>
                                <th>Severity</th>
                                <th>IP</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php foreach ($recent_threats as $threat) : ?>
                                <tr>
                                    <td>
                                        <?php echo esc_html(
                                            human_time_diff(strtotime($threat->created_at), current_time('timestamp'))
                                        ); ?> ago
                                    </td>
                                    <td>
                                        <strong><?php echo esc_html(ucwords(str_replace('_', ' ', $threat->event_type))); ?></strong>
                                        <br>
                                        <small><?php echo esc_html($threat->message); ?></small>
                                    </td>
                                    <td>
                                        <span class="severity-badge severity-<?php echo esc_attr($threat->severity); ?>">
                                            <?php echo esc_html(ucfirst($threat->severity)); ?>
                                        </span>
                                    </td>
                                    <td>
                                        <code><?php echo esc_html($threat->client_ip); ?></code>
                                    </td>
                                </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>
                <?php endif; ?>
            </div>
        </div>
        
        <!-- Security Status -->
        <div class="arcanov-panel">
            <div class="panel-header">
                <h2>Security Layers Status</h2>
            </div>
            <div class="panel-content">
                <ul class="security-layers-status">
                    <?php
                    $layers = [
                        'ip_blocker_enabled' => 'IP Blocker',
                        'rate_limit_enabled' => 'Rate Limiting',
                        'csrf_enabled' => 'CSRF Protection',
                        'honeypot_enabled' => 'Honeypot',
                        'timing_enabled' => 'Timing Analysis',
                        'behavioral_enabled' => 'Behavioral Analysis',
                        'recaptcha_enabled' => 'reCAPTCHA',
                        'threat_detection_enabled' => 'Threat Detection'
                    ];
                    
                    foreach ($layers as $key => $label) :
                        $enabled = Arcanov_Security_Settings_Manager::get($key);
                    ?>
                        <li class="<?php echo $enabled ? 'enabled' : 'disabled'; ?>">
                            <span class="status-icon">
                                <?php if ($enabled) : ?>
                                    <span class="dashicons dashicons-yes-alt"></span>
                                <?php else : ?>
                                    <span class="dashicons dashicons-dismiss"></span>
                                <?php endif; ?>
                            </span>
                            <span class="layer-name"><?php echo esc_html($label); ?></span>
                            <span class="status-text">
                                <?php echo $enabled ? 'Active' : 'Disabled'; ?>
                            </span>
                        </li>
                    <?php endforeach; ?>
                </ul>
                
                <div style="margin-top: 20px; text-align: center;">
                    <a href="<?php echo esc_url(admin_url('admin.php?page=arcanov-security-settings')); ?>" class="button button-primary">
                        Configure Settings
                    </a>
                </div>
            </div>
        </div>
        
    </div>
    
    <!-- Threat Breakdown Chart Placeholder -->
    <div class="arcanov-panel" style="margin-top: 20px;">
        <div class="panel-header">
            <h2>Threat Activity (Last 7 Days)</h2>
        </div>
        <div class="panel-content">
            <canvas id="blocked-requests-chart" height="100"></canvas>
            <p class="chart-note">
                <em>Note: Chart visualization requires Chart.js library (to be implemented)</em>
            </p>
        </div>
    </div>
    
</div>

<style>
.arcanov-stats-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
    gap: 20px;
    margin: 20px 0;
}

.arcanov-stat-card {
    background: #fff;
    border: 1px solid #ccd0d4;
    border-radius: 4px;
    padding: 20px;
    display: flex;
    align-items: center;
    gap: 15px;
}

.stat-icon {
    width: 60px;
    height: 60px;
    border-radius: 50%;
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: 28px;
}

.stat-icon.blocked { background: #dc3232; color: #fff; }
.stat-icon.info { background: #00a0d2; color: #fff; }
.stat-icon.warning { background: #ffb900; color: #fff; }
.stat-icon.critical { background: #46b450; color: #fff; }

.stat-content h3 {
    margin: 0;
    font-size: 32px;
    font-weight: 600;
}

.stat-content p {
    margin: 5px 0 0;
    color: #666;
}

.arcanov-dashboard-grid {
    display: grid;
    grid-template-columns: 2fr 1fr;
    gap: 20px;
    margin-top: 20px;
}

.arcanov-panel {
    background: #fff;
    border: 1px solid #ccd0d4;
    border-radius: 4px;
}

.panel-header {
    padding: 15px 20px;
    border-bottom: 1px solid #ccd0d4;
    display: flex;
    justify-content: space-between;
    align-items: center;
}

.panel-header h2 {
    margin: 0;
    font-size: 18px;
}

.panel-content {
    padding: 20px;
}

.severity-badge {
    padding: 4px 8px;
    border-radius: 3px;
    font-size: 11px;
    font-weight: 600;
    text-transform: uppercase;
}

.severity-info { background: #d5e5f7; color: #0073aa; }
.severity-low { background: #e8f5e9; color: #46b450; }
.severity-medium { background: #fff3cd; color: #856404; }
.severity-high { background: #f8d7da; color: #721c24; }
.severity-critical { background: #f5c6cb; color: #721c24; }

.security-layers-status {
    list-style: none;
    margin: 0;
    padding: 0;
}

.security-layers-status li {
    padding: 12px;
    border-bottom: 1px solid #f0f0f0;
    display: flex;
    align-items: center;
    gap: 10px;
}

.security-layers-status li:last-child {
    border-bottom: none;
}

.security-layers-status li.enabled .status-icon {
    color: #46b450;
}

.security-layers-status li.disabled .status-icon {
    color: #dc3232;
}

.layer-name {
    flex: 1;
}

.status-text {
    font-weight: 600;
    font-size: 12px;
}

.no-data {
    text-align: center;
    padding: 40px;
    color: #666;
}

.chart-note {
    text-align: center;
    color: #666;
    margin-top: 10px;
}

@media (max-width: 782px) {
    .arcanov-dashboard-grid {
        grid-template-columns: 1fr;
    }
}
</style>