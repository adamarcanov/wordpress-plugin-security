<?php
/**
 * Security Logs View
 */

// Pagination
$page = isset($_GET['paged']) ? absint($_GET['paged']) : 1;
$per_page = 50;
$offset = ($page - 1) * $per_page;

// Filters
$severity_filter = isset($_GET['severity']) ? sanitize_text_field($_GET['severity']) : '';
$event_type_filter = isset($_GET['event_type']) ? sanitize_text_field($_GET['event_type']) : '';

// Build query args
$args = [
    'limit' => $per_page,
    'offset' => $offset
];

if ($severity_filter) {
    $args['severity'] = $severity_filter;
}

if ($event_type_filter) {
    $args['event_type'] = $event_type_filter;
}

// Get logs
$logs = Arcanov_Security_Logger::get_logs($args);
$total_logs = Arcanov_Security_Logger::get_logs_count($args);
$total_pages = ceil($total_logs / $per_page);

?>

<div class="wrap arcanov-security-admin">
    <h1>
        <span class="dashicons dashicons-list-view"></span>
        Security Logs
    </h1>
    
    <!-- Filters -->
    <div class="arcanov-filters">
        <form method="get">
            <input type="hidden" name="page" value="arcanov-security-logs">
            
            <select name="severity" id="severity-filter">
                <option value="">All Severities</option>
                <option value="info" <?php selected($severity_filter, 'info'); ?>>Info</option>
                <option value="low" <?php selected($severity_filter, 'low'); ?>>Low</option>
                <option value="medium" <?php selected($severity_filter, 'medium'); ?>>Medium</option>
                <option value="high" <?php selected($severity_filter, 'high'); ?>>High</option>
                <option value="critical" <?php selected($severity_filter, 'critical'); ?>>Critical</option>
            </select>
            
            <select name="event_type" id="event-type-filter">
                <option value="">All Event Types</option>
                <option value="ip_blocked" <?php selected($event_type_filter, 'ip_blocked'); ?>>IP Blocked</option>
                <option value="rate_limit_exceeded" <?php selected($event_type_filter, 'rate_limit_exceeded'); ?>>Rate Limit</option>
                <option value="csrf_failed" <?php selected($event_type_filter, 'csrf_failed'); ?>>CSRF Failed</option>
                <option value="honeypot_filled" <?php selected($event_type_filter, 'honeypot_filled'); ?>>Honeypot Filled</option>
                <option value="threat_detected" <?php selected($event_type_filter, 'threat_detected'); ?>>Threat Detected</option>
            </select>
            
            <button type="submit" class="button">Filter</button>
            
            <?php if ($severity_filter || $event_type_filter) : ?>
                <a href="<?php echo esc_url(admin_url('admin.php?page=arcanov-security-logs')); ?>" class="button">Clear Filters</a>
            <?php endif; ?>
            
            <button type="button" class="button button-secondary clear-logs" style="float: right;">
                Clear All Logs
            </button>
        </form>
    </div>
    
    <!-- Logs Table -->
    <div class="arcanov-panel" style="margin-top: 20px;">
        <table class="wp-list-table widefat fixed striped">
            <thead>
                <tr>
                    <th style="width: 150px;">Time</th>
                    <th style="width: 100px;">Severity</th>
                    <th style="width: 150px;">Event Type</th>
                    <th>Message</th>
                    <th style="width: 120px;">IP Address</th>
                    <th style="width: 80px;">Details</th>
                </tr>
            </thead>
            <tbody>
                <?php if (empty($logs)) : ?>
                    <tr>
                        <td colspan="6" style="text-align: center; padding: 40px;">
                            No logs found.
                        </td>
                    </tr>
                <?php else : ?>
                    <?php foreach ($logs as $log) : ?>
                        <tr>
                            <td>
                                <strong><?php echo esc_html(date('Y-m-d', strtotime($log->created_at))); ?></strong>
                                <br>
                                <small><?php echo esc_html(date('H:i:s', strtotime($log->created_at))); ?></small>
                            </td>
                            <td>
                                <span class="severity-badge severity-<?php echo esc_attr($log->severity); ?>">
                                    <?php echo esc_html(ucfirst($log->severity)); ?>
                                </span>
                            </td>
                            <td>
                                <code><?php echo esc_html($log->event_type); ?></code>
                            </td>
                            <td>
                                <?php echo esc_html($log->message); ?>
                            </td>
                            <td>
                                <code><?php echo esc_html($log->client_ip ?: 'N/A'); ?></code>
                            </td>
                            <td>
                                <?php if ($log->event_data) : ?>
                                    <button type="button" class="button button-small view-details" 
                                            data-details="<?php echo esc_attr($log->event_data); ?>">
                                        View
                                    </button>
                                <?php else : ?>
                                    -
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
                <span class="displaying-num">
                    <?php echo esc_html(number_format($total_logs)); ?> items
                </span>
                
                <?php
                $pagination_args = [
                    'base' => add_query_arg('paged', '%#%'),
                    'format' => '',
                    'current' => $page,
                    'total' => $total_pages,
                    'prev_text' => '&laquo;',
                    'next_text' => '&raquo;'
                ];
                
                echo paginate_links($pagination_args);
                ?>
            </div>
        </div>
    <?php endif; ?>
    
</div>

<!-- Details Modal -->
<div id="log-details-modal" style="display: none;">
    <div class="modal-backdrop"></div>
    <div class="modal-content">
        <div class="modal-header">
            <h2>Event Details</h2>
            <button type="button" class="close-modal">&times;</button>
        </div>
        <div class="modal-body">
            <pre id="log-details-content"></pre>
        </div>
    </div>
</div>

<style>
.arcanov-filters {
    background: #fff;
    padding: 15px;
    border: 1px solid #ccd0d4;
    border-radius: 4px;
    margin-top: 20px;
}

.arcanov-filters select {
    margin-right: 10px;
}

#log-details-modal .modal-backdrop {
    position: fixed;
    top: 0;
    left: 0;
    right: 0;
    bottom: 0;
    background: rgba(0,0,0,0.7);
    z-index: 100000;
}

#log-details-modal .modal-content {
    position: fixed;
    top: 50%;
    left: 50%;
    transform: translate(-50%, -50%);
    background: #fff;
    padding: 0;
    border-radius: 4px;
    max-width: 600px;
    width: 90%;
    max-height: 80vh;
    overflow: auto;
    z-index: 100001;
}

#log-details-modal .modal-header {
    padding: 15px 20px;
    border-bottom: 1px solid #ccd0d4;
    display: flex;
    justify-content: space-between;
    align-items: center;
}

#log-details-modal .modal-header h2 {
    margin: 0;
}

#log-details-modal .close-modal {
    background: none;
    border: none;
    font-size: 24px;
    cursor: pointer;
    color: #666;
}

#log-details-modal .modal-body {
    padding: 20px;
}

#log-details-modal pre {
    background: #f5f5f5;
    padding: 15px;
    border-radius: 4px;
    overflow: auto;
    max-height: 400px;
}
</style>

<script>
jQuery(document).ready(function($) {
    // View details
    $('.view-details').on('click', function() {
        const details = $(this).data('details');
        
        // Handle different data types safely
        let formatted;
        try {
            if (typeof details === 'string') {
                // Try to parse as JSON
                const parsed = JSON.parse(details);
                formatted = JSON.stringify(parsed, null, 2);
            } else if (typeof details === 'object' && details !== null) {
                // Already an object
                formatted = JSON.stringify(details, null, 2);
            } else {
                // Fallback
                formatted = String(details || 'No data available');
            }
        } catch (e) {
            // Invalid JSON, display as plain text
            formatted = String(details || 'Invalid data format');
        }
        
        $('#log-details-content').text(formatted);
        $('#log-details-modal').show();
    });
    
    // Close modal
    $('.close-modal, .modal-backdrop').on('click', function() {
        $('#log-details-modal').hide();
    });
});
</script>