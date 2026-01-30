/**
 * Admin Dashboard JavaScript
 * 
 * Charts, live stats, and interactions for admin panel
 */
(function($) {
    'use strict';
    
    /**
     * Initialize dashboard
     */
    function initDashboard() {
        // Load stats
        loadStats();
        
        // Refresh stats every 30 seconds
        // setInterval(loadStats, 30000);
        
        // Initialize charts
        initCharts();
        
        // Initialize event handlers
        initEventHandlers();
    }
    
    /**
     * Load statistics via AJAX
     */
    function loadStats() {
        console.log( arcanovAdmin )
        $.ajax({
            url: arcanovAdmin.ajaxUrl,
            method: 'POST',
            data: {
                action: 'arcanov_security_get_stats',
                nonce: arcanovAdmin.adminNonce
            },
            success: function(response) {
                if (response.success) {
                    updateStats(response.data);
                }
            }
        });
    }
    
    /**
     * Update stats in DOM
     */
    function updateStats(data) {
        $('#blocked-today').text(data.blocked_today || 0);
        $('#total-bans').text(data.total_bans || 0);
        $('#top-threat').text(data.top_threat || 'None');
    }
    
    /**
     * Initialize charts
     */
    function initCharts() {
        // Blocked requests chart (placeholder - requires Chart.js)
        const ctx = document.getElementById('blocked-requests-chart');
        if (ctx && typeof Chart !== 'undefined') {
            // Will be implemented when Chart.js is enqueued
        }
    }
    
    /**
     * Initialize event handlers
     */
    function initEventHandlers() {
        // Unban IP button
        $('.unban-ip').on('click', function(e) {
            e.preventDefault();
            
            const clientId = $(this).data('client-id');
            
            if (!confirm('Are you sure you want to unban this client?')) {
                return;
            }
            
            $.ajax({
                url: arcanovAdmin.ajaxUrl,
                method: 'POST',
                data: {
                    action: 'arcanov_security_unban_ip',
                    nonce: arcanovAdmin.adminNonce,
                    client_id: clientId
                },
                success: function(response) {
                    if (response.success) {
                        location.reload();
                    } else {
                        alert('Failed to unban: ' + response.data.message);
                    }
                }
            });
        });
        
        // Clear logs button
        $('.clear-logs').on('click', function(e) {
            e.preventDefault();
            
            if (!confirm('Are you sure you want to clear all logs? This cannot be undone.')) {
                return;
            }
            
            $.ajax({
                url: arcanovAdmin.ajaxUrl,
                method: 'POST',
                data: {
                    action: 'arcanov_security_clear_logs',
                    nonce: arcanovAdmin.adminNonce
                },
                success: function(response) {
                    if (response.success) {
                        location.reload();
                    } else {
                        alert('Failed to clear logs: ' + response.data.message);
                    }
                }
            });
        });
    }
    
    // Initialize when document ready
    $(document).ready(function() {
        if ($('.arcanov-security-admin').length) {
            initDashboard();
        }

        $('.dns-lookup').each(function() {
            const $dnsElement = $(this);
            const ip = $dnsElement.data('ip');
            const $loading = $dnsElement.find('.dns-loading');
            const $result = $dnsElement.find('.dns-result');
            const $button = $dnsElement.find('.dns-lookup__button');
            
            $button.on('click', function() {
                // Perform async DNS lookup via WordPress AJAX
                $loading.show();
                
                $.ajax({
                    url: arcanovAdmin.ajaxUrl,
                    type: 'POST',
                    data: {
                        action: 'arcanov_dns_lookup',
                        ip: ip,
                        nonce: arcanovAdmin.dnsNonce
                    },
                    timeout: 5000, // 5000ms timeout per lookup
                    success: function(response) {
                        if (response.success && response.data.domain) {
                            $loading.hide();
                            $button.hide();
                            $result.text(response.data.domain).show();
                        } else {
                            $button.hide();
                            $loading.text('DNS not available').css('color', '#999');
                        }
                    },
                    error: function() {
                        $loading.text('DNS timeout').css('color', '#999');
                    }
                });
            });
        });
    });
    
})(jQuery);