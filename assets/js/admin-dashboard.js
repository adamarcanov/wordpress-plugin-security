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
        // loadStats();
        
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
        $.ajax({
            url: arcanovAdmin.ajaxurl,
            method: 'POST',
            data: {
                action: 'arcanov_security_get_stats',
                nonce: arcanovAdmin.nonce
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
                url: arcanovAdmin.ajaxurl,
                method: 'POST',
                data: {
                    action: 'arcanov_security_unban_ip',
                    nonce: arcanovAdmin.nonce,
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
                url: arcanovAdmin.ajaxurl,
                method: 'POST',
                data: {
                    action: 'arcanov_security_clear_logs',
                    nonce: arcanovAdmin.nonce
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
    });
    
})(jQuery);