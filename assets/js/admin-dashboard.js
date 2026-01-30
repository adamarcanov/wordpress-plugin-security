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
        // Initialize event handlers
        initEventHandlers();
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
    }
    
    // Initialize when document ready
    $(document).ready(function() {
        if ($('.arcanov-security-admin').length) {
            initDashboard();
        }
    });
    
})(jQuery);