/**
 * CSRF Protection - Auto-intercept
 * 
 * Automatically adds CSRF challenge-response to all POST requests
 */
(function() {
    'use strict';
    
    /**
     * SHA-256 hash function
     */
    async function sha256(message) {
        const msgBuffer = new TextEncoder().encode(message);
        const hashBuffer = await crypto.subtle.digest('SHA-256', msgBuffer);
        const hashArray = Array.from(new Uint8Array(hashBuffer));
        return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
    }
    
    /**
     * Generate CSRF response
     */
    async function generateCSRFResponse(challenge) {
        const timestamp = Date.now();
        const response = await sha256(challenge + timestamp);
        
        return {
            csrf_response: response,
            csrf_timestamp: timestamp
        };
    }
    
    /**
     * Intercept fetch() requests
     */
    const originalFetch = window.fetch;
    window.fetch = async function(url, options = {}) {
        // Only add CSRF to POST/PUT/DELETE/PATCH requests
        const method = (options.method || 'GET').toUpperCase();
        
        if (['POST', 'PUT', 'DELETE', 'PATCH'].includes(method) && window.arcanovCSRF) {
            try {
                const csrf = await generateCSRFResponse(window.arcanovCSRF.challenge);
                
                // Add to body
                if (options.body) {
                    let bodyData;
                    
                    // Handle JSON body
                    if (typeof options.body === 'string') {
                        try {
                            bodyData = JSON.parse(options.body);
                            bodyData.csrf_response = csrf.csrf_response;
                            bodyData.csrf_timestamp = csrf.csrf_timestamp;
                            options.body = JSON.stringify(bodyData);
                        } catch (e) {
                            // Not JSON, skip CSRF (form data will be handled by form interceptor)
                        }
                    } else if (options.body instanceof FormData) {
                        options.body.append('csrf_response', csrf.csrf_response);
                        options.body.append('csrf_timestamp', csrf.csrf_timestamp);
                    }
                }
            } catch (error) {
                console.error('Arcanov Security: CSRF generation failed', error);
            }
        }
        
        return originalFetch(url, options);
    };
    
    /**
     * Intercept traditional form submissions
     */
    document.addEventListener('submit', async function(event) {
        const form = event.target;
        
        // Skip if already has CSRF
        if (form.querySelector('[name="csrf_response"]')) {
            return;
        }
        
        // Skip GET forms
        if (form.method.toLowerCase() === 'get') {
            return;
        }
        
        // Check if this is a WordPress form (has wp-admin in action)
        const action = form.getAttribute('action') || '';
        if (!action.includes('wp-json') && !action.includes('wp-admin/admin-ajax.php')) {
            return; // Skip non-WordPress forms
        }
        
        // Prevent default submit
        event.preventDefault();
        
        try {
            // Generate CSRF
            const csrf = await generateCSRFResponse(window.arcanovCSRF.challenge);
            
            // Add hidden fields
            const csrfResponseInput = document.createElement('input');
            csrfResponseInput.type = 'hidden';
            csrfResponseInput.name = 'csrf_response';
            csrfResponseInput.value = csrf.csrf_response;
            form.appendChild(csrfResponseInput);
            
            const csrfTimestampInput = document.createElement('input');
            csrfTimestampInput.type = 'hidden';
            csrfTimestampInput.name = 'csrf_timestamp';
            csrfTimestampInput.value = csrf.csrf_timestamp;
            form.appendChild(csrfTimestampInput);
            
            // Submit form
            form.submit();
        } catch (error) {
            console.error('Arcanov Security: CSRF generation failed', error);
            // Submit anyway (will fail on server but won't block user)
            form.submit();
        }
    }, true); // Use capture phase
    
})();