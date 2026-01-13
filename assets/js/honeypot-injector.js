/**
 * Honeypot Injector
 * 
 * Dynamically creates honeypot fields with random names
 */
(function() {
    'use strict';
    
    // Generate random field name
    function generateFieldName(prefix) {
        const random = Math.random().toString(36).substring(2, 11);
        return prefix + '_' + random;
    }
    
    // Create honeypot fields
    function createHoneypotFields() {
        const fields = {
            text: generateFieldName('field'),
            email: generateFieldName('email'),
            url: generateFieldName('website')
        };
        
        return fields;
    }
    
    // Inject honeypot into forms
    function injectHoneypot(form) {
        // Skip if already has honeypot
        if (form.querySelector('[data-required-fields]')) {
            return;
        }
        
        const fields = createHoneypotFields();
        
        // Create container
        const container = document.createElement('div');
        container.setAttribute('data-required-fields', 'true');
        container.className = 'fields-required-21u90fjda';
        
        // Create text field
        const textField = document.createElement('input');
        textField.type = 'text';
        textField.name = fields.text;
        textField.value = '';
        textField.tabIndex = -1;
        textField.autocomplete = 'off';
        // textField.required = true;
        textField.setAttribute('aria-hidden', 'true');
        container.appendChild(textField);
        
        // Create email field
        const emailField = document.createElement('input');
        emailField.type = 'email';
        emailField.name = fields.email;
        emailField.value = '';
        emailField.tabIndex = -1;
        emailField.autocomplete = 'off';
        // emailField.required = true;
        emailField.setAttribute('aria-hidden', 'true');
        container.appendChild(emailField);
        
        // Create URL field
        const urlField = document.createElement('input');
        urlField.type = 'url';
        urlField.name = fields.url;
        urlField.value = '';
        urlField.tabIndex = -1;
        urlField.autocomplete = 'off';
        // urlField.required = true;
        urlField.setAttribute('aria-hidden', 'true');
        container.appendChild(urlField);
        
        // Add to form before submit
        if (form.firstChild) {
            form.insertBefore(container, form.firstChild);
        } else {
            form.appendChild(container);
        }
        
        // Store field names in form data attribute
        form.setAttribute('data-required-fields', JSON.stringify(fields));
    }
    
    // Add honeypot data to fetch requests
    const originalFetch = window.fetch;
    window.fetch = async function(url, options = {}) {
        // Find associated form (if any)
        const forms = document.querySelectorAll('form[data-required-fields]');
        
        if (forms.length > 0) {
            const form = forms[0]; // Use first form (can be improved)
            const fieldsJson = form.getAttribute('data-required-fields');
            
            if (fieldsJson) {
                try {
                    const fields = JSON.parse(fieldsJson);
                    
                    // Get honeypot values
                    const honeypotFields = {};
                    for (const [key, fieldName] of Object.entries(fields)) {
                        const input = form.querySelector(`[name="${fieldName}"]`);
                        honeypotFields[fieldName] = input ? input.value : '';
                    }
                    
                    // Add to request body
                    if (options.body && typeof options.body === 'string') {
                        try {
                            const bodyData = JSON.parse(options.body);
                            bodyData.honeypot_fields = honeypotFields;
                            bodyData.form_loaded_at = window.arcanovFormLoadedAt || Date.now();
                            bodyData.form_submitted_at = Date.now();
                            options.body = JSON.stringify(bodyData);
                        } catch (e) {
                            // Not JSON
                        }
                    }
                } catch (e) {
                    console.error('Arcanov Security: Honeypot error', e);
                }
            }
        }
        
        return originalFetch(url, options);
    };
    
    // Initialize
    function initialize() {
        // Store page load time
        window.arcanovFormLoadedAt = Date.now();
        
        // Inject honeypot into existing forms
        const forms = document.querySelectorAll('form');
        forms.forEach(form => injectHoneypot(form));
        
        // Watch for dynamically added forms
        const observer = new MutationObserver(mutations => {
            mutations.forEach(mutation => {
                mutation.addedNodes.forEach(node => {
                    // Check if the added node itself is a form
                    if (node.nodeName === 'FORM') {
                        injectHoneypot(node);
                    }
                    // Check if the added node contains forms (like popups with forms inside)
                    else if (node.querySelectorAll) {
                        const formsInside = node.querySelectorAll('form');
                        formsInside.forEach(form => {
                            injectHoneypot(form);
                        });
                    }
                });
            });
        });
        
        observer.observe(document.body, {
            childList: true,
            subtree: true
        });

        document.addEventListener('submit', function(event) {
            const form = event.target;
            const honeypotContainer = form.querySelector('[data-required-fields]');
            if (honeypotContainer) {
                const requiredFields = honeypotContainer.querySelectorAll('input[required]');
                requiredFields.forEach(field => {
                    field.required = false;
                });
            }
        });
    }

    function waitForCSRF() {
        if (window.arcanovCSRF && window.arcanovCSRF.fingerprintingEnabled !== false) {
            initialize();
        } else {
            setTimeout(waitForCSRF, 500);
        }
    }

    waitForCSRF();
    
})();