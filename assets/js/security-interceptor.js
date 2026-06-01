/**
 * Arcanov Security - Unified Security Interceptor
 *
 * Intercepts HTTP requests and adds CSRF + reCAPTCHA tokens
 * Requires: csrf-core.js, recaptcha-provider.js
 */
(function() {
    'use strict';

    // Debug logging — controlled by arcanovConfig.debug (set via WP_DEBUG in PHP)
    const log  = (...args) => { if (window.arcanovConfig?.debug) console.log(...args); };
    const warn = (...args) => { if (window.arcanovConfig?.debug) console.warn(...args); };

    /**
     * Add security tokens to request body (JSON, FormData, URLSearchParams)
     */
    async function addTokensToBody(body) {
        const csrfToken = window.ArcanovCSRF.getToken();
        if (!csrfToken) {
            warn('Arcanov Security: No CSRF token available');
            return body;
        }

        // JSON body
        if (typeof body === 'string' && (body.startsWith('{') || body.startsWith('['))) {
            try {
                const bodyData = JSON.parse(body);
                bodyData.csrf_response = csrfToken.csrf_response;
                bodyData.csrf_timestamp = csrfToken.csrf_timestamp;

                // Add reCAPTCHA token (non-blocking)
                try {
                    const recaptchaToken = await window.ArcanovRecaptcha.getToken();
                    if (recaptchaToken) {
                        bodyData.recaptcha_token = recaptchaToken;
                        log('Arcanov Security: reCAPTCHA token added to JSON body', recaptchaToken.substring(0, 20) + '...');
                    }
                } catch (recaptchaError) {
                    warn('Arcanov Security: reCAPTCHA failed (CSRF still present):', recaptchaError);
                }

                log('Arcanov Security: Tokens added to JSON body', { csrf_response: bodyData.csrf_response, csrf_timestamp: bodyData.csrf_timestamp, recaptcha_token: bodyData.recaptcha_token ?? null });
                return JSON.stringify(bodyData);
            } catch (e) {
                warn('Arcanov Security: Failed to parse body as JSON:', e);
                return body;
            }
        }

        // URL-encoded string (e.g. jQuery $.ajax with default contentType)
        if (typeof body === 'string' && body.includes('=') && !body.startsWith('{') && !body.startsWith('[')) {
            try {
                const params = new URLSearchParams(body);
                params.append('csrf_response', csrfToken.csrf_response);
                params.append('csrf_timestamp', csrfToken.csrf_timestamp);

                try {
                    const recaptchaToken = await window.ArcanovRecaptcha.getToken();
                    if (recaptchaToken) {
                        params.append('recaptcha_token', recaptchaToken);
                        log('Arcanov Security: reCAPTCHA token added to URL-encoded body', recaptchaToken.substring(0, 20) + '...');
                    }
                } catch (e) {
                    warn('Arcanov Security: reCAPTCHA failed for URL-encoded body:', e);
                }

                log('Arcanov Security: Tokens added to URL-encoded body', { csrf_response: params.get('csrf_response'), csrf_timestamp: params.get('csrf_timestamp'), recaptcha_token: params.get('recaptcha_token') ?? null });
                return params.toString();
            } catch (e) {
                warn('Arcanov Security: Failed to parse URL-encoded body:', e);
                return body;
            }
        }

        // FormData
        if (body instanceof FormData) {
            body.append('csrf_response', csrfToken.csrf_response);
            body.append('csrf_timestamp', csrfToken.csrf_timestamp);

            // Add reCAPTCHA token (non-blocking)
            try {
                const recaptchaToken = await window.ArcanovRecaptcha.getToken();
                if (recaptchaToken) {
                    body.append('recaptcha_token', recaptchaToken);
                }
            } catch (e) {
                warn('Arcanov Security: reCAPTCHA failed for FormData:', e);
            }
            return body;
        }

        // URLSearchParams
        if (body instanceof URLSearchParams) {
            body.append('csrf_response', csrfToken.csrf_response);
            body.append('csrf_timestamp', csrfToken.csrf_timestamp);

            // Add reCAPTCHA token (non-blocking)
            try {
                const recaptchaToken = await window.ArcanovRecaptcha.getToken();
                if (recaptchaToken) {
                    body.append('recaptcha_token', recaptchaToken);
                }
            } catch (e) {
                warn('Arcanov Security: reCAPTCHA failed for URLSearchParams:', e);
            }
            return body;
        }

        return body;
    }

    /**
     * Add security tokens to request headers
     */
    function addTokensToHeaders(headers) {
        const csrfToken = window.ArcanovCSRF.getToken();
        if (!csrfToken) return headers;

        if (!headers) headers = {};

        if (headers instanceof Headers) {
            headers.set('X-CSRF-Response', csrfToken.csrf_response);
            headers.set('X-CSRF-Timestamp', csrfToken.csrf_timestamp);

            const nonce = window.ArcanovCSRF.getNonce();
            if (nonce) {
                headers.set('X-WP-Nonce', nonce);
            }
        } else {
            headers['X-CSRF-Response'] = csrfToken.csrf_response;
            headers['X-CSRF-Timestamp'] = csrfToken.csrf_timestamp;

            const nonce = window.ArcanovCSRF.getNonce();
            if (nonce) {
                headers['X-WP-Nonce'] = nonce;
            }
        }

        return headers;
    }

    /**
     * Check response for auto-regenerated CSRF token
     */
    async function handleResponse(response, method) {
        if (response.ok && method !== 'GET') {
            try {
                const clone = response.clone();
                const data = await clone.json();

                if (data.new_csrf_challenge) {
                    log('Arcanov Security: CSRF token auto-regenerated by server');
                    await window.ArcanovCSRF.updateChallenge(data.new_csrf_challenge);
                }
            } catch (e) {
                // Response not JSON or already consumed
            }
        }
    }

    /**
     * Setup Fetch API interceptor
     */
    function setupFetchInterceptor() {
        const originalFetch = window.fetch;
        window.fetch = async function(url, options = {}) {
            const method = (options.method || 'GET').toUpperCase();

            // Skip external domains — only intercept trusted origins
            // trustedOrigins is built by PHP from get_site_url() + network_site_url() (multisite aware)
            const requestUrl = typeof url === 'string' ? url : url.toString();
            const trustedOrigins = window.arcanovConfig?.trustedOrigins ?? [window.location.origin];
            const isTrusted = requestUrl.startsWith('/') || trustedOrigins.some(o => requestUrl.startsWith(o));
            if (!isTrusted) {
                return originalFetch.call(this, url, options);
            }

            if (method !== 'GET' && window.ArcanovCSRF.getToken()) {
                // Add to headers
                options.headers = addTokensToHeaders(options.headers);

                // Add to body
                if (options.body) {
                    options.body = await addTokensToBody(options.body);
                }

                const _token = window.ArcanovCSRF.getToken();
                log('Arcanov Security: Tokens added to fetch request', {
                    url: typeof url === 'string' ? url : url.toString(),
                    method,
                    csrf_response: _token?.csrf_response ?? null,
                    csrf_timestamp: _token?.csrf_timestamp ?? null
                });
            }

            // Execute request
            const response = await originalFetch(url, options);

            // Check for auto-regenerated token
            await handleResponse(response, method);

            return response;
        };
    }

    /**
     * Setup XMLHttpRequest interceptor
     */
    function setupXHRInterceptor() {
        const originalXHROpen = XMLHttpRequest.prototype.open;
        const originalXHRSend = XMLHttpRequest.prototype.send;

        XMLHttpRequest.prototype.open = function(method, url) {
            this._arcanovMethod = method;
            this._arcanovUrl = url;
            return originalXHROpen.apply(this, arguments);
        };

        XMLHttpRequest.prototype.send = function(data) {
            const xhr = this;

            if (this._arcanovMethod &&
                this._arcanovMethod.toUpperCase() !== 'GET' &&
                window.ArcanovCSRF.getToken()) {

                const csrfToken = window.ArcanovCSRF.getToken();
                this.setRequestHeader('X-CSRF-Response', csrfToken.csrf_response);
                this.setRequestHeader('X-CSRF-Timestamp', csrfToken.csrf_timestamp);

                const nonce = window.ArcanovCSRF.getNonce();
                if (nonce) {
                    this.setRequestHeader('X-WP-Nonce', nonce);
                }

                // Intercept response for auto-regenerated token
                const originalOnReadyStateChange = this.onreadystatechange;
                this.onreadystatechange = async function() {
                    if (xhr.readyState === 4 && xhr.status === 200) {
                        try {
                            const response = JSON.parse(xhr.responseText);
                            if (response.new_csrf_challenge) {
                                log('Arcanov Security: CSRF token auto-regenerated (XHR)');
                                await window.ArcanovCSRF.updateChallenge(response.new_csrf_challenge);
                            }
                        } catch (e) {
                            // Not JSON
                        }
                    }

                    if (originalOnReadyStateChange) {
                        originalOnReadyStateChange.apply(xhr, arguments);
                    }
                };

                const _xhrToken = window.ArcanovCSRF.getToken();
                log('Arcanov Security: Tokens added to XHR request', {
                    url: xhr._arcanovUrl,
                    method: xhr._arcanovMethod,
                    csrf_response: _xhrToken?.csrf_response ?? null,
                    csrf_timestamp: _xhrToken?.csrf_timestamp ?? null
                });

                // Add CSRF + reCAPTCHA to body async, then send
                addTokensToBody(data).then(function(enrichedData) {
                    originalXHRSend.call(xhr, enrichedData);
                });
                return;
            }

            return originalXHRSend.call(this, data);
        };
    }

    /**
     * Add tokens to traditional form
     */
    /**
     * Add security tokens to a traditional form (sync, CSRF only)
     */
    function addCSRFToForm(form) {
        const oldResponseInput = form.querySelector('[name="csrf_response"]');
        const oldTimestampInput = form.querySelector('[name="csrf_timestamp"]');
        if (oldResponseInput) oldResponseInput.remove();
        if (oldTimestampInput) oldTimestampInput.remove();

        const csrfToken = window.ArcanovCSRF.getToken();
        if (!csrfToken) {
            warn('Arcanov Security: No CSRF token for form');
            return;
        }

        log('Arcanov Security: CSRF added to form', { formAction: form.action, csrf_response: csrfToken.csrf_response, csrf_timestamp: csrfToken.csrf_timestamp });
        const csrfResponseInput = document.createElement('input');
        csrfResponseInput.type = 'hidden';
        csrfResponseInput.name = 'csrf_response';
        csrfResponseInput.value = csrfToken.csrf_response;
        form.appendChild(csrfResponseInput);

        const csrfTimestampInput = document.createElement('input');
        csrfTimestampInput.type = 'hidden';
        csrfTimestampInput.name = 'csrf_timestamp';
        csrfTimestampInput.value = csrfToken.csrf_timestamp;
        form.appendChild(csrfTimestampInput);
    }

    /**
     * Add reCAPTCHA token to form (async)
     */
    async function addRecaptchaToForm(form) {
        const oldInput = form.querySelector('[name="recaptcha_token"]');
        if (oldInput) oldInput.remove();

        const recaptchaToken = await window.ArcanovRecaptcha.getToken();
        if (!recaptchaToken) return;

        log('Arcanov Security: reCAPTCHA token added to form', recaptchaToken.substring(0, 20) + '...');
        const input = document.createElement('input');
        input.type = 'hidden';
        input.name = 'recaptcha_token';
        input.value = recaptchaToken;
        form.appendChild(input);
    }

    /**
     * Setup submit event handler (async path — CSRF + reCAPTCHA)
     *
     * Flow:
     * 1. User clicks submit → event fires → preventDefault → add tokens async
     * 2. Create hidden submit button clone with submitter name/value
     * 3. Append clone → nativeSubmit() → browser sends form with button value in POST
     * 4. Clone is removed after submit
     *
     * Why not requestSubmit(): it dispatches a new submit event which loops back here.
     * Why not form.submit(): it strips the submit button value from POST body.
     * Solution: append a hidden clone of the submitter, then call nativeSubmit().
     */
    function setupSubmitHandler() {
        const nativeSubmit = HTMLFormElement.prototype.submit;

        document.addEventListener('submit', async function(event) {
            const form = event.target;

            if (event.defaultPrevented) {
                // AJAX framework took control — fetch/XHR interceptors handle tokens
                return;
            }

            // Block submit, add tokens async, then send via nativeSubmit
            event.preventDefault();

            addCSRFToForm(form);
            await addRecaptchaToForm(form);

            // Preserve submit button name/value by appending a hidden input clone
            // nativeSubmit() does not include the clicked button — hidden input does
            let submitterClone = null;
            if (event.submitter && event.submitter.name) {
                submitterClone = document.createElement('input');
                submitterClone.type = 'hidden';
                submitterClone.name = event.submitter.name;
                submitterClone.value = event.submitter.value || '';
                form.appendChild(submitterClone);
            }

            log('Arcanov Security: submitting form', {
                submitter: event.submitter?.name ?? null,
                action: form.action
            });

            nativeSubmit.call(form);

            // Clean up clone after submit (irrelevant for page navigation but clean for AJAX)
            if (submitterClone) submitterClone.remove();

        }, false);
    }

    /**
     * Initialize all interceptors
     */
    async function initialize() {
        // Wait for CSRF challenge
        if (!window.arcanovCSRF?.challenge) {
            warn('Arcanov Security: No CSRF challenge available, retrying...');
            setTimeout(initialize, 500);
            return;
        }

        // Initialize CSRF cache
        await window.ArcanovCSRF.refreshCache();

        // Setup interceptors
        setupFetchInterceptor();
        setupXHRInterceptor();
        setupSubmitHandler();

        log('Arcanov Security: Interceptors initialized');
        window.arcanovInterceptorsReady = true;
        window.dispatchEvent( new CustomEvent( 'arcanov:interceptors-ready' ) );
    }

    // Start initialization
    initialize();
})();