/**
 * Arcanov Security - CSRF Protection with Cached Tokens
 * 
 * Uses working window.arcanovCSRF.challenge with caching
 */
(function() {
    'use strict';
    
    // Cached CSRF token
    let CACHED_CSRF = null;
    
    /**
     * Pure JS SHA-256 implementation (fallback)
     */
    async function fallbackSha256(ascii) {
        function rightRotate(value, amount) {
            return (value >>> amount) | (value << (32 - amount));
        }
        
        var mathPow = Math.pow;
        var maxWord = mathPow(2, 32);
        var lengthProperty = 'length';
        var i, j;
        var result = '';
        var words = [];
        var asciiBitLength = ascii[lengthProperty] * 8;
        var hash = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
        var k = [0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
                 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
                 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
                 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
                 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
                 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
                 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
                 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2];
        
        ascii += '\x80';
        while (ascii[lengthProperty] % 64 - 56) ascii += '\x00';
        for (i = 0; i < ascii[lengthProperty]; i++) {
            j = ascii.charCodeAt(i);
            if (j >> 8) return;
            words[i >> 2] |= j << ((3 - i) % 4) * 8;
        }
        words[words[lengthProperty]] = ((asciiBitLength / maxWord) | 0);
        words[words[lengthProperty]] = (asciiBitLength);
        
        for (j = 0; j < words[lengthProperty];) {
            var w = words.slice(j, j += 16);
            var oldHash = hash;
            hash = hash.slice(0, 8);
            
            for (i = 0; i < 64; i++) {
                var w15 = w[i - 15], w2 = w[i - 2];
                var a = hash[0], e = hash[4];
                var temp1 = hash[7] + (rightRotate(e, 6) ^ rightRotate(e, 11) ^ rightRotate(e, 25)) + ((e & hash[5]) ^ ((~e) & hash[6])) + k[i] + (w[i] = (i < 16) ? w[i] : (w[i - 16] + (rightRotate(w15, 7) ^ rightRotate(w15, 18) ^ (w15 >>> 3)) + w[i - 7] + (rightRotate(w2, 17) ^ rightRotate(w2, 19) ^ (w2 >>> 10))) | 0);
                var temp2 = (rightRotate(a, 2) ^ rightRotate(a, 13) ^ rightRotate(a, 22)) + ((a & hash[1]) ^ (a & hash[2]) ^ (hash[1] & hash[2]));
                
                hash = [(temp1 + temp2) | 0].concat(hash);
                hash[4] = (hash[4] + temp1) | 0;
            }
            
            for (i = 0; i < 8; i++) {
                hash[i] = (hash[i] + oldHash[i]) | 0;
            }
        }
        
        for (i = 0; i < 8; i++) {
            for (j = 3; j + 1; j--) {
                var b = (hash[i] >> (j * 8)) & 255;
                result += ((b < 16) ? 0 : '') + b.toString(16);
            }
        }
        return result;
    }

    /**
     * SHA-256 wrapper with fallback
     */
    async function sha256(message) {
        // Try native crypto first
        if (window.crypto && window.crypto.subtle && typeof window.crypto.subtle.digest === 'function') {
            try {
                const msgBuffer = new TextEncoder().encode(message);
                const hashBuffer = await crypto.subtle.digest('SHA-256', msgBuffer);
                const hashArray = Array.from(new Uint8Array(hashBuffer));
                return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
            } catch (e) {
                console.warn('Arcanov Security: Native crypto failed, using fallback');
            }
        }
        
        // Fallback implementation
        return fallbackSha256(message);
    }
    
    /**
     * Generate CSRF response (original working function)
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
     * Refresh CSRF cache using working challenge source
     */
    async function refreshCSRFCache() {
        CACHED_CSRF = await generateCSRFResponse(window.arcanovCSRF.challenge);
    }
    
    /**
     * Generate reCAPTCHA token for current request
     * Returns null if reCAPTCHA not enabled or grecaptcha not loaded yet
     */
    async function getRecaptchaToken() {
        try {
            if (!window.arcanovRecaptcha?.siteKey || typeof grecaptcha === 'undefined') {
                return null;
            }
            return await grecaptcha.execute(window.arcanovRecaptcha.siteKey, { action: 'submit' });
        } catch (error) {
            console.warn('Arcanov Security: reCAPTCHA execution failed:', error);
            return null;
        }
    }
    
    /**
     * Setup Fetch API interceptor
     */
    function setupFetchInterceptor() {
        const originalFetch = window.fetch;
        window.fetch = async function(url, options = {}) {
            const method = (options.method || 'GET').toUpperCase();

            if (method !== 'GET' && CACHED_CSRF) {
                // Add to headers
                if (!options.headers) options.headers = {};

                if (options.headers instanceof Headers) {
                    options.headers.set('X-CSRF-Response', CACHED_CSRF.csrf_response);
                    options.headers.set('X-CSRF-Timestamp', CACHED_CSRF.csrf_timestamp);

                    // Add WordPress nonce if available (admin context)
                    if (window.arcanovCSRF?.nonce) {
                        options.headers.set('X-WP-Nonce', window.arcanovCSRF.nonce);
                    }
                } else {
                    options.headers['X-CSRF-Response'] = CACHED_CSRF.csrf_response;
                    options.headers['X-CSRF-Timestamp'] = CACHED_CSRF.csrf_timestamp;

                    // Add WordPress nonce if available (admin context)
                    if (window.arcanovCSRF?.nonce) {
                        options.headers['X-WP-Nonce'] = window.arcanovCSRF.nonce;
                    }
                }

                // Add to body
                if (options.body) {
                    if (typeof options.body === 'string') {
                        try {
                            const bodyData = JSON.parse(options.body);
                            bodyData.csrf_response = CACHED_CSRF.csrf_response;
                            bodyData.csrf_timestamp = CACHED_CSRF.csrf_timestamp;
                            // Attach reCAPTCHA token when available (non-blocking)
                            try {
                                const recaptchaToken = await getRecaptchaToken();
                                if (recaptchaToken) {
                                    bodyData.recaptcha_token = recaptchaToken;
                                }
                            } catch (recaptchaError) {
                                // reCAPTCHA failed, continue without it (CSRF still present)
                                console.warn('Arcanov Security: reCAPTCHA token generation failed:', recaptchaError);
                            }
                            options.body = JSON.stringify(bodyData);
                        } catch (e) {
                            // Not JSON, skip body modification
                            console.warn('Arcanov Security: Failed to parse body as JSON:', e);
                        }
                    } else if (options.body instanceof FormData) {
                        options.body.append('csrf_response', CACHED_CSRF.csrf_response);
                        options.body.append('csrf_timestamp', CACHED_CSRF.csrf_timestamp);
                        // Add reCAPTCHA token to FormData if available
                        try {
                            const recaptchaToken = await getRecaptchaToken();
                            if (recaptchaToken) {
                                options.body.append('recaptcha_token', recaptchaToken);
                            }
                        } catch (e) {
                            console.warn('Arcanov Security: reCAPTCHA token generation failed for FormData:', e);
                        }
                    } else if (options.body instanceof URLSearchParams) {
                        options.body.append('csrf_response', CACHED_CSRF.csrf_response);
                        options.body.append('csrf_timestamp', CACHED_CSRF.csrf_timestamp);
                        // Add reCAPTCHA token to URLSearchParams if available
                        try {
                            const recaptchaToken = await getRecaptchaToken();
                            if (recaptchaToken) {
                                options.body.append('recaptcha_token', recaptchaToken);
                            }
                        } catch (e) {
                            console.warn('Arcanov Security: reCAPTCHA token generation failed for URLSearchParams:', e);
                        }
                    }
                }

                console.log('Arcanov Security: CSRF added to fetch request');
            }

            // Execute request
            const response = await originalFetch(url, options);

            // Check for auto-regenerated CSRF token
            if (response.ok && method !== 'GET') {
                try {
                    const clone = response.clone();
                    const data = await clone.json();

                    if (data.new_csrf_challenge) {
                        console.log('Arcanov Security: CSRF token auto-regenerated by server');
                        window.arcanovCSRF.challenge = data.new_csrf_challenge;
                        CACHED_CSRF = await generateCSRFResponse(data.new_csrf_challenge);
                        console.log('Arcanov Security: Cache updated with new challenge');
                    }
                } catch (e) {
                    // Response is not JSON or already consumed, ignore
                }
            }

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
                CACHED_CSRF) {

                this.setRequestHeader('X-CSRF-Response', CACHED_CSRF.csrf_response);
                this.setRequestHeader('X-CSRF-Timestamp', CACHED_CSRF.csrf_timestamp);

                // Add WordPress nonce if available (admin context)
                if (window.arcanovCSRF?.nonce) {
                    this.setRequestHeader('X-WP-Nonce', window.arcanovCSRF.nonce);
                }

                // Intercept response to check for auto-regenerated token
                const originalOnReadyStateChange = this.onreadystatechange;
                this.onreadystatechange = async function() {
                    if (xhr.readyState === 4 && xhr.status === 200) {
                        try {
                            const response = JSON.parse(xhr.responseText);
                            if (response.new_csrf_challenge) {
                                console.log('Arcanov Security: CSRF token auto-regenerated by server (XHR)');
                                window.arcanovCSRF.challenge = response.new_csrf_challenge;
                                CACHED_CSRF = await generateCSRFResponse(response.new_csrf_challenge);
                                console.log('Arcanov Security: Cache updated with new challenge (XHR)');
                            }
                        } catch (e) {
                            // Response is not JSON, ignore
                        }
                    }

                    if (originalOnReadyStateChange) {
                        originalOnReadyStateChange.apply(xhr, arguments);
                    }
                };

                // Also intercept addEventListener for 'load' event
                const originalAddEventListener = this.addEventListener;
                this.addEventListener = function(event, handler) {
                    if (event === 'load') {
                        const wrappedHandler = async function(e) {
                            if (xhr.status === 200) {
                                try {
                                    const response = JSON.parse(xhr.responseText);
                                    if (response.new_csrf_challenge) {
                                        console.log('Arcanov Security: CSRF token auto-regenerated by server (XHR load)');
                                        window.arcanovCSRF.challenge = response.new_csrf_challenge;
                                        CACHED_CSRF = await generateCSRFResponse(response.new_csrf_challenge);
                                        console.log('Arcanov Security: Cache updated with new challenge (XHR load)');
                                    }
                                } catch (err) {
                                    // Response is not JSON, ignore
                                }
                            }
                            handler.call(xhr, e);
                        };
                        return originalAddEventListener.call(xhr, event, wrappedHandler);
                    }
                    return originalAddEventListener.call(xhr, event, handler);
                };

                console.log('Arcanov Security: CSRF added to XHR request');
            }

            return originalXHRSend.call(this, data);
        };
    }
    
    /**
     * Setup form.submit() interceptor
     */
    function setupFormSubmitInterceptor() {
        const originalFormSubmit = HTMLFormElement.prototype.submit;
        HTMLFormElement.prototype.submit = function() {
            // console.log('Arcanov Security: Programmatic form.submit() detected');
            addCSRFToForm(this);
            return originalFormSubmit.call(this);
        };
    }
    
    /**
     * Add CSRF to traditional form
     */
    function addCSRFToForm(form) {
        // console.log('Arcanov Security: Adding CSRF to traditional form');

        // Remove old CSRF tokens if they exist
        const oldResponseInput = form.querySelector('[name="csrf_response"]');
        const oldTimestampInput = form.querySelector('[name="csrf_timestamp"]');
        if (oldResponseInput) oldResponseInput.remove();
        if (oldTimestampInput) oldTimestampInput.remove();

        if (CACHED_CSRF) {
            // Create hidden inputs
            const csrfResponseInput = document.createElement('input');
            csrfResponseInput.type = 'hidden';
            csrfResponseInput.name = 'csrf_response';
            csrfResponseInput.value = CACHED_CSRF.csrf_response;
            form.appendChild(csrfResponseInput);

            const csrfTimestampInput = document.createElement('input');
            csrfTimestampInput.type = 'hidden';
            csrfTimestampInput.name = 'csrf_timestamp';
            csrfTimestampInput.value = CACHED_CSRF.csrf_timestamp;
            form.appendChild(csrfTimestampInput);

            console.log('Arcanov Security: CSRF tokens added to form');
        } else {
            console.warn('Arcanov Security: No cached CSRF available for form');
        }
    }
    
    /**
     * Setup submit handler with defaultPrevented detection
     */
    function setupSubmitHandler() {
        document.addEventListener('submit', function(event) {
            const form = event.target;

            if (event.defaultPrevented) {
                // AJAX framework took control - interceptors will handle CSRF
                return;
            }

            // Traditional form submission - add CSRF tokens
            addCSRFToForm(form);

        }, false); // Use bubbling phase (after AJAX frameworks)
    }
    
    /**
     * Initialize CSRF protection system
     */
    async function initialize() {
        // 1. Setup interceptors
        setupFetchInterceptor();
        setupXHRInterceptor();
        setupFormSubmitInterceptor();
        
        // 2. Setup submit handler
        setupSubmitHandler();
        
        // 3. Initial CSRF cache
        await refreshCSRFCache();

        // 4. Setup cache refresh (5 minutes)
        // setInterval(refreshCSRFCache, 5 * 60 * 1000);
    }

    function waitForCSRF() {
        if (window.arcanovCSRF?.challenge) {
            initialize();
        } else {
            setTimeout(waitForCSRF, 500);
        }
    }
    
    waitForCSRF();
    
})();