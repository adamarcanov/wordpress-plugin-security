/**
 * CSRF Protection - Auto-intercept
 * 
 * Automatically adds CSRF challenge-response to all POST requests
 */
(function() {
    'use strict';
    
    // /**
    //  * Check if crypto.subtle is available
    //  */
    // function isCryptoAvailable() {
    //     return window.crypto && window.crypto.subtle && typeof window.crypto.subtle.digest === 'function';
    // }

    // /**
    //  * Simple hash function fallback for older browsers
    //  */
    // function simpleHash(str) {
    //     let hash = 0;
    //     for (let i = 0; i < str.length; i++) {
    //         const char = str.charCodeAt(i);
    //         hash = ((hash << 5) - hash) + char;
    //         hash = hash & hash; // Convert to 32bit integer
    //     }
    //     return Math.abs(hash).toString(16);
    // }
    
    // /**
    //  * SHA-256 hash function with fallback
    //  */
    // async function sha256(message) {
    //     if (!isCryptoAvailable()) {
    //         console.warn('Arcanov Security: Using fallback hash (crypto.subtle not available)');
    //         return simpleHash(message);
    //     }
        
    //     try {
    //         const msgBuffer = new TextEncoder().encode(message);
    //         const hashBuffer = await crypto.subtle.digest('SHA-256', msgBuffer);
    //         const hashArray = Array.from(new Uint8Array(hashBuffer));
    //         return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
    //     } catch (error) {
    //         console.warn('Arcanov Security: Crypto error, using fallback:', error);
    //         return simpleHash(message);
    //     }
    // }
    
    /**
     * Pure JS SHA-256 implementation (Fallback for HTTP/Non-Secure contexts)
     * Replaces the weak simpleHash function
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
            if (j >> 8) return; // Only supports ASCII/UTF-8 single byte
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
     * Main SHA-256 wrapper
     */
    async function sha256(message) {
        // Try Native Crypto API first (Works on HTTPS/Localhost)
        if (window.crypto && window.crypto.subtle && typeof window.crypto.subtle.digest === 'function') {
            try {
                const msgBuffer = new TextEncoder().encode(message);
                const hashBuffer = await crypto.subtle.digest('SHA-256', msgBuffer);
                const hashArray = Array.from(new Uint8Array(hashBuffer));
                return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
            } catch (e) {
                console.warn('Arcanov Security: Native crypto failed, using fallback.');
            }
        }
        
        // Fallback to pure JS implementation (Works on HTTP)
        console.warn('Arcanov Security: Using fallback SHA-256 (Non-Secure Context)');
        return fallbackSha256(message);
    }
    
    /**
     * Generate CSRF response
     */
    async function generateCSRFResponse(challenge) {
        const timestamp = Date.now();
        const response = await sha256(challenge + timestamp);
        
        // console.log('CSRF DEBUG - Frontend generation:');
        // console.log('  Challenge:', challenge.substring(0, 16) + '...');
        // console.log('  Timestamp:', timestamp);
        // console.log('  Hash input:', challenge.substring(0, 8) + '...' + timestamp);
        // console.log('  Generated response:', response.substring(0, 16) + '...');

        return {
            csrf_response: response,
            csrf_timestamp: timestamp
        };
    }
    
    /**
     * Intercept fetch() requests ONLOAD
     */
    const originalFetch = window.fetch;
    window.fetch = async function(url, options = {}) {
        // Only add CSRF to POST/PUT/DELETE/PATCH requests
        const method = (options.method || 'GET').toUpperCase();
        
        // check if challenge (token) is available
        // if not, skip adding CSRF
        if (
            ['POST', 'PUT', 'DELETE', 'PATCH'].includes(method) && 
            window.arcanovCSRF && 
            window.arcanovCSRF.challenge
        ) {  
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
                            // Not JSON, skip CSRF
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
     * Intercept traditional form submissions - ONSUBMIT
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

            console.log( form )
            console.log( 'csrfResponseInput', csrfResponseInput )
            console.log( 'csrfTimestampInput', csrfTimestampInput )
            
            // Submit form
            form.submit();
        } catch (error) {
            console.error('Arcanov Security: CSRF generation failed', error);
            // Submit anyway (will fail on server but won't block user)
            form.submit();
        }
    }, true); // Use capture phase
    
})();