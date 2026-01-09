/**
 * Behavioral Tracking + Advanced Fingerprinting
 * 
 * Tracks user interactions and generates device fingerprint
 */
(function() {
    'use strict';
    
    // Behavioral data
    const behavioralData = {
        interactions: [],
        hasMouse: false,
        hasTouch: false,
        hasKeyboard: false,
        formLoadedAt: Date.now()
    };
    
    // Fingerprint data
    let fingerprintData = null;
    let fingerprintSent = false;
    
    /**
     * Track mouse movement
     */
    function trackMouse(event) {
        // Ignore if movement is 0,0 (some bots trigger this)
        if (event.movementX !== 0 || event.movementY !== 0) {
            behavioralData.hasMouse = true;
            behavioralData.interactions.push({
                type: 'mouse',
                time: Date.now()
            });
        }
    }
    
    /**
     * Track touch events
     */
    function trackTouch(event) {
        behavioralData.hasTouch = true;
        behavioralData.interactions.push({
            type: 'touch',
            time: Date.now()
        });
    }
    
    /**
     * Track keyboard events
     */
    function trackKeyboard(event) {
        behavioralData.hasKeyboard = true;
        behavioralData.interactions.push({
            type: 'keyboard',
            time: Date.now()
        });
    }
    
    /**
     * Generate canvas fingerprint
     */
    function generateCanvasFingerprint() {
        try {
            const canvas = document.createElement('canvas');
            const ctx = canvas.getContext('2d');
            
            // Draw text with various styles
            ctx.textBaseline = 'top';
            ctx.font = '14px Arial';
            ctx.fillStyle = '#f60';
            ctx.fillRect(125, 1, 62, 20);
            ctx.fillStyle = '#069';
            ctx.fillText('Arcanov Security 🔒', 2, 15);
            ctx.fillStyle = 'rgba(102, 204, 0, 0.7)';
            ctx.fillText('Fingerprint', 4, 17);
            
            return canvas.toDataURL();
        } catch (e) {
            return null;
        }
    }
    
    /**
     * Get WebGL fingerprint
     */
    function getWebGLFingerprint() {
        try {
            const canvas = document.createElement('canvas');
            const gl = canvas.getContext('webgl') || canvas.getContext('experimental-webgl');
            
            if (!gl) return null;
            
            const debugInfo = gl.getExtension('WEBGL_debug_renderer_info');
            if (!debugInfo) return null;
            
            return {
                vendor: gl.getParameter(debugInfo.UNMASKED_VENDOR_WEBGL),
                renderer: gl.getParameter(debugInfo.UNMASKED_RENDERER_WEBGL)
            };
        } catch (e) {
            return null;
        }
    }
    
    /**
     * Get audio context fingerprint
     */
    function getAudioFingerprint() {
        try {
            const AudioContext = window.AudioContext || window.webkitAudioContext;
            if (!AudioContext) return null;
            
            const context = new AudioContext();
            const oscillator = context.createOscillator();
            const analyser = context.createAnalyser();
            const gain = context.createGain();
            
            gain.gain.value = 0; // Mute
            oscillator.connect(analyser);
            analyser.connect(gain);
            gain.connect(context.destination);
            
            oscillator.start(0);
            
            const data = new Float32Array(analyser.frequencyBinCount);
            analyser.getFloatFrequencyData(data);
            
            oscillator.stop();
            context.close();
            
            // Create hash from frequency data
            let hash = 0;
            for (let i = 0; i < data.length; i++) {
                hash = ((hash << 5) - hash) + data[i];
                hash = hash & hash;
            }
            
            return hash.toString();
        } catch (e) {
            return null;
        }
    }
    
    /**
     * Detect installed fonts
     */
    function detectFonts() {
        const baseFonts = ['monospace', 'sans-serif', 'serif'];
        const testFonts = [
            'Arial', 'Verdana', 'Times New Roman', 'Courier New', 'Georgia',
            'Palatino', 'Garamond', 'Bookman', 'Comic Sans MS', 'Trebuchet MS',
            'Impact', 'Lucida Console'
        ];
        
        const testString = 'mmmmmmmmmmlli';
        const testSize = '72px';
        const canvas = document.createElement('canvas');
        const ctx = canvas.getContext('2d');
        
        const baselines = {};
        for (const baseFont of baseFonts) {
            ctx.font = testSize + ' ' + baseFont;
            baselines[baseFont] = ctx.measureText(testString).width;
        }
        
        const detected = [];
        for (const testFont of testFonts) {
            let detected_font = false;
            for (const baseFont of baseFonts) {
                ctx.font = testSize + ' ' + testFont + ',' + baseFont;
                const width = ctx.measureText(testString).width;
                if (width !== baselines[baseFont]) {
                    detected_font = true;
                    break;
                }
            }
            if (detected_font) {
                detected.push(testFont);
            }
        }
        
        return detected;
    }
    
    /**
     * Generate complete fingerprint
     */
    async function generateFingerprint() {
        const fingerprint = {
            // Screen
            screen: `${screen.width}x${screen.height}x${screen.colorDepth}`,
            availScreen: `${screen.availWidth}x${screen.availHeight}`,
            
            // Browser
            userAgent: navigator.userAgent,
            language: navigator.language,
            // languages: navigator.languages ? navigator.languages.join(',') : '', // incognito has only one language
            platform: navigator.platform,
            
            // Hardware
            hardwareConcurrency: navigator.hardwareConcurrency || 0,
            deviceMemory: navigator.deviceMemory || 0,
            
            // Canvas
            canvas: generateCanvasFingerprint(),
            
            // WebGL
            webgl: getWebGLFingerprint(),
            
            // Audio
            audio: getAudioFingerprint(),
            
            // Fonts
            fonts: detectFonts().join(','),
            
            // Timezone
            timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
            timezoneOffset: new Date().getTimezoneOffset(),
            
            // Touch support
            touchSupport: 'ontouchstart' in window,
            maxTouchPoints: navigator.maxTouchPoints || 0,
            
            // Other
            doNotTrack: navigator.doNotTrack || 'unknown',
            cookieEnabled: navigator.cookieEnabled,
            localStorage: !!window.localStorage,
            sessionStorage: !!window.sessionStorage,
            indexedDB: !!window.indexedDB
        };
        
        return fingerprint;
    }
    
    /**
     * Initialize tracking
     */
    async function init() {
        // Check if touch is supported
        if ('ontouchstart' in window || navigator.maxTouchPoints > 0) {
            document.addEventListener('touchstart', trackTouch, { passive: true });
            document.addEventListener('touchmove', trackTouch, { passive: true });
        }
        
        // Always listen for mouse (desktop + some tablets have both)
        document.addEventListener('mousemove', trackMouse, { passive: true });
        
        // Always listen for keyboard
        document.addEventListener('keydown', trackKeyboard, { passive: true });
        
        // Generate fingerprint immediately and send to server
        if (window.arcanovCSRF && window.arcanovCSRF.fingerprintingEnabled !== false) {
            try {
                fingerprintData = await generateFingerprint();
                await sendFingerprintToServer(fingerprintData);
                // console.log('Arcanov Security: Fingerprint established');
            } catch (error) {
                console.error('Arcanov Security: Fingerprint generation failed', error);
            }
        }
    }
    
    /**
     * Simple hash function (works everywhere, no WebCrypto needed)
     */
    function simpleHash(str) {
        let hash = 0;
        for (let i = 0; i < str.length; i++) {
            hash = ((hash << 5) - hash) + str.charCodeAt(i);
            hash = hash & hash; // Convert to 32bit integer
        }
        return Math.abs(hash).toString(16);
    }
    
    /**
     * Generate CSRF response for current challenge
     */
    function generateCSRFResponse() {
        if (!window.arcanovCSRF || !window.arcanovCSRF.challenge) {
            return null;
        }
        
        const timestamp = Date.now();
        const response = simpleHash(window.arcanovCSRF.challenge + timestamp);
        
        return {
            csrf_response: response,
            csrf_timestamp: timestamp
        };
    }
    
    /**
     * Send fingerprint to server immediately
     */
    async function sendFingerprintToServer(fingerprint) {
        if (fingerprintSent) {
            return; // Already sent
        }
        
        try {
            // Generate CSRF response
            const csrfData = generateCSRFResponse();
            
            // Prepare behavioral data
            const behavioralData = {
                fingerprint: fingerprint
            };
            
            // Add CSRF if available
            if (csrfData) {
                behavioralData.csrf_response = csrfData.csrf_response;
                behavioralData.csrf_timestamp = csrfData.csrf_timestamp;
                // console.log('Arcanov Security: Adding CSRF to handshake');
            }
            
            const response = await fetch('/wp-json/arcanov-security/v1/secure-handshake', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                },
                body: JSON.stringify({
                    behavioral: behavioralData
                })
            });
            
            if (response.ok) {
                fingerprintSent = true;
                window.arcanovFingerprintReady = true;
                const result = await response.json();
                
                if (result.success) {
                    // add to global CSRF object if available
                    if (result.csrf_token && window.arcanovCSRF) {
                        window.arcanovCSRF.challenge = result.csrf_token;
                        console.log('CSRF Token updated', result.csrf_token);
                    }
                }
                // console.log('Arcanov Security: Fingerprint ready', result.fingerprint_hash?.substring(0, 16) + '...');
            } else {
                console.warn('Arcanov Security: Fingerprint registration failed', response.status);
            }
        } catch (error) {
            console.error('Arcanov Security: Failed to send fingerprint', error);
        }
    }
    
    /**
     * Get behavioral data for submission
     */
    function getBehavioralData() {
        const now = Date.now();
        const firstInteraction = behavioralData.interactions[0];
        const lastInteraction = behavioralData.interactions[behavioralData.interactions.length - 1];
        
        const timespan = firstInteraction && lastInteraction 
            ? lastInteraction.time - firstInteraction.time 
            : 0;
        
        return {
            hasMouse: behavioralData.hasMouse,
            hasTouch: behavioralData.hasTouch,
            hasKeyboard: behavioralData.hasKeyboard,
            interactionCount: behavioralData.interactions.length,
            timespan: timespan,
            fingerprint: fingerprintData
        };
    }
    
    /**
     * Intercept fetch to add behavioral data
     */
    const originalFetch = window.fetch;
    window.fetch = async function(url, options = {}) {
        const method = (options.method || 'GET').toUpperCase();
        
        if (['POST', 'PUT', 'DELETE', 'PATCH'].includes(method)) {
            const behavioral = getBehavioralData();
            
            if (options.body && typeof options.body === 'string') {
                try {
                    const bodyData = JSON.parse(options.body);
                    bodyData.behavioral = behavioral;
                    options.body = JSON.stringify(bodyData);
                } catch (e) {
                    // Not JSON, skip
                }
            }
        }
        
        return originalFetch(url, options);
    };
    
    // Initialize when DOM is ready
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        // Initialize immediately, but give a small delay to ensure scripts are loaded
        setTimeout(init, 100);
    }
    
    // Expose for manual access if needed
    window.arcanovBehavioral = {
        getData: getBehavioralData
    };
    
})();