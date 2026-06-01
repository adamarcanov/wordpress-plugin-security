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
            ctx.fillText('Arcanov Security', 2, 15);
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

    async function detectBrowser() {
        const ua = navigator.userAgent.toLowerCase();
    
        // Helper: Funkcja do wyciągania wersji na podstawie nazwy tokena (np. "chrome")
        // Szuka wzorca: nazwa/cyfry.i.kropki
        const getVersion = (token) => {
            // Regex wyjaśnienie:
            // ${token} -> wstawiamy np. "chrome"
            // \/       -> szukamy ukośnika
            // ([\d.]+) -> GRUPA PRZECHWYTUJĄCA: łapie cyfry i kropki (np. "126.0.6478.127")
            const regex = new RegExp(`${token}\\/([\\d.]+)`);
            const match = ua.match(regex);
            return match ? match[1] : 'Unknown';
        };
    
        // 0. Brave (Wykrywanie przez API, wersja z UA jako Chromium)
        // Brave w UA udaje Chrome'a, więc pobieramy wersję silnika Chromium.
        if (navigator.brave && await navigator.brave.isBrave?.()) {
            return { 
                name: 'Brave', 
                privacy: true, 
                version: getVersion('chrome') // Brave używa tokenu 'chrome' w UA
            };
        }
    
        // 1. Firefox (Desktop + iOS)
        if (/firefox|fxios/.test(ua)) {
            // Na iOS Firefox to 'fxios', na desktopie 'firefox'
            const token = /fxios/.test(ua) ? 'fxios' : 'firefox';
            return { 
                name: 'Firefox', 
                privacy: true, 
                version: getVersion(token) 
            };
        }
    
        // 2. Opera (Desktop + Mobile)
        if (/opr\//.test(ua)) {
            return { 
                name: 'Opera', 
                privacy: false, 
                version: getVersion('opr') 
            };
        }
        // Stara Opera lub specyficzne wersje
        if (/opera/.test(ua)) {
            return { 
                name: 'Opera', 
                privacy: false, 
                version: getVersion('version') || getVersion('opera') // Czasem wersja jest po 'version/'
            };
        }
    
        // 3. Vivaldi
        if (/vivaldi/.test(ua)) {
            return { 
                name: 'Vivaldi', 
                privacy: true, 
                version: getVersion('vivaldi') 
            };
        }
    
        // 4. Edge (Chromium)
        if (/edg/.test(ua)) {
            return { 
                name: 'Edge', 
                privacy: false, 
                version: getVersion('edg') 
            };
        }
    
        // 5. Chrome (Desktop + Android + iOS)
        if (/chrome|crios/.test(ua)) {
            const token = /crios/.test(ua) ? 'crios' : 'chrome';
            return { 
                name: 'Chrome', 
                privacy: false, 
                version: getVersion(token) 
            };
        }
    
        // 6. Safari (iOS/Mac)
        // UWAGA: Safari podaje prawdziwą wersję po słowie "Version/", a nie "Safari/"
        if (/safari/.test(ua)) {
            return { 
                name: 'Safari', 
                privacy: true, 
                // Najpierw szukamy 'version', jeśli nie ma, ostatecznie bierzemy 'safari' (choć to wersja WebKita)
                version: getVersion('version') !== 'Unknown' ? getVersion('version') : getVersion('safari')
            };
        }
    
        return { name: 'Unknown', privacy: false, version: 'Unknown' };
    }
    
    /**
     * Generate complete fingerprint
     */
    async function generateFingerprint() {
        const browser = await detectBrowser();
        const browserName = browser.name;
        const browserVersion = browser.version;
        
        const fingerprint = {
            // Screen
            screen: `${screen.width}x${screen.height}x${screen.colorDepth}`,
            availScreen: `${screen.availWidth}x${screen.availHeight}`,
            
            // Browser
            browserName: browserName,
            browserVersion: browserVersion,
            userAgent: navigator.userAgent,
            language: navigator.language,
            // languages: navigator.languages ? navigator.languages.join(',') : '', // incognito has only one language
            platform: navigator.platform,
            
            // Timezone
            timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
            timezoneOffset: new Date().getTimezoneOffset(),
            
            // Touch support
            touchSupport: 'ontouchstart' in window,
            maxTouchPoints: navigator.maxTouchPoints || 0,
        };

        switch(browserName) {
            case 'Brave':
            case 'Safari':
            case 'Vivaldi':
            case 'Tor':
                // default fingerprint without risky features
                break;
            case 'Firefox':
                Object.assign(fingerprint, {
                    // Hardware
                    hardwareConcurrency: navigator.hardwareConcurrency || 0,
                    deviceMemory: navigator.deviceMemory || 0,
                    
                    // Fonts
                    fonts: detectFonts().join(','),
                })
                break;
            // case 'Chrome': // same as default
            // case 'Opera': // same as default
            // case 'Edge': // same as default
            default:
                Object.assign(fingerprint, {
                    // Hardware
                    hardwareConcurrency: navigator.hardwareConcurrency || 0,
                    deviceMemory: navigator.deviceMemory || 0,
                    
                    // Fonts
                    fonts: detectFonts().join(','),
                    
                    // Canvas
                    canvas: generateCanvasFingerprint(),
                    
                    // WebGL
                    webgl: getWebGLFingerprint(),
                    
                    // Audio
                    // audio: getAudioFingerprint(),
                    
                    // Other
                    doNotTrack: navigator.doNotTrack || 'unknown',
                    cookieEnabled: navigator.cookieEnabled,
                    localStorage: !!window.localStorage,
                    sessionStorage: !!window.sessionStorage,
                    indexedDB: !!window.indexedDB
                })
        }

        return fingerprint;
    }
    
    /**
     * Initialize tracking
     */
    async function initialize() {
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
        try {
            fingerprintData = await generateFingerprint();
            await sendFingerprintToServer(fingerprintData);
            // console.log('Arcanov Security: Fingerprint established');
        } catch (error) {
            console.error('Arcanov Security: Fingerprint generation failed', error);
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
                    ...(window.arcanovCSRF?.nonce ? { 'X-WP-Nonce': window.arcanovCSRF.nonce } : {})
                },
                body: JSON.stringify({
                    behavioral: behavioralData
                })
            });
            
            if (response.ok) {
                fingerprintSent = true;
                window.arcanovFingerprintReady = true;
                // window.dispatchEvent( new CustomEvent( 'arcanov:handshake-complete' ) );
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
        
        return originalFetch(url, options);
    };

    function waitForCSRF() {
        if (window.arcanovCSRF) {
            initialize();
        } else {
            setTimeout(waitForCSRF, 500);
        }
    }

    waitForCSRF();
    
    // Expose for manual access if needed
    // window.arcanovBehavioral = {
    //     getData: getBehavioralData
    // };
    
})();