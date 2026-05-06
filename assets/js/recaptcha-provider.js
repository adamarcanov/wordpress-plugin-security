/**
 * Arcanov Security - reCAPTCHA Provider Module
 *
 * Handles reCAPTCHA token generation
 */
window.ArcanovRecaptcha = (function() {
    'use strict';

    /**
     * Check if reCAPTCHA is available and configured
     */
    function isAvailable() {
        return !!(window.arcanovRecaptcha?.siteKey && typeof grecaptcha !== 'undefined');
    }

    /**
     * Generate reCAPTCHA token for current request
     * Returns null if reCAPTCHA not enabled or failed
     */
    async function getToken() {
        try {
            if (!isAvailable()) {
                return null;
            }
            return await grecaptcha.execute(window.arcanovRecaptcha.siteKey, { action: 'submit' });
        } catch (error) {
            console.warn('Arcanov Security: reCAPTCHA execution failed:', error);
            return null;
        }
    }

    // Public API
    return {
        isAvailable,
        getToken
    };
})();
