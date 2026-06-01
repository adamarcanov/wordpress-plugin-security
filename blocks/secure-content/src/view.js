/**
 * Secure Content Block — Frontend View
 *
 * Waits for security interceptors to be fully ready before requesting
 * protected HTML from the unlock-content endpoint.
 *
 * Event sequence:
 * 1. behavioral-tracking.js → handshake complete → sets arcanovCSRF.challenge
 *    → dispatches arcanov:handshake-complete
 * 2. security-interceptor.js → sees challenge → refreshCache() → sets up fetch interceptor
 *    → dispatches arcanov:interceptors-ready
 * 3. view.js → receives arcanov:interceptors-ready → fetches /unlock-content
 *    (fetch goes through interceptor, CSRF token is attached automatically)
 */

( function () {
    'use strict';

    /**
     * Fetch and inject content for a single block element.
     *
     * @param {HTMLElement} el
     */
    function unlockBlock( el ) {
        const blockId = el.dataset.blockId;
        const postId  = el.dataset.postId;

        if ( ! blockId || ! postId ) {
            return;
        }

        const restUrl = window.arcanovCSRF?.restUrl ?? '/wp-json/';

        fetch( restUrl + 'arcanov-security/v1/unlock-content', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify( { block_id: blockId, post_id: parseInt( postId, 10 ) } ),
        } )
            .then( function ( response ) {
                if ( ! response.ok ) {
                    return;
                }
                return response.json();
            } )
            .then( function ( data ) {
                if ( data && data.html ) {
                    el.outerHTML = data.html;
                }
            } );
    }

    function unlockAll() {
        const blocks = document.querySelectorAll( '[data-arcanov-secure-content]' );
        blocks.forEach( unlockBlock );
    }

    // Wait for security interceptor to be fully initialized (CSRF token ready + fetch intercepted)
    window.addEventListener( 'arcanov:interceptors-ready', unlockAll, { once: true } );

    // Safety: if interceptors already initialized before this script ran
    if ( window.arcanovInterceptorsReady === true ) {
        unlockAll();
    }
} )();