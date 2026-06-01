/**
 * Secure Content Block — Frontend View
 *
 * Listens for arcanov:handshake-complete, then requests protected HTML
 * from the unlock-content endpoint for each secure-content block on the page.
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

    /**
     * Find all secure-content placeholders on the page and unlock them.
     */
    function unlockAll() {
        const blocks = document.querySelectorAll( '[data-arcanov-secure-content]' );
        blocks.forEach( unlockBlock );
    }

    // Wait for handshake-complete event dispatched by behavioral-tracking.js
    window.addEventListener( 'arcanov:handshake-complete', unlockAll, { once: true } );

    // Safety: if script loads after event already fired (cached page, fast load)
    if ( window.arcanovFingerprintReady === true ) {
        unlockAll();
    }
} )();