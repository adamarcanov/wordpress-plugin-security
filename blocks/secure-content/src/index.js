/**
 * Secure Content Block — Editor
 */

import { registerBlockType } from '@wordpress/blocks';
import { useBlockProps, InnerBlocks } from '@wordpress/block-editor';
import { useEffect }                  from '@wordpress/element';
import { __ }                         from '@wordpress/i18n';

import metadata from './block.json';
import './editor.scss';

/**
 * Generates a unique block ID (post ID + random suffix).
 */
function generateBlockId() {
    const rand = Math.random().toString( 36 ).slice( 2, 8 );
    return `sc-${ rand }`;
}

function Edit( { attributes, setAttributes, clientId } ) {
    const { blockId } = attributes;
    const blockProps  = useBlockProps( { className: 'arcanov-secure-content-editor' } );

    // Assign a stable unique ID on first insert
    useEffect( () => {
        if ( ! blockId ) {
            setAttributes( { blockId: generateBlockId() } );
        }
    }, [] );

    return (
        <div { ...blockProps }>
            <div className="arcanov-secure-content-editor__label">
                <span className="arcanov-secure-content-editor__icon">🔒</span>
                { __( 'Secure Content', 'arcanov-security' ) }
            </div>
            <InnerBlocks />
        </div>
    );
}

function Save() {
    // PHP render_callback handles frontend output — save returns null
    return null;
}

registerBlockType( metadata.name, { edit: Edit, save: Save } );