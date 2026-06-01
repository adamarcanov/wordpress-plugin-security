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
 * Generates a unique block ID.
 */
function generateBlockId() {
    const rand = Math.random().toString( 36 ).slice( 2, 8 );
    return `sc-${ rand }`;
}

function Edit( { attributes, setAttributes } ) {
    const { blockId } = attributes;
    const blockProps  = useBlockProps( { className: 'arcanov-secure-content-editor' } );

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
    // InnerBlocks.Content tells Gutenberg to persist inner blocks in post_content.
    // PHP render_callback takes over on the frontend and returns a secure placeholder.
    return (
        <div { ...useBlockProps.save() }>
            <InnerBlocks.Content />
        </div>
    );
}

registerBlockType( metadata.name, { edit: Edit, save: Save } );