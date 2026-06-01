/**
 * Secure Content Block — Editor
 */

import { registerBlockType } from '@wordpress/blocks';
import { useBlockProps, InnerBlocks } from '@wordpress/block-editor';
import { useEffect }                  from '@wordpress/element';
import { select }                     from '@wordpress/data';
import { __ }                         from '@wordpress/i18n';

import metadata from './block.json';
import './editor.scss';

function generateBlockId() {
    const blocks = select( 'core/block-editor' ).getBlocks();

    const usedIds = new Set();
    const collect = ( list ) => list.forEach( b => {
        if ( b.attributes?.blockId ) usedIds.add( b.attributes.blockId );
        if ( b.innerBlocks?.length ) collect( b.innerBlocks );
    } );
    collect( blocks );

    let id;
    do {
        const rand = Math.random().toString( 36 ).slice( 2, 8 );
        id = `sc-${ rand }`;
    } while ( usedIds.has( id ) );

    return id;
}

const LockIcon = () => (
    <svg xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 14 14" fill="none" aria-hidden="true">
        <rect x="2" y="6" width="10" height="7" rx="1.5" fill="currentColor" opacity="0.85"/>
        <path d="M4.5 6V4.5a2.5 2.5 0 0 1 5 0V6" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" fill="none"/>
    </svg>
);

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
            {/* <div className="arcanov-secure-content-editor__label">
                <span className="arcanov-secure-content-editor__icon"><LockIcon /></span>
                { __( 'Secure Content', 'arcanov-security' ) }
            </div> */}
            <InnerBlocks />
        </div>
    );
}

function Save() {
    return (
        <div { ...useBlockProps.save() }>
            <InnerBlocks.Content />
        </div>
    );
}

registerBlockType( metadata.name, { edit: Edit, save: Save } );