<?php
/**
 * Secure Content Block
 *
 * Registers the arcanov/secure-content Gutenberg block and the
 * /arcanov-security/v1/unlock-content REST endpoint that delivers
 * protected InnerBlocks HTML after passing all security layers.
 */
class Arcanov_Security_Secure_Content_Block {

    public static function init() {
        add_action( 'init',             [ __CLASS__, 'register_block' ] );
        add_action( 'rest_api_init',    [ __CLASS__, 'register_endpoint' ] );
    }

    // -------------------------------------------------------------------------
    // Block registration
    // -------------------------------------------------------------------------

    public static function register_block() {
        register_block_type(
            ARCANOV_SECURITY_PATH . 'blocks/secure-content/build',
            [ 'render_callback' => [ __CLASS__, 'render' ] ]
        );
    }

    /**
     * Render callback — always returns an empty placeholder.
     * Content is delivered via the unlock-content endpoint after JS verification.
     *
     * @param array  $attributes Block attributes.
     * @param string $content    Inner blocks HTML (available server-side but intentionally withheld).
     * @return string
     */
    public static function render( array $attributes, string $content ): string {
        $block_id = sanitize_text_field( $attributes['blockId'] ?? '' );
        $post_id  = get_the_ID();

        if ( ! $block_id || ! $post_id ) {
            return '';
        }

        return sprintf(
            '<div data-arcanov-secure-content data-block-id="%s" data-post-id="%d"></div>',
            esc_attr( $block_id ),
            (int) $post_id
        );
    }

    // -------------------------------------------------------------------------
    // REST endpoint
    // -------------------------------------------------------------------------

    public static function register_endpoint() {
        register_rest_route(
            'arcanov-security/v1',
            '/unlock-content',
            [
                'methods'             => 'POST',
                'callback'            => [ __CLASS__, 'handle_unlock' ],
                'permission_callback' => '__return_true',
            ]
        );
    }

    /**
     * Endpoint handler.
     *
     * Passes through run_unified_security() via the REST channel (handled
     * automatically by Arcanov_Security_Unified_Protector::protect_rest_api).
     * If we reach this callback, all security layers have already passed.
     *
     * @param WP_REST_Request $request
     * @return WP_REST_Response|WP_Error
     */
    public static function handle_unlock( WP_REST_Request $request ) {
        $block_id = sanitize_text_field( $request->get_param( 'block_id' ) );
        $post_id  = (int) $request->get_param( 'post_id' );

        if ( ! $block_id || ! $post_id ) {
            return new WP_Error( 'missing_params', 'block_id and post_id are required', [ 'status' => 400 ] );
        }

        $html = self::find_and_render_block( $post_id, $block_id );

        if ( $html === null ) {
            return new WP_Error( 'block_not_found', 'Secure content block not found', [ 'status' => 404 ] );
        }

        return new WP_REST_Response( [ 'html' => $html ], 200 );
    }

    // -------------------------------------------------------------------------
    // Block lookup
    // -------------------------------------------------------------------------

    /**
     * Finds the arcanov/secure-content block with matching blockId across all
     * supported content sources: posts, pages, wp_template, wp_template_part,
     * wp_block (synced patterns).
     *
     * @param int    $post_id  Post/template/pattern ID.
     * @param string $block_id Block attribute blockId to match.
     * @return string|null Rendered InnerBlocks HTML or null if not found.
     */
    private static function find_and_render_block( int $post_id, string $block_id ): ?string {
        $post = get_post( $post_id );

        if ( ! $post ) {
            return null;
        }

        $blocks = parse_blocks( $post->post_content );

        return self::search_blocks( $blocks, $block_id );
    }

    /**
     * Recursively searches parsed blocks for a matching secure-content block
     * and renders its InnerBlocks.
     *
     * @param array  $blocks   Parsed block array.
     * @param string $block_id Target blockId attribute.
     * @return string|null
     */
    private static function search_blocks( array $blocks, string $block_id ): ?string {
        foreach ( $blocks as $block ) {
            if (
                $block['blockName'] === 'arcanov/secure-content' &&
                ( $block['attrs']['blockId'] ?? '' ) === $block_id
            ) {
                return self::render_inner_blocks( $block['innerBlocks'] );
            }

            // Recurse into nested blocks
            if ( ! empty( $block['innerBlocks'] ) ) {
                $result = self::search_blocks( $block['innerBlocks'], $block_id );
                if ( $result !== null ) {
                    return $result;
                }
            }
        }

        return null;
    }

    /**
     * Renders an array of parsed blocks to HTML.
     *
     * @param array $inner_blocks
     * @return string
     */
    private static function render_inner_blocks( array $inner_blocks ): string {
        $html = '';
        foreach ( $inner_blocks as $block ) {
            $html .= render_block( $block );
        }
        return $html;
    }
}