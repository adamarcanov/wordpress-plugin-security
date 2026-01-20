<?php
/**
 * Search Bots Manager
 * 
 * Manages search bot whitelist configuration with user control
 */
class Arcanov_Security_Search_Bots_Manager {
    
    const DEFAULT_SEARCH_BOTS = [
        'googlebot.com' => [
            'name' => 'Google Bot',
            'description' => 'Google Search Engine Bot'
        ],
        'google.com' => [
            'name' => 'Google Services',
            'description' => 'Google Services and Crawlers'
        ],
        'bingbot.com' => [
            'name' => 'Bing Bot', 
            'description' => 'Microsoft Bing Search Bot'
        ],
        'search.msn.com' => [
            'name' => 'MSN Search',
            'description' => 'Microsoft Search Services'
        ],
        'yandex.ru' => [
            'name' => 'Yandex Bot',
            'description' => 'Yandex Search Engine Bot'
        ],
        'baidu.com' => [
            'name' => 'Baidu Bot',
            'description' => 'Baidu Search Engine Bot'
        ],
        'yahoo.net' => [
            'name' => 'Yahoo Bot',
            'description' => 'Yahoo Search Engine Bot'
        ],
        'duckduckbot.com' => [
            'name' => 'DuckDuckGo Bot',
            'description' => 'DuckDuckGo Search Bot'
        ],
        'facebookexternalhit.com' => [
            'name' => 'Facebook Bot',
            'description' => 'Facebook Link Preview Crawler'
        ],
        'twitterbot.com' => [
            'name' => 'Twitter Bot',
            'description' => 'Twitter Link Preview Bot'
        ]
    ];
    
    /**
     * Install default search bots (only on first activation)
     * 
     * @return int Number of bots installed
     */
    public static function install_default_bots() {
        global $wpdb;
        $table = $wpdb->prefix . 'arcanov_security_search_bots';
        $installed = 0;
        
        foreach (self::DEFAULT_SEARCH_BOTS as $domain => $bot) {
            // Check if bot already exists
            $exists = $wpdb->get_var($wpdb->prepare(
                "SELECT id FROM {$table} WHERE domain = %s",
                $domain
            ));
            
            if (!$exists) {
                $result = $wpdb->insert($table, [
                    'bot_name' => $bot['name'],
                    'domain' => $domain,
                    'description' => $bot['description'],
                    'is_enabled' => 1,
                    'is_default' => 1,
                    'added_by' => get_current_user_id()
                ]);
                
                if ($result) {
                    $installed++;
                }
            }
        }
        
        return $installed;
    }
    
    /**
     * Get all search bots
     * 
     * @param bool $enabled_only Only enabled bots
     * @return array Search bots
     */
    public static function get_all_bots($enabled_only = false) {
        global $wpdb;
        $table = $wpdb->prefix . 'arcanov_security_search_bots';
        
        $sql = "SELECT b.*, u.display_name as added_by_name
                FROM {$table} b
                LEFT JOIN {$wpdb->users} u ON b.added_by = u.ID";
        
        if ($enabled_only) {
            $sql .= " WHERE b.is_enabled = 1";
        }
        
        $sql .= " ORDER BY b.is_default DESC, b.bot_name ASC";
        
        return $wpdb->get_results($sql);
    }
    
    /**
     * Get enabled bot domains for whitelist integration
     * 
     * @return array Enabled domains
     */
    public static function get_enabled_domains() {
        global $wpdb;
        $table = $wpdb->prefix . 'arcanov_security_search_bots';
        
        $results = $wpdb->get_results(
            "SELECT domain FROM {$table} WHERE is_enabled = 1",
            ARRAY_A
        );
        
        return array_column($results, 'domain');
    }
    
    /**
     * Add custom search bot
     * 
     * @param string $bot_name Bot name
     * @param string $domain Bot domain
     * @param string $description Description
     * @return bool|WP_Error Success or error
     */
    public static function add_bot($bot_name, $domain, $description = '') {
        global $wpdb;
        $table = $wpdb->prefix . 'arcanov_security_search_bots';
        
        // Validate inputs
        if (empty($bot_name) || empty($domain)) {
            return new WP_Error('empty_fields', 'Bot name and domain are required');
        }
        
        // Validate domain format
        if (!preg_match('/^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/', $domain)) {
            return new WP_Error('invalid_domain', 'Invalid domain format');
        }
        
        // Check if domain already exists
        $exists = $wpdb->get_var($wpdb->prepare(
            "SELECT id FROM {$table} WHERE domain = %s",
            $domain
        ));
        
        if ($exists) {
            return new WP_Error('domain_exists', 'Bot with this domain already exists');
        }
        
        $result = $wpdb->insert($table, [
            'bot_name' => sanitize_text_field($bot_name),
            'domain' => sanitize_text_field($domain),
            'description' => sanitize_text_field($description),
            'is_enabled' => 1,
            'is_default' => 0,
            'added_by' => get_current_user_id()
        ]);
        
        if ($result === false) {
            return new WP_Error('db_error', 'Failed to add bot to database');
        }
        
        // Log admin action
        if (class_exists('Arcanov_Security_Logger')) {
            Arcanov_Security_Logger::log(
                'admin_search_bot_added',
                'Custom search bot added',
                'info',
                [
                    'admin_user_id' => get_current_user_id(),
                    'admin_username' => wp_get_current_user()->user_login,
                    'admin_display_name' => wp_get_current_user()->display_name,
                    'bot_name' => $bot_name,
                    'domain' => $domain,
                    'bot_id' => $wpdb->insert_id
                ]
            );
        }
        
        return $wpdb->insert_id;
    }
    
    /**
     * Toggle bot enabled status
     * 
     * @param int $bot_id Bot ID
     * @param bool $enabled New enabled status
     * @return bool Success
     */
    public static function toggle_bot($bot_id, $enabled) {
        global $wpdb;
        $table = $wpdb->prefix . 'arcanov_security_search_bots';
        
        // Debug logging
        error_log("TOGGLE_BOT DEBUG - Input: ID=$bot_id, Enabled=" . ($enabled ? 'true' : 'false'));
        
        // Get bot info before update
        $bot = $wpdb->get_row($wpdb->prepare(
            "SELECT * FROM {$table} WHERE id = %d",
            $bot_id
        ));
        
        if (!$bot) {
            error_log("TOGGLE_BOT DEBUG - Bot not found with ID: $bot_id");
            return false;
        }
        
        error_log("TOGGLE_BOT DEBUG - Found bot: " . $bot->bot_name . " (current status: " . ($bot->is_enabled ? 'enabled' : 'disabled') . ")");
        
        $result = $wpdb->update(
            $table,
            ['is_enabled' => $enabled ? 1 : 0],
            ['id' => $bot_id],
            ['%d'],
            ['%d']
        );
        
        error_log("TOGGLE_BOT DEBUG - Database update result: " . ($result !== false ? 'SUCCESS' : 'FAILED'));
        if ($result === false) {
            error_log("TOGGLE_BOT DEBUG - Database error: " . $wpdb->last_error);
        }
        
        // Log admin action
        if ($result && class_exists('Arcanov_Security_Logger')) {
            Arcanov_Security_Logger::log(
                'admin_search_bot_toggled',
                'Search bot ' . ($enabled ? 'enabled' : 'disabled'),
                'info',
                [
                    'admin_user_id' => get_current_user_id(),
                    'admin_username' => wp_get_current_user()->user_login,
                    'admin_display_name' => wp_get_current_user()->display_name,
                    'bot_id' => $bot_id,
                    'bot_name' => $bot->bot_name,
                    'domain' => $bot->domain,
                    'previous_status' => $bot->is_enabled ? 'enabled' : 'disabled',
                    'new_status' => $enabled ? 'enabled' : 'disabled'
                ]
            );
        }
        
        return $result !== false;
    }
    
    /**
     * Delete custom bot (only non-default bots)
     * 
     * @param int $bot_id Bot ID
     * @return bool|WP_Error Success or error
     */
    public static function delete_bot($bot_id) {
        global $wpdb;
        $table = $wpdb->prefix . 'arcanov_security_search_bots';
        
        // Get bot info
        $bot = $wpdb->get_row($wpdb->prepare(
            "SELECT * FROM {$table} WHERE id = %d",
            $bot_id
        ));
        
        if (!$bot) {
            return new WP_Error('bot_not_found', 'Bot not found');
        }
        
        // Prevent deletion of default bots
        if ($bot->is_default) {
            return new WP_Error('cannot_delete_default', 'Cannot delete default search bots');
        }
        
        $result = $wpdb->delete($table, ['id' => $bot_id], ['%d']);
        
        // Log admin action
        if ($result && class_exists('Arcanov_Security_Logger')) {
            Arcanov_Security_Logger::log(
                'admin_search_bot_deleted',
                'Custom search bot deleted',
                'info',
                [
                    'admin_user_id' => get_current_user_id(),
                    'admin_username' => wp_get_current_user()->user_login,
                    'admin_display_name' => wp_get_current_user()->display_name,
                    'bot_id' => $bot_id,
                    'bot_name' => $bot->bot_name,
                    'domain' => $bot->domain
                ]
            );
        }
        
        return $result !== false;
    }
    
    /**
     * Check if domain is whitelisted via enabled bots
     * 
     * @param string $domain Domain to check
     * @return bool Is whitelisted
     */
    public static function is_bot_domain_whitelisted($domain) {
        global $wpdb;
        $table = $wpdb->prefix . 'arcanov_security_search_bots';
        
        $result = $wpdb->get_var($wpdb->prepare(
            "SELECT id FROM {$table} 
             WHERE domain = %s AND is_enabled = 1",
            $domain
        ));
        
        return !empty($result);
    }
}