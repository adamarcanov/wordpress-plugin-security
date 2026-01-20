<?php
/**
 * Search Bots Management View
 * Control which search engine bots are whitelisted
 */

require_once ARCANOV_SECURITY_PATH . 'includes/class-search-bots-manager.php';

// Handle bot toggle
if (isset($_POST['toggle_bot']) && check_admin_referer('arcanov_security_bots_toggle')) {
    $bot_id = absint($_POST['bot_id']);
    $enabled = isset($_POST['enabled']) ? 1 : 0;
    
    // Debug logging
    error_log("SEARCH BOTS DEBUG - Toggle request: Bot ID=$bot_id, Enabled=$enabled");
    error_log("SEARCH BOTS DEBUG - POST data: " . print_r($_POST, true));
    
    $result = Arcanov_Security_Search_Bots_Manager::toggle_bot($bot_id, $enabled);
    
    error_log("SEARCH BOTS DEBUG - Toggle result: " . ($result ? 'SUCCESS' : 'FAILED'));
    
    if ($result) {
        echo '<div class="notice notice-success is-dismissible"><p>Bot status updated successfully.</p></div>';
    } else {
        echo '<div class="notice notice-error is-dismissible"><p>Failed to update bot status.</p></div>';
    }
}

// Handle add custom bot
if (isset($_POST['add_custom_bot']) && check_admin_referer('arcanov_security_bots_add')) {
    $bot_name = sanitize_text_field($_POST['bot_name']);
    $domain = sanitize_text_field($_POST['domain']);
    $description = sanitize_text_field($_POST['description']);
    
    $result = Arcanov_Security_Search_Bots_Manager::add_bot($bot_name, $domain, $description);
    
    if (!is_wp_error($result)) {
        echo '<div class="notice notice-success is-dismissible"><p>Custom bot added successfully.</p></div>';
    } else {
        echo '<div class="notice notice-error is-dismissible"><p>Failed to add bot: ' . $result->get_error_message() . '</p></div>';
    }
}

// Handle delete custom bot
if (isset($_POST['delete_bot']) && check_admin_referer('arcanov_security_bots_delete')) {
    $bot_id = absint($_POST['bot_id']);
    
    $result = Arcanov_Security_Search_Bots_Manager::delete_bot($bot_id);
    
    if (!is_wp_error($result)) {
        echo '<div class="notice notice-success is-dismissible"><p>Custom bot deleted successfully.</p></div>';
    } else {
        echo '<div class="notice notice-error is-dismissible"><p>Failed to delete bot: ' . $result->get_error_message() . '</p></div>';
    }
}

// Get all bots
$all_bots = Arcanov_Security_Search_Bots_Manager::get_all_bots();
$enabled_count = count(array_filter($all_bots, function($bot) { return $bot->is_enabled; }));
$default_count = count(array_filter($all_bots, function($bot) { return $bot->is_default; }));

?>

<div class="wrap arcanov-security-admin">
    <h1>
        <span class="dashicons dashicons-search"></span>
        Search Bot Management
    </h1>
    
    <p class="description">
        Control which search engine bots are automatically whitelisted. Changes are persistent across plugin activations.
    </p>
    
    <!-- Statistics -->
    <div class="arcanov-stats-grid" style="margin: 20px 0;">
        <div class="arcanov-stat-card">
            <div class="stat-icon info">
                <span class="dashicons dashicons-search"></span>
            </div>
            <div class="stat-content">
                <h3><?php echo count($all_bots); ?></h3>
                <p>Total Bots</p>
            </div>
        </div>
        
        <div class="arcanov-stat-card">
            <div class="stat-icon success">
                <span class="dashicons dashicons-yes"></span>
            </div>
            <div class="stat-content">
                <h3><?php echo $enabled_count; ?></h3>
                <p>Enabled</p>
            </div>
        </div>
        
        <div class="arcanov-stat-card">
            <div class="stat-icon warning">
                <span class="dashicons dashicons-admin-plugins"></span>
            </div>
            <div class="stat-content">
                <h3><?php echo $default_count; ?></h3>
                <p>Default Bots</p>
            </div>
        </div>
    </div>
    
    <!-- Add Custom Bot Form -->
    <div class="arcanov-panel">
        <div class="panel-header">
            <h2>Add Custom Bot</h2>
        </div>
        <div class="panel-content">
            <form method="post">
                <?php wp_nonce_field('arcanov_security_bots_add'); ?>
                
                <table class="form-table">
                    <tr>
                        <th scope="row">
                            <label for="bot_name">Bot Name</label>
                        </th>
                        <td>
                            <input type="text" name="bot_name" id="bot_name" 
                                   class="regular-text" placeholder="Custom Search Bot" required>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row">
                            <label for="domain">Domain</label>
                        </th>
                        <td>
                            <input type="text" name="domain" id="domain" 
                                   class="regular-text" placeholder="custombot.example.com" required>
                            <p class="description">
                                Domain that the bot requests come from (for reverse DNS verification).
                            </p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row">
                            <label for="description">Description</label>
                        </th>
                        <td>
                            <input type="text" name="description" id="description" 
                                   class="regular-text" placeholder="Custom search engine bot">
                            <p class="description">
                                Optional description of what this bot does.
                            </p>
                        </td>
                    </tr>
                </table>
                
                <p class="submit">
                    <button type="submit" name="add_custom_bot" class="button button-primary">
                        Add Custom Bot
                    </button>
                </p>
            </form>
        </div>
    </div>
    
    <!-- Search Bots Table -->
    <div class="arcanov-panel" style="margin-top: 20px;">
        <div class="panel-header">
            <h2>Search Bot Configuration</h2>
        </div>
        <div class="panel-content" style="padding: 0;">
            <table class="wp-list-table widefat fixed striped">
                <thead>
                    <tr>
                        <th style="width: 80px;">Status</th>
                        <th style="width: 150px;">Bot Name</th>
                        <th style="width: 200px;">Domain</th>
                        <th>Description</th>
                        <th style="width: 80px;">Type</th>
                        <th style="width: 120px;">Added By</th>
                        <th style="width: 120px;">Actions</th>
                    </tr>
                </thead>
                <tbody>
                    <?php if (empty($all_bots)) : ?>
                        <tr>
                            <td colspan="7" style="text-align: center; padding: 40px;">
                                <span class="dashicons dashicons-search" style="font-size: 48px; color: #00a0d2;"></span>
                                <p style="margin-top: 10px;">
                                    No search bots configured yet.
                                </p>
                            </td>
                        </tr>
                    <?php else : ?>
                        <?php foreach ($all_bots as $bot) : ?>
                            <tr>
                                <td>
                                    <form method="post" style="display: inline;">
                                        <?php wp_nonce_field('arcanov_security_bots_toggle'); ?>
                                        <input type="hidden" name="bot_id" value="<?php echo esc_attr($bot->id); ?>">
                                        
                                        <?php if ($bot->is_enabled) : ?>
                                            <!-- Bot is enabled - clicking will disable it -->
                                            <button type="submit" name="toggle_bot" 
                                                    class="button button-secondary button-small"
                                                    style="background: #46b450; color: white; border-color: #46b450;">
                                                ✅ Enabled
                                            </button>
                                        <?php else : ?>
                                            <!-- Bot is disabled - clicking will enable it -->
                                            <input type="hidden" name="enabled" value="1">
                                            <button type="submit" name="toggle_bot" 
                                                    class="button button-secondary button-small"
                                                    style="background: #dc3232; color: white; border-color: #dc3232;">
                                                ❌ Disabled
                                            </button>
                                        <?php endif; ?>
                                    </form>
                                </td>
                                <td>
                                    <strong><?php echo esc_html($bot->bot_name); ?></strong>
                                </td>
                                <td>
                                    <code><?php echo esc_html($bot->domain); ?></code>
                                </td>
                                <td>
                                    <?php echo esc_html($bot->description ?: 'No description'); ?>
                                </td>
                                <td>
                                    <?php if ($bot->is_default) : ?>
                                        <span class="bot-type default">Default</span>
                                    <?php else : ?>
                                        <span class="bot-type custom">Custom</span>
                                    <?php endif; ?>
                                </td>
                                <td>
                                    <?php if ($bot->added_by_name) : ?>
                                        <small><?php echo esc_html($bot->added_by_name); ?></small>
                                    <?php else : ?>
                                        <em>System</em>
                                    <?php endif; ?>
                                </td>
                                <td>
                                    <?php if (!$bot->is_default) : ?>
                                        <form method="post" style="display: inline;">
                                            <?php wp_nonce_field('arcanov_security_bots_delete'); ?>
                                            <input type="hidden" name="bot_id" value="<?php echo esc_attr($bot->id); ?>">
                                            <button type="submit" name="delete_bot" 
                                                    class="button button-secondary button-small"
                                                    onclick="return confirm('Are you sure you want to delete this custom bot?')">
                                                Delete
                                            </button>
                                        </form>
                                    <?php else : ?>
                                        <em>Protected</em>
                                    <?php endif; ?>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                </tbody>
            </table>
        </div>
    </div>
    
</div>

<style>
.bot-type {
    display: inline-block;
    padding: 2px 6px;
    border-radius: 3px;
    font-size: 11px;
    font-weight: bold;
    text-transform: uppercase;
}

.bot-type.default {
    background: #e3f2fd;
    color: #1565c0;
}

.bot-type.custom {
    background: #fff3e0;
    color: #ef6c00;
}

.toggle-switch {
    position: relative;
    display: inline-block;
    width: 50px;
    height: 24px;
}

.toggle-switch input {
    opacity: 0;
    width: 0;
    height: 0;
}

.toggle-slider {
    position: absolute;
    cursor: pointer;
    top: 0;
    left: 0;
    right: 0;
    bottom: 0;
    background-color: #ccc;
    transition: .4s;
    border-radius: 24px;
}

.toggle-slider:before {
    position: absolute;
    content: "";
    height: 18px;
    width: 18px;
    left: 3px;
    bottom: 3px;
    background-color: white;
    transition: .4s;
    border-radius: 50%;
}

input:checked + .toggle-slider {
    background-color: #2271b1;
}

input:checked + .toggle-slider:before {
    transform: translateX(26px);
}
</style>