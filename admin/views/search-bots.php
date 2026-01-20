<?php
/**
 * Search Bots Management View
 * Control which search engine bots are whitelisted
 */

require_once ARCANOV_SECURITY_PATH . 'includes/class-search-bots-manager.php';

// ---------------------------------------------------------
// 1. SAVE SETTINGS HANDLER (Bulk Update)
// ---------------------------------------------------------
if (isset($_POST['save_bot_settings']) && check_admin_referer('arcanov_save_bots_settings')) {
    
    // Get all current bots to compare states
    $all_existing_bots = Arcanov_Security_Search_Bots_Manager::get_all_bots();
    $updated_count = 0;
    $changes_details = []; // Array to store detailed changes for the logger
    
    // Get enabled bots from POST (format: [id => "1", id => "1"])
    $enabled_bots_from_post = isset($_POST['enabled_bots']) ? $_POST['enabled_bots'] : [];
    
    foreach ($all_existing_bots as $bot) {
        // Determine intended state: key exists in POST = enabled, missing = disabled
        $should_be_enabled = array_key_exists($bot->id, $enabled_bots_from_post);
        $is_currently_enabled = (bool)$bot->is_enabled;
        
        // Only update if state actually changed
        if ($is_currently_enabled !== $should_be_enabled) {
            // Call toggle_bot with $log_action = false to prevent spamming individual logs
            // We will send one summary log at the end
            Arcanov_Security_Search_Bots_Manager::toggle_bot($bot->id, $should_be_enabled ? 1 : 0, false);
            
            $updated_count++;
            
            // Record change for the summary log
            $changes_details[] = sprintf(
                '%s: %s', 
                $bot->bot_name, 
                $should_be_enabled ? 'Enabled' : 'Disabled'
            );
        }
    }
    
    // --- LOGGING (Consistent with settings.php) ---
    if ($updated_count > 0 && class_exists('Arcanov_Security_Logger')) {
        Arcanov_Security_Logger::log(
            'admin_search_bots_update', // Action ID
            'Updated Search Bots configuration', // Message
            'info', // Level
            [
                'admin_user_id' => get_current_user_id(),
                'admin_username' => wp_get_current_user()->user_login,
                'count' => $updated_count,
                'changes' => $changes_details // Pass array of strings
            ]
        );
    }
    
    echo '<div class="notice notice-success is-dismissible"><p>Settings saved successfully. Updated ' . $updated_count . ' bots.</p></div>';
}

// ---------------------------------------------------------
// 2. ADD CUSTOM BOT HANDLER
// ---------------------------------------------------------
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

// ---------------------------------------------------------
// 3. DELETE BOT HANDLER
// ---------------------------------------------------------
if (isset($_POST['delete_bot']) && check_admin_referer('arcanov_save_bots_settings')) {
    $bot_id = absint($_POST['delete_bot']); // The value of the button is the ID
    
    $result = Arcanov_Security_Search_Bots_Manager::delete_bot($bot_id);
    
    if (!is_wp_error($result)) {
        echo '<div class="notice notice-success is-dismissible"><p>Custom bot deleted successfully.</p></div>';
    } else {
        echo '<div class="notice notice-error is-dismissible"><p>Failed to delete bot: ' . $result->get_error_message() . '</p></div>';
    }
}

// Get all bots (fresh data after updates)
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
                        </td>
                    </tr>
                </table>
                
                <p class="submit">
                    <button type="submit" name="add_custom_bot" class="button button-secondary">
                        Add Custom Bot
                    </button>
                </p>
            </form>
        </div>
    </div>
    
    <form method="post" action="">
        <?php wp_nonce_field('arcanov_save_bots_settings'); ?>
        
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
                                        <label class="toggle-switch">
                                            <input type="checkbox" 
                                                   name="enabled_bots[<?php echo esc_attr($bot->id); ?>]" 
                                                   value="1" 
                                                   <?php checked($bot->is_enabled); ?>>
                                            <span class="toggle-slider"></span>
                                        </label>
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
                                            <button type="submit" 
                                                    name="delete_bot" 
                                                    value="<?php echo esc_attr($bot->id); ?>"
                                                    class="button button-link delete-bot-btn"
                                                    onclick="return confirm('Are you sure you want to delete this custom bot?');">
                                                <span class="dashicons dashicons-trash" style="color: #d63638;"></span>
                                            </button>
                                        <?php else : ?>
                                            <span class="dashicons dashicons-lock" style="color: #aaa;"></span>
                                        <?php endif; ?>
                                    </td>
                                </tr>
                            <?php endforeach; ?>
                        <?php endif; ?>
                    </tbody>
                </table>
            </div>
        </div>
        
        <p class="submit">
            <button type="submit" name="save_bot_settings" class="button button-primary button-large">
                Save Bot Settings
            </button>
        </p>
        
    </form>
    
</div>

<style>
/* Bot Types */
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

/* Toggle Switch Styles (Consistent with settings.php) */
.toggle-switch {
    position: relative;
    display: inline-block;
    width: 50px;
    height: 24px;
    vertical-align: middle;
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
    background-color: #46b450; /* Green matching settings */
}

input:checked + .toggle-slider:before {
    transform: translateX(26px);
}

/* Actions Styles */
.button-link.delete-bot-btn {
    margin: 0;
    padding: 0;
    vertical-align: middle;
}
.button-link.delete-bot-btn:hover span {
    color: #b32d2e !important;
}
</style>