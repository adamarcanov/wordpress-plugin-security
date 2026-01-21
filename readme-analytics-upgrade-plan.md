# 📊 Arcanov Security - Plan Rozszerzenia o Analytics

## 🎯 Obecny Stan (Lightweight Request Counting)

### Co mamy obecnie:
- ✅ **CHANNEL 6**: Liczenie wszystkich GET requestów (bez logowania)
- ✅ **Fingerprinting**: Podstawowe tworzenie fingerprintów dla curl/botów
- ✅ **Request Counter**: Aktualizacja `request_count` i `last_seen`
- ✅ **Client Management**: Wyświetlanie curl/wget w panelu administratora

### Co jest pomijane:
- ❌ Szczegółowe logowanie GET requestów (oszczędność przestrzeni)
- ❌ Analityka stron i zachowań użytkowników
- ❌ Tracking referrerów, UTM, sesji

---

## 🚀 Plan Rozszerzenia - Analytics Module

### 1. **Settings Toggle (admin/views/settings.php)**

```php
// Nowa sekcja w settings
<tr>
    <th scope="row">
        <label for="analytics_enabled">Advanced Analytics</label>
    </th>
    <td>
        <input type="checkbox" name="analytics_enabled" id="analytics_enabled" 
               <?php checked(get_option('arcanov_security_analytics_enabled', false)); ?>>
        <label for="analytics_enabled">
            Enable detailed page view tracking, referrer analysis, and user behavior analytics
        </label>
        <p class="description">
            <strong>Note:</strong> This will significantly increase database usage. 
            Recommended only for detailed analysis needs.
        </p>
    </td>
</tr>
```

### 2. **Database Migration (includes/class-database-manager.php)**

```php
// Nowa tabela analytics
public static function create_analytics_table() {
    global $wpdb;
    
    $table_analytics = $wpdb->prefix . 'arcanov_security_analytics';
    $sql_analytics = "CREATE TABLE {$table_analytics} (
        id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
        client_id VARCHAR(64) NOT NULL,
        fingerprint_hash VARCHAR(64),
        session_id VARCHAR(64),
        
        -- Page Info
        page_url VARCHAR(1000) NOT NULL,
        page_title VARCHAR(500),
        page_type ENUM('homepage', 'post', 'page', 'category', 'search', 'other') DEFAULT 'other',
        
        -- Traffic Source
        referrer VARCHAR(1000),
        referrer_domain VARCHAR(255),
        utm_source VARCHAR(100),
        utm_medium VARCHAR(100), 
        utm_campaign VARCHAR(100),
        utm_term VARCHAR(100),
        utm_content VARCHAR(100),
        
        -- User Info
        user_agent VARCHAR(1000),
        device_type ENUM('desktop', 'mobile', 'tablet', 'bot') DEFAULT 'desktop',
        browser VARCHAR(100),
        os VARCHAR(100),
        screen_resolution VARCHAR(20),
        
        -- Geographic
        country_code CHAR(2),
        city VARCHAR(100),
        timezone VARCHAR(50),
        
        -- Behavior  
        time_on_page INT UNSIGNED DEFAULT 0,
        scroll_depth TINYINT UNSIGNED DEFAULT 0,
        clicks_count TINYINT UNSIGNED DEFAULT 0,
        
        -- Timestamps
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        
        PRIMARY KEY (id),
        INDEX idx_client (client_id),
        INDEX idx_page (page_url(255)),
        INDEX idx_referrer (referrer_domain),
        INDEX idx_date (created_at),
        INDEX idx_session (session_id),
        INDEX idx_utm_source (utm_source)
    ) {$charset_collate};";
    
    dbDelta($sql_analytics);
}
```

### 3. **Analytics Logger (includes/analytics/class-analytics-logger.php)**

```php
class Arcanov_Security_Analytics_Logger {
    
    public static function log_page_view($client_id, $page_data) {
        if (!get_option('arcanov_security_analytics_enabled', false)) {
            return; // Analytics disabled
        }
        
        global $wpdb;
        
        $analytics_data = [
            'client_id' => $client_id,
            'fingerprint_hash' => self::get_fingerprint_hash($client_id),
            'session_id' => self::get_or_create_session_id($client_id),
            
            // Page Info
            'page_url' => $page_data['url'],
            'page_title' => $page_data['title'] ?? '',
            'page_type' => self::detect_page_type($page_data['url']),
            
            // Traffic Source
            'referrer' => $_SERVER['HTTP_REFERER'] ?? '',
            'referrer_domain' => self::extract_domain($_SERVER['HTTP_REFERER'] ?? ''),
            'utm_source' => $_GET['utm_source'] ?? '',
            'utm_medium' => $_GET['utm_medium'] ?? '',
            'utm_campaign' => $_GET['utm_campaign'] ?? '',
            'utm_term' => $_GET['utm_term'] ?? '',
            'utm_content' => $_GET['utm_content'] ?? '',
            
            // User Info
            'user_agent' => $_SERVER['HTTP_USER_AGENT'] ?? '',
            'device_type' => self::detect_device_type($_SERVER['HTTP_USER_AGENT'] ?? ''),
            'browser' => self::detect_browser($_SERVER['HTTP_USER_AGENT'] ?? ''),
            'os' => self::detect_os($_SERVER['HTTP_USER_AGENT'] ?? ''),
            
            // Geographic (optional - requires GeoIP)
            'country_code' => self::get_country_code($_SERVER['REMOTE_ADDR']),
            'timezone' => self::detect_timezone(),
        ];
        
        $wpdb->insert(
            $wpdb->prefix . 'arcanov_security_analytics',
            $analytics_data
        );
    }
    
    private static function detect_page_type($url) {
        if ($url === '/' || $url === '') return 'homepage';
        if (strpos($url, '/category/') !== false) return 'category';
        if (strpos($url, '/?s=') !== false) return 'search';
        if (is_single()) return 'post';
        if (is_page()) return 'page';
        return 'other';
    }
    
    private static function detect_device_type($user_agent) {
        if (stripos($user_agent, 'mobile') !== false) return 'mobile';
        if (stripos($user_agent, 'tablet') !== false) return 'tablet';
        if (stripos($user_agent, 'bot') !== false) return 'bot';
        return 'desktop';
    }
}
```

### 4. **Integracja z CHANNEL 6**

```php
// W class-unified-protector.php - update metody count_all_requests
public static function count_all_requests() {
    // ... existing basic counting code ...
    
    // 🎯 ANALYTICS EXTENSION POINT
    $enable_analytics = get_option('arcanov_security_analytics_enabled', false);
    if ($enable_analytics) {
        require_once ARCANOV_SECURITY_PATH . 'includes/analytics/class-analytics-logger.php';
        
        $page_data = [
            'url' => $_SERVER['REQUEST_URI'] ?? '/',
            'title' => self::get_page_title(),
            'query_string' => $_SERVER['QUERY_STRING'] ?? ''
        ];
        
        Arcanov_Security_Analytics_Logger::log_page_view($client_id, $page_data);
    }
}

private static function get_page_title() {
    global $wp_query;
    if (is_home() || is_front_page()) return get_bloginfo('name');
    if (is_single() || is_page()) return get_the_title();
    if (is_category()) return 'Category: ' . single_cat_title('', false);
    if (is_search()) return 'Search: ' . get_search_query();
    return 'Unknown';
}
```

### 5. **JavaScript Enhancement (assets/js/analytics-tracker.js)**

```javascript
// Opcjonalny JS tracker dla behavioral analytics
class ArcanovAnalytics {
    constructor() {
        this.startTime = Date.now();
        this.scrollDepth = 0;
        this.clicks = 0;
        
        this.setupTracking();
    }
    
    setupTracking() {
        // Scroll depth tracking
        window.addEventListener('scroll', this.trackScroll.bind(this));
        
        // Click tracking
        document.addEventListener('click', this.trackClick.bind(this));
        
        // Page unload - send time on page
        window.addEventListener('beforeunload', this.sendTimeOnPage.bind(this));
    }
    
    trackScroll() {
        const scrolled = Math.round((window.scrollY / (document.body.scrollHeight - window.innerHeight)) * 100);
        this.scrollDepth = Math.max(this.scrollDepth, scrolled);
    }
    
    trackClick() {
        this.clicks++;
    }
    
    sendTimeOnPage() {
        const timeOnPage = Math.round((Date.now() - this.startTime) / 1000);
        
        // Send via beacon API (non-blocking)
        navigator.sendBeacon('/wp-json/arcanov-security/v1/analytics/behavior', JSON.stringify({
            client_id: window.arcanovClientId,
            time_on_page: timeOnPage,
            scroll_depth: this.scrollDepth,
            clicks_count: this.clicks
        }));
    }
}

// Initialize if analytics enabled
if (window.arcanovAnalyticsEnabled) {
    new ArcanovAnalytics();
}
```

### 6. **Analytics Dashboard (admin/views/analytics.php)**

```php
// Nowy panel admin dla analytics
class Arcanov_Security_Analytics_Dashboard {
    
    public static function render_dashboard() {
        $stats = self::get_analytics_stats();
        ?>
        
        <div class="wrap arcanov-analytics-admin">
            <h1>📊 Analytics Dashboard</h1>
            
            <!-- Overview Stats -->
            <div class="analytics-stats-grid">
                <div class="stat-card">
                    <h3><?php echo number_format($stats['total_pageviews']); ?></h3>
                    <p>Total Page Views</p>
                </div>
                <div class="stat-card">
                    <h3><?php echo number_format($stats['unique_visitors']); ?></h3>
                    <p>Unique Visitors</p>
                </div>
                <div class="stat-card">
                    <h3><?php echo $stats['avg_time_on_page']; ?>s</h3>
                    <p>Avg. Time on Page</p>
                </div>
            </div>
            
            <!-- Top Pages -->
            <div class="analytics-panel">
                <h2>📄 Top Pages</h2>
                <?php foreach ($stats['top_pages'] as $page): ?>
                    <div class="page-row">
                        <span class="page-url"><?php echo esc_html($page->page_url); ?></span>
                        <span class="page-views"><?php echo number_format($page->views); ?> views</span>
                    </div>
                <?php endforeach; ?>
            </div>
            
            <!-- Traffic Sources -->
            <div class="analytics-panel">
                <h2>🔗 Traffic Sources</h2>
                <?php foreach ($stats['referrers'] as $referrer): ?>
                    <div class="referrer-row">
                        <span class="referrer-domain"><?php echo esc_html($referrer->domain); ?></span>
                        <span class="referrer-count"><?php echo number_format($referrer->count); ?> visits</span>
                    </div>
                <?php endforeach; ?>
            </div>
        </div>
        
        <?php
    }
    
    private static function get_analytics_stats() {
        global $wpdb;
        
        return [
            'total_pageviews' => $wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->prefix}arcanov_security_analytics WHERE created_at > DATE_SUB(NOW(), INTERVAL 30 DAY)"),
            'unique_visitors' => $wpdb->get_var("SELECT COUNT(DISTINCT client_id) FROM {$wpdb->prefix}arcanov_security_analytics WHERE created_at > DATE_SUB(NOW(), INTERVAL 30 DAY)"),
            'avg_time_on_page' => $wpdb->get_var("SELECT AVG(time_on_page) FROM {$wpdb->prefix}arcanov_security_analytics WHERE time_on_page > 0"),
            'top_pages' => $wpdb->get_results("SELECT page_url, COUNT(*) as views FROM {$wpdb->prefix}arcanov_security_analytics WHERE created_at > DATE_SUB(NOW(), INTERVAL 7 DAY) GROUP BY page_url ORDER BY views DESC LIMIT 10"),
            'referrers' => $wpdb->get_results("SELECT referrer_domain as domain, COUNT(*) as count FROM {$wpdb->prefix}arcanov_security_analytics WHERE referrer_domain != '' AND created_at > DATE_SUB(NOW(), INTERVAL 7 DAY) GROUP BY referrer_domain ORDER BY count DESC LIMIT 10")
        ];
    }
}
```

### 7. **API Endpoints (includes/api/class-analytics-api.php)**

```php
// REST API endpoints for analytics
class Arcanov_Security_Analytics_API {
    
    public static function register_routes() {
        register_rest_route('arcanov-security/v1', '/analytics/behavior', [
            'methods' => 'POST',
            'callback' => [__CLASS__, 'update_behavior_data'],
            'permission_callback' => '__return_true'
        ]);
        
        register_rest_route('arcanov-security/v1', '/analytics/stats', [
            'methods' => 'GET',
            'callback' => [__CLASS__, 'get_analytics_stats'],
            'permission_callback' => 'current_user_can_manage_options'
        ]);
    }
    
    public static function update_behavior_data($request) {
        if (!get_option('arcanov_security_analytics_enabled', false)) {
            return new WP_Error('analytics_disabled', 'Analytics not enabled');
        }
        
        global $wpdb;
        
        $client_id = $request->get_param('client_id');
        $time_on_page = absint($request->get_param('time_on_page'));
        $scroll_depth = absint($request->get_param('scroll_depth'));
        $clicks_count = absint($request->get_param('clicks_count'));
        
        // Update latest page view record
        $wpdb->update(
            $wpdb->prefix . 'arcanov_security_analytics',
            [
                'time_on_page' => $time_on_page,
                'scroll_depth' => min($scroll_depth, 100),
                'clicks_count' => $clicks_count
            ],
            [
                'client_id' => $client_id,
                'created_at' => // Get latest record for this client
            ]
        );
        
        return new WP_REST_Response(['status' => 'updated'], 200);
    }
}
```

---

## 🔧 Implementacja Krok po Kroku

### Faza 1: Basic Analytics (1-2 dni)
1. ✅ Dodać checkbox w Settings
2. ✅ Utworzyć tabelę `arcanov_security_analytics`
3. ✅ Zmodyfikować `count_all_requests()` z furką analytics
4. ✅ Podstawowe logowanie page views

### Faza 2: Enhanced Tracking (2-3 dni)  
1. ✅ JavaScript behavioral tracker
2. ✅ UTM parameters tracking
3. ✅ Device/browser detection
4. ✅ Session management

### Faza 3: Dashboard & Reporting (3-4 dni)
1. ✅ Analytics admin panel
2. ✅ Charts i wizualizacje
3. ✅ Export do CSV/JSON
4. ✅ Real-time stats API

### Faza 4: Advanced Features (opcjonalnie)
1. ✅ Geographic tracking (GeoIP)
2. ✅ Conversion tracking
3. ✅ A/B testing support
4. ✅ Custom events tracking

---

## ⚡ Korzyści Architektury

### 1. **Zero Breaking Changes**
- Obecny system działa bez zmian
- Analytics to opcjonalne rozszerzenie
- Można włączyć/wyłączyć w każdej chwili

### 2. **Performance Optimized**
- Analytics tylko gdy włączone
- Lightweight podstawowy system
- Async JavaScript tracking

### 3. **Privacy Compliant**
- Bez personal data (IP anonymized)
- Configurable data retention
- GDPR-ready design

### 4. **Scalable Architecture**
- Dedykowana tabela analytics
- Indexed dla performance
- Easy data export/migration

---

## 🎯 Przykładowe Use Cases

### Marketing Analytics:
- **UTM Campaign Tracking**: Które kampanie generują najwięcej ruchu
- **Referrer Analysis**: Top źródła ruchu, social media performance
- **Content Performance**: Najpopularniejsze strony/posty

### Security Analytics:
- **Bot Detection**: Rozróżnienie human vs bot traffic
- **Geographic Patterns**: Nietypowe locations dla ataków
- **Behavioral Anomalies**: Podejrzane wzorce nawigacji

### Business Intelligence:
- **User Journey Mapping**: Jak użytkownicy poruszają się po stronie
- **Time on Site**: Engagement metrics per page
- **Device Analytics**: Desktop vs mobile usage patterns

---

## 🚧 Uwagi Techniczne

### Database Impact:
- **Current**: ~50-100 MB/miesiąc (tylko fingerprints)
- **With Analytics**: ~200-500 MB/miesiąc (detailed tracking)
- **Mitigation**: Configurable retention, data archiving

### Performance Impact:
- **Minimal**: Single INSERT per page view
- **JavaScript**: Async tracking, non-blocking
- **Optimization**: Batch processing, caching

### Privacy Considerations:
- **IP Anonymization**: Hash IP addresses
- **No PII**: Tylko technical metadata
- **User Control**: Easy opt-out mechanism