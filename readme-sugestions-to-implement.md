Oto propozycja pliku README.md, który profesjonalnie opisuje Twój plugin, uwzględnia obecną architekturę i sugeruje kluczowe kierunki rozwoju.

WP-Armor Security Plugin
Lekki, wielokanałowy firewall dla WordPressa, zaprojektowany do ochrony punktów wejścia aplikacji przed atakami typu brute-force, injection oraz nieautoryzowanym dostępem.

Architektura ochrony
Plugin opiera się na strategii "wczesnego blokowania" (Early Blocking), przechwytując zapytania na najwcześniejszych etapach cyklu życia WordPressa (priority 1).

Obecnie obsługiwane kanały:
REST API: Kompleksowa filtracja zapytań rest_pre_dispatch.

AJAX: Zabezpieczenie end-pointów admin-ajax.php (zarówno dla zalogowanych, jak i gości).

Direct Post: Monitorowanie surowych zapytań POST (ochrona przed atakami typu injection).

XML-RPC: Mechanizm wyłączania/ograniczania przestarzałego protokołu.

Admin Panel: Wzmocniona kontrola dostępu do kokpitu.

Global Request Tracking: Lekki monitoring ruchu dla celów analitycznych i statystycznych.

Sugestie rozwoju (TODO)
Aby przekształcić ten szkielet w pełnowartościowe narzędzie ochronne, sugeruję implementację poniższych modułów:

1. Moduł "Rate Limiting" (Blokowanie oparte na limitach)
Problem: Obecnie tylko zliczasz, ale nie reagujesz.

Sugestia: Dodaj bazę danych (transients lub tabele niestandardowe) do przechowywania liczby requestów z danego IP w oknie czasowym (np. 60 sekund). Po przekroczeniu progu – wp_die().

2. "Honey Pot" (Pułapki na boty)
Problem: Boty skanują formularze w poszukiwaniu luk.

Sugestia: Dodaj ukryte pole w formularzach (niewidoczne dla użytkownika, widoczne dla robota). Jeśli pole zostanie wypełnione – zbanuj IP automatycznie.

3. Ochrona przed Brute-Force (WP-Login)
Sugestia: Zintegruj authenticate hook, aby wykrywać błędne próby logowania. Dodaj "odłożenie w czasie" (delay) po 3 nieudanych próbach.

4. Inteligentny WAF (Logika "Drop & Log")
Sugestia: Zaimplementuj prosty skaner sygnatur (np. wykrywanie UNION SELECT, base64_decode, <script> w $_GET/$_POST).

Ważne: Dodaj możliwość "White-listowania" zaufanych IP, aby uniknąć zablokowania administratora przez pomyłkę.

5. Raportowanie i Logi
Sugestia: Stwórz prostą stronę w kokpicie, która wyświetla "ostatnie zablokowane próby". Dzięki temu będziesz wiedzieć, czy ktoś faktycznie próbuje atakować Twój serwis.

Jak używać
(Tutaj dodaj instrukcję instalacji: skopiuj do wp-content/plugins/ i aktywuj).

Uwagi techniczne
Wydajność: Pamiętaj, aby zapisy do bazy danych (np. logowanie prób ataku) wykonywać asynchronicznie lub używać WP Object Cache (Redis/Memcached), aby nie spowolnić strony.

Bezpieczeństwo: Nigdy nie blokuj całkowicie admin-ajax.php, jeśli używasz wtyczek typu WooCommerce, które polegają na tym mechanizmie. Zawsze stosuj listę dozwolonych akcji (whitelist).