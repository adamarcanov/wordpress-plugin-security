/**
 * Arcanov Security — Handshake Simulator
 *
 * Simulates a browser fingerprint and performs the secure-handshake.
 * Optionally runs a rate limit test by repeating the handshake N times.
 *
 * Usage:
 *   node simulate-handshake.js <url>              — single handshake
 *   node simulate-handshake.js <url> --rate-test  — rate limit test (default 20 requests)
 *   node simulate-handshake.js <url> --rate-test --count=50  — custom count
 *   node simulate-handshake.js <url> --rate-test --delay=200 — ms between requests
 */

const https = require('https');
const http  = require('http');
const url   = require('url');

// Parse args
const args      = process.argv.slice(2);
const TARGET    = args.find(a => !a.startsWith('--'));
const rateTest  = args.includes('--rate-test');
const countArg  = args.find(a => a.startsWith('--count='));
const delayArg  = args.find(a => a.startsWith('--delay='));
const COUNT     = countArg ? parseInt(countArg.split('=')[1]) : 20;
const DELAY_MS  = delayArg ? parseInt(delayArg.split('=')[1]) : 100;

if (!TARGET) {
    console.log('Usage:');
    console.log('  node simulate-handshake.js <url>');
    console.log('  node simulate-handshake.js <url> --rate-test');
    console.log('  node simulate-handshake.js <url> --rate-test --count=50 --delay=200');
    process.exit(1);
}

const parsed         = url.parse(TARGET);
const lib            = parsed.protocol === 'https:' ? https : http;
const hostname       = parsed.hostname;
const port           = parsed.port || (parsed.protocol === 'https:' ? 443 : 80);
const HANDSHAKE_PATH = '/wp-json/arcanov-security/v1/secure-handshake';

// Fingerprint payload
const fingerprint = {
    screen:              '1920x1080',
    availScreen:         '1920x1040',
    userAgent:           'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36',
    language:            'pl-PL',
    platform:            'Linux x86_64',
    hardwareConcurrency: 8,
    deviceMemory:        8,
    canvas:              'a3f2b1c4d5e6f7a8b9c0d1e2f3a4b5c6',
    webgl:               { vendor: 'Google Inc.', renderer: 'ANGLE (Intel, Mesa Intel UHD Graphics 620)' },
    audio:               '124.04347527516074',
    fonts:               'Arial,Courier New,Georgia,Times New Roman,Verdana',
    timezone:            'Europe/Warsaw',
    timezoneOffset:      -60,
    touchSupport:        false,
    maxTouchPoints:      0,
    cookieEnabled:       true,
    localStorage:        true,
    sessionStorage:      true,
    indexedDB:           true,
};

const behavioral = {
    fingerprint,
    hasMouse:     true,
    hasTouch:     false,
    hasKeyboard:  true,
    interactions: 5,
    timespan:     2400,
};

const PAYLOAD = JSON.stringify({ behavioral });

// Terminal colors
const c = {
    reset:  '\x1b[0m',
    dim:    '\x1b[2m',
    bold:   '\x1b[1m',
    green:  '\x1b[32m',
    yellow: '\x1b[33m',
    red:    '\x1b[31m',
    cyan:   '\x1b[36m',
};

function line(char, len) {
    return (char || '─').repeat(len || 55);
}

function statusColor(code) {
    if (code >= 200 && code < 300) return c.green;
    if (code === 429)               return c.yellow;
    if (code >= 400)                return c.red;
    return c.dim;
}

// Single HTTP request
function sendHandshake() {
    return new Promise((resolve) => {
        const options = {
            hostname,
            port,
            path: HANDSHAKE_PATH,
            method: 'POST',
            headers: {
                'Content-Type':    'application/json',
                'Content-Length':  Buffer.byteLength(PAYLOAD),
                'User-Agent':      fingerprint.userAgent,
                'Accept':          'application/json',
                'Accept-Language': 'pl-PL,pl;q=0.9,en;q=0.8',
                'Origin':          TARGET,
                'Referer':         TARGET + '/',
            },
        };

        const req = lib.request(options, (res) => {
            let body = '';
            res.on('data', chunk => body += chunk);
            res.on('end', () => {
                let data = null;
                try { data = JSON.parse(body); } catch (_) {}
                resolve({ status: res.statusCode, headers: res.headers, body, data });
            });
        });

        req.on('error', (e) => resolve({ status: 0, error: e.message }));
        req.write(PAYLOAD);
        req.end();
    });
}

function sleep(ms) {
    return new Promise(resolve => setTimeout(resolve, ms));
}

// Single handshake
async function runSingle() {
    console.log(`\n${c.bold}Arcanov Security — Handshake Simulator${c.reset}`);
    console.log(line());
    console.log(`Target:  ${c.cyan}${hostname}${HANDSHAKE_PATH}${c.reset}`);
    console.log(line());

    const r = await sendHandshake();

    if (r.error) {
        console.log(`${c.red}Connection error: ${r.error}${c.reset}`);
        return;
    }

    const col = statusColor(r.status);
    console.log(`\nStatus:   ${col}${r.status}${c.reset}`);

    // Interesting headers only
    const shown = ['content-type', 'server', 'x-powered-by', 'set-cookie'];
    for (const h of shown) {
        if (r.headers[h]) {
            console.log(`${h}: ${c.dim}${r.headers[h]}${c.reset}`);
        }
    }

    console.log(line());
    console.log('\nResponse body:');
    if (r.data) {
        console.log(c.dim + JSON.stringify(r.data, null, 2) + c.reset);
    } else {
        console.log(c.dim + r.body + c.reset);
    }
    console.log(line());

    if (r.data?.csrf_token) {
        console.log(`\n${c.green}✓ Handshake succeeded${c.reset}`);
        console.log(`  CSRF token:  ${c.dim}${r.data.csrf_token.substring(0, 16)}...${c.reset}`);
        console.log(`\n${c.dim}Client Management — expect:${c.reset}`);
        console.log(`  ${c.dim}· is_verified: 1${c.reset}`);
        console.log(`  ${c.dim}· User-Agent: Chrome/124 (Linux x86_64)${c.reset}`);
        console.log(`  ${c.dim}· session_id: empty (no arc_bid cookie sent)${c.reset}`);
        console.log(`  ${c.dim}· badges: verified only (no follow-up POST)${c.reset}`);
    } else {
        console.log(`\n${c.red}✗ Handshake failed${c.reset}`);
        if (r.data?.message) console.log(`  Reason: ${r.data.message}`);
        if (r.data?.code)    console.log(`  Code:   ${r.data.code}`);
    }
    console.log();
}

// Rate limit test
async function runRateTest() {
    console.log(`\n${c.bold}Arcanov Security — Rate Limit Test${c.reset}`);
    console.log(line());
    console.log(`Target:    ${c.cyan}${hostname}${HANDSHAKE_PATH}${c.reset}`);
    console.log(`Requests:  ${COUNT}   Delay: ${DELAY_MS}ms`);
    console.log(line());
    console.log(`${'#'.padEnd(5)} ${'Status'.padEnd(8)} ${'Message / token'.padEnd(36)} Notes`);
    console.log(line('-'));

    const stats = { ok: 0, rateLimit: 0, blocked: 0, error: 0 };
    let firstBlock = null;

    for (let i = 1; i <= COUNT; i++) {
        const r = await sendHandshake();

        if (r.error) {
            console.log(`${String(i).padEnd(5)} ${c.red}ERR${c.reset}      ${r.error}`);
            stats.error++;
            continue;
        }

        const col  = statusColor(r.status);
        const msg  = r.data?.message || r.data?.code || '';
        const csrf = r.data?.csrf_token ? `csrf=${r.data.csrf_token.substring(0, 8)}...` : '';
        const info = [msg, csrf].filter(Boolean).join('  ').substring(0, 36).padEnd(36);

        // Extra note when first block hits
        let note = '';
        if ((r.status === 429 || r.status >= 400) && !firstBlock) {
            firstBlock = i;
            note = `${c.yellow}← first block${c.reset}`;
        }

        console.log(`${String(i).padEnd(5)} ${col}${String(r.status).padEnd(8)}${c.reset} ${c.dim}${info}${c.reset} ${note}`);

        if (r.status === 200)      stats.ok++;
        else if (r.status === 429) stats.rateLimit++;
        else if (r.status >= 400)  stats.blocked++;
        else                       stats.error++;

        if (i < COUNT) await sleep(DELAY_MS);
    }

    console.log(line());
    console.log(`\n${c.bold}Summary${c.reset}`);
    console.log(`  ${c.green}200 OK:${c.reset}           ${stats.ok}`);
    console.log(`  ${c.yellow}429 Rate limited:${c.reset}  ${stats.rateLimit}`);
    console.log(`  ${c.red}4xx Blocked:${c.reset}       ${stats.blocked}`);
    if (stats.error) {
        console.log(`  ${c.dim}Errors:${c.reset}            ${stats.error}`);
    }
    if (firstBlock) {
        console.log(`\n  First block at request #${firstBlock} of ${COUNT}`);
    }
    console.log(`\n${c.dim}Check PHP error log and Client Management for the server-side view.${c.reset}\n`);
}

// Entry
if (rateTest) {
    runRateTest();
} else {
    runSingle();
}