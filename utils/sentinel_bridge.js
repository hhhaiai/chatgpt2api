/**
 * Sentinel SDK Bridge - Node.js script that loads the official Sentinel SDK
 * and provides token generation functions. Called from Python via subprocess.
 *
 * Usage: node sentinel_bridge.js <flow> <device_id> <user_agent> <sec_ch_ua>
 * Reads JSON from stdin: {"p": "<requirements_token>", "id": "<device_id>", "flow": "<flow>"}
 * Outputs JSON to stdout: {"sentinel_token": "...", "so_token": "...", "token": "..."}
 */

const https = require('https');
const crypto = require('crypto');

// ── Browser API Mocks ──────────────────────────────────────────────
global.window = global;
global.self = global;
global.screen = {
    width: 1920,
    height: 1080,
    availWidth: 1920,
    availHeight: 1080,
    colorDepth: 30,
    pixelDepth: 30,
};
global.navigator = {
    userAgent: process.argv[4] || 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36',
    language: 'en-US',
    languages: ['en-US', 'en'],
    hardwareConcurrency: 8,
    platform: 'Win32',
    vendor: 'Google Inc.',
    webdriver: false,
    deviceMemory: 8,
    maxTouchPoints: 0,
    cookieEnabled: true,
    doNotTrack: '1',
    plugins: { length: 5, 0: { name: 'Chrome PDF Plugin' }, 1: { name: 'Chrome PDF Viewer' }, 2: { name: 'Native Client' } },
    mimeTypes: { length: 4 },
};
global.document = {
    title: 'OpenAI Registration',
    referrer: 'https://auth.openai.com/',
    documentElement: {
        getAttribute: () => null,
        lang: 'en',
    },
    getElementsByTagName: () => [],
    createElement: (tag) => {
        if (tag === 'iframe') {
            return {
                style: { display: 'none' },
                setAttribute: () => {},
                contentWindow: null,
                src: '',
                addEventListener: () => {},
            };
        }
        return { style: {}, setAttribute: () => {}, appendChild: () => {} };
    },
    head: { appendChild: () => {} },
    body: { appendChild: () => {} },
    querySelectorAll: () => [],
    scripts: [],
    location: { href: 'https://auth.openai.com/create-account/about-you', pathname: '/create-account/about-you', search: '' },
    cookie: '',
};
global.performance = {
    now: () => Date.now(),
    memory: { jsHeapSizeLimit: 4294705152, totalJSHeapSize: 20000000, usedJSHeapSize: 15000000 },
    timeOrigin: Date.now() - 1000,
};
global.crypto = crypto.webcrypto;
global.fetch = (url, options = {}) => {
    return new Promise((resolve, reject) => {
        const urlObj = new URL(url);
        const reqOptions = {
            hostname: urlObj.hostname,
            port: urlObj.port || 443,
            path: urlObj.pathname + urlObj.search,
            method: options.method || 'GET',
            headers: {
                'User-Agent': global.navigator.userAgent,
                'Content-Type': 'text/plain;charset=UTF-8',
                'Referer': 'https://sentinel.openai.com/backend-api/sentinel/frame.html',
                'Origin': 'https://sentinel.openai.com',
                'Accept': 'application/json',
                ...(options.headers || {}),
            },
            rejectUnauthorized: false,
        };
        const req = https.request(reqOptions, (res) => {
            let body = '';
            res.on('data', (chunk) => body += chunk);
            res.on('end', () => {
                resolve({
                    json: () => Promise.resolve(JSON.parse(body)),
                    text: () => Promise.resolve(body),
                    status: res.statusCode,
                    ok: res.statusCode >= 200 && res.statusCode < 300,
                });
            });
        });
        req.on('error', reject);
        if (options.body) req.write(options.body);
        req.end();
    });
};
global.setTimeout = setTimeout;
global.clearTimeout = clearTimeout;
global.setInterval = setInterval;
global.clearInterval = clearInterval;
global.btoa = (str) => Buffer.from(str, 'binary').toString('base64');
global.atob = (str) => Buffer.from(str, 'base64').toString('binary');
global.TextEncoder = TextEncoder;
global.TextDecoder = TextDecoder;
global.URLSearchParams = URLSearchParams;
global.URL = URL;
global.Math = Math;
global.Date = Date;
global.JSON = JSON;
global.Array = Array;
global.Object = Object;
global.String = String;
global.Number = Number;
global.Boolean = Boolean;
global.Promise = Promise;
global.Error = Error;
global.TypeError = TypeError;
global.RegExp = RegExp;
global.parseInt = parseInt;
global.parseFloat = parseFloat;
global.encodeURIComponent = encodeURIComponent;
global.decodeURIComponent = decodeURIComponent;
global.unescape = unescape;
global.console = console;

// Mock requestIdleCallback
global.requestIdleCallback = (cb) => setTimeout(() => cb({ timeRemaining: () => 1, didTimeout: false }), 0);

// ── Load Sentinel SDK ──────────────────────────────────────────────
const SENTINEL_SDK_URL = 'https://sentinel.openai.com/sentinel/20260124ceb8/sdk.js';

function fetchSdk() {
    return new Promise((resolve, reject) => {
        const url = new URL(SENTINEL_SDK_URL);
        https.get({
            hostname: url.hostname,
            path: url.pathname,
            headers: { 'User-Agent': global.navigator.userAgent },
            rejectUnauthorized: false,
        }, (res) => {
            let code = '';
            res.on('data', (chunk) => code += chunk);
            res.on('end', () => resolve(code));
        }).on('error', reject);
    });
}

// ── Main ───────────────────────────────────────────────────────────
async function main() {
    try {
        // Fetch and evaluate the SDK
        const sdkCode = await fetchSdk();
        eval(sdkCode);

        // The SDK now has SentinelSDK available globally.
        // We need to access the internal functions to generate tokens.
        // The SDK works via iframe postMessage, which we can't use directly.
        // Instead, we make direct HTTP calls and process the response.

        const flow = process.argv[2] || 'oauth_create_account';
        const deviceId = process.argv[3] || 'test-device-id';
        const userAgent = process.argv[4] || global.navigator.userAgent;
        const secChUa = process.argv[5] || '"Google Chrome";v="145", "Not?A_Brand";v="8", "Chromium";v="145"';

        // For now, we just output what we can access
        // The full integration requires hooking into the SDK's internal iframe message passing
        const result = {
            status: 'sdk_loaded',
            sdk_type: typeof SentinelSDK,
            message: 'SDK loaded successfully. Bridge needs further integration.',
        };

        process.stdout.write(JSON.stringify(result));
    } catch (err) {
        process.stderr.write('Bridge error: ' + err.message + '\n' + err.stack + '\n');
        process.stdout.write(JSON.stringify({ error: err.message }));
    }
}

main().catch(err => {
    process.stderr.write('Fatal: ' + err.message + '\n');
    process.stdout.write(JSON.stringify({ error: err.message }));
});
