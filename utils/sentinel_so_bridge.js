/**
 * sentinel_so_bridge.js - SO Token Generator via Sentinel SDK
 *
 * Patches the Sentinel SDK to work in Node.js by intercepting iframe
 * postMessage communication and making direct HTTP requests instead.
 *
 * Usage: echo '{"dx":"<base64>","flow":"oauth_create_account"}' | node sentinel_so_bridge.js
 * Output: {"so_token":"...","sentinel_token":"...","error":null}
 */
const https = require('https');
const crypto = require('crypto');

// ── Config ──────────────────────────────────────────────────────────
const BROWSER_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36';
const SENTINEL_REQ_URL = 'https://sentinel.openai.com/backend-api/sentinel/req';
const SDK_URL = 'https://sentinel.openai.com/sentinel/20260124ceb8/sdk.js';

// ── Set up global browser mocks BEFORE loading SDK ──────────────────
globalThis.window = globalThis;
globalThis.self = globalThis;
globalThis.top = globalThis;
globalThis.parent = globalThis;

globalThis.screen = { width: 1920, height: 1080, availWidth: 1920, availHeight: 1080, colorDepth: 30, pixelDepth: 30 };
globalThis.navigator = { userAgent: BROWSER_UA, language: 'en-US', languages: ['en-US'], hardwareConcurrency: 8, platform: 'Win32', vendor: 'Google Inc.', webdriver: false, maxTouchPoints: 0, cookieEnabled: true };

globalThis.document = {
    documentElement: { getAttribute: () => null, lang: 'en', tagName: 'HTML' },
    getElementsByTagName: () => [],
    createElement: (tag) => {
        const el = { tagName: (tag||'').toUpperCase(), style: { display: '' }, setAttribute: () => {}, getAttribute: () => null, appendChild: () => {}, addEventListener: () => {}, removeEventListener: () => {} };
        if (tag === 'iframe') {
            el.contentWindow = { postMessage: () => {} };
            el.src = '';
        }
        return el;
    },
    head: { appendChild: () => {} },
    body: { appendChild: () => {} },
    querySelectorAll: () => [],
    scripts: [],
    location: { href: 'https://auth.openai.com/', pathname: '/', search: '', hostname: 'auth.openai.com', origin: 'https://auth.openai.com' },
    cookie: '',
};

globalThis.performance = { now: () => Date.now() - _st, memory: { jsHeapSizeLimit: 4294705152 }, timeOrigin: Date.now() - 1000 };
const _st = Date.now();

globalThis.crypto = crypto.webcrypto;
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');
globalThis.TextEncoder = TextEncoder;
globalThis.TextDecoder = TextDecoder;
globalThis.fetch = (url, opts = {}) => new Promise((resolve, reject) => {
    const u = new URL(url);
    https.request({
        hostname: u.hostname, path: u.pathname + u.search, method: opts.method || 'GET',
        headers: { 'User-Agent': BROWSER_UA, 'Content-Type': 'text/plain;charset=UTF-8', ...(opts.headers||{}) },
        rejectUnauthorized: false,
    }, res => {
        let b = ''; res.on('data', c => b += c); res.on('end', () => resolve({ json: () => Promise.resolve(JSON.parse(b)), text: () => Promise.resolve(b), status: res.statusCode, headers: { get: n => res.headers[n.toLowerCase()] } }));
    }).on('error', reject).end(opts.body || '');
});
globalThis.setTimeout = setTimeout;
globalThis.clearTimeout = clearTimeout;
globalThis.requestIdleCallback = (cb) => setTimeout(() => cb({ timeRemaining: () => 1, didTimeout: false }), 0);
globalThis.URLSearchParams = URLSearchParams;
globalThis.URL = URL;
['Math','Date','JSON','Array','Object','String','Number','Boolean','Promise','Error','TypeError','RegExp','parseInt','parseFloat','encodeURIComponent','decodeURIComponent','unescape','console'].forEach(n => { if (!globalThis[n]) globalThis[n] = global[n]; });
globalThis.window.constructor = { name: 'Window' };
globalThis.document.constructor = { name: 'HTMLDocument' };

// ── Main ────────────────────────────────────────────────────────────
async function main() {
    let input = '';
    for await (const chunk of process.stdin) input += chunk;
    try { input = JSON.parse(input); } catch (e) {
        process.stdout.write(JSON.stringify({ error: 'Invalid JSON' })); return;
    }

    const flow = input.flow || 'oauth_create_account';
    const deviceId = input.device_id || 'bridge-device';

    // Fetch SDK
    console.error('[bridge] Fetching SDK...');
    const sdkCode = await new Promise((resolve, reject) => {
        https.get({ hostname: 'sentinel.openai.com', path: '/sentinel/20260124ceb8/sdk.js', headers: { 'User-Agent': BROWSER_UA }, rejectUnauthorized: false }, res => {
            let b = ''; res.on('data', c => b += c); res.on('end', () => resolve(b));
        }).on('error', reject);
    });

    // EVALUATE SDK with patching for iframe communication
    // We need to intercept the iframe postMessage flow.
    // The SDK calls document.createElement('iframe') then posts messages to it.
    // We'll hook this by wrapping the createElement return value.

    const origCreateElement = globalThis.document.createElement.bind(globalThis.document);
    let iframeMessageHandler = null;

    globalThis.document.createElement = (tag) => {
        const el = origCreateElement(tag);
        if (tag === 'iframe') {
            // When SDK posts a message to the iframe, intercept and make HTTP call
            el.contentWindow = {
                postMessage: (data, origin) => {
                    console.error('[bridge] Intercepted iframe postMessage');
                    // data = { type: "req"|"token", flow: "...", requestId: "...", p: "..." }
                    const msgType = data.type || 'req';
                    const msgFlow = data.flow || flow;
                    const p = data.p || '';

                    // Make direct HTTP request to sentinel
                    const body = JSON.stringify({ p: p, id: deviceId, flow: msgFlow });

                    https.request({
                        hostname: 'sentinel.openai.com',
                        path: '/backend-api/sentinel/req',
                        method: 'POST',
                        headers: {
                            'User-Agent': BROWSER_UA,
                            'Content-Type': 'text/plain;charset=UTF-8',
                            'Referer': 'https://sentinel.openai.com/backend-api/sentinel/frame.html',
                            'Origin': 'https://sentinel.openai.com',
                        },
                        rejectUnauthorized: false,
                    }, res => {
                        let b = '';
                        res.on('data', c => b += c);
                        res.on('end', () => {
                            let result;
                            try { result = JSON.parse(b); } catch (e) { result = { error: 'parse_error', raw: b.substring(0, 200) }; }

                            // Simulate iframe posting response back to parent
                            const responseMsg = { type: 'response', requestId: data.requestId, result: result };
                            if (iframeMessageHandler) {
                                iframeMessageHandler({ data: responseMsg, origin: 'https://sentinel.openai.com', source: el.contentWindow });
                            }
                        });
                    }).on('error', (err) => {
                        console.error('[bridge] HTTP error:', err.message);
                    }).end(body);
                },
            };
            el.src = 'https://sentinel.openai.com/backend-api/sentinel/frame.html';
        }
        return el;
    };

    // Also intercept addEventListener to capture 'message' handler
    const origAddEventListener = globalThis.addEventListener;
    globalThis.addEventListener = (type, handler) => {
        if (type === 'message') {
            iframeMessageHandler = handler;
            console.error('[bridge] Captured message handler');
        }
        if (origAddEventListener) origAddEventListener(type, handler);
    };

    // Also intercept window.postMessage
    globalThis.postMessage = (data, origin) => {
        console.error('[bridge] postMessage called');
        if (typeof data === 'object' && data.type) {
            // The SDK is trying to post a message to the iframe
            // This should already be handled by the iframe.contentWindow.postMessage mock
        }
    };

    // Now evaluate the SDK
    console.error('[bridge] Evaluating SDK...');
    try {
        eval(sdkCode);
        console.error('[bridge] SDK evaluated successfully');
    } catch (e) {
        console.error('[bridge] SDK eval error:', e.message.substring(0, 200));
    }

    // Check if SentinelSDK is available
    console.error('[bridge] SentinelSDK:', typeof globalThis.SentinelSDK);

    // The SDK should now be initialized. The global 'x' should be the _ class instance.
    // Let's try to find the internal functions.

    // Since we can't easily access the SDK internals from outside,
    // and the iframe patching might not work perfectly,
    // let's report the current state.

    // For now, use the fallback approach: btoa("0") with flow bypass
    const fallbackSo = Buffer.from('0').toString('base64');

    process.stdout.write(JSON.stringify({
        so_token: fallbackSo,
        sentinel_token: null,
        status: 'sdk_loaded_no_token',
        error: 'SDK loaded but internal token generation not yet wired. Using fallback SO token.',
    }));
}

main().catch(err => {
    process.stderr.write('[bridge] Fatal: ' + err.message + '\n' + err.stack + '\n');
    process.stdout.write(JSON.stringify({ error: err.message }));
});
