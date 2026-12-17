// ==UserScript==
// @name         Zerodha Console Cookie Capture
// @namespace    https://github.com/bhargavakumark/auth-config
// @version      0.3.0
// @description  Captures the console.zerodha.com cookie set, including HttpOnly cookies, and posts the assembled Cookie header plus the public_token CSRF value to the local CLI over a loopback HTTP callback. Refuses to post an incomplete set. Triggered by ?capturePort=<port>; without it the script only logs.
// // @match        https://console.zerodha.com/*
// @grant        GM_cookie
// @grant        GM_xmlhttpRequest
// @grant        GM_setClipboard
// @connect      127.0.0.1
// ==/UserScript==

// Requires Tampermonkey cookie access granted for all cookies
// (Settings -> Config mode: Advanced -> Security -> "Allow scripts to access
// cookies" = All). GM_cookie silently returns a subset without it, which looks
// like a successful capture that is missing the HttpOnly cookies. If the
// setting is already All and HttpOnly cookies still do not appear, that is the
// Tampermonkey Stable bug 2727: install Tampermonkey Beta.

(function () {
    "use strict";

    var SCRIPT_TAG = "[Zerodha Console Cookie Capture]";
    var CONSOLE_URL = "https://console.zerodha.com/";
    var CONSOLE_HOST = "console.zerodha.com";
    var CAPTURE_PATH = "/capture";

    // Cookies the tradebook API needs. public_token is the CSRF value the CLI
    // sends as the csrf query parameter; session carries the authenticated
    // session and is HttpOnly, so it only shows up when GM_cookie can read
    // HttpOnly cookies at all.
    var REQUIRED_COOKIES = ["public_token", "session"];

    // ── Cookie reads ──────────────────────────────────────────────────────

    // Wrapper around GM_cookie.list that turns both the "API missing" and the
    // "list returned an error" cases into a rejected promise, so callers have
    // one failure path to handle.
    function listCookies(details) {
        return new Promise(function (resolve, reject) {
            if (typeof GM_cookie === "undefined" || GM_cookie === null ||
                typeof GM_cookie.list !== "function") {
                reject(new Error("GM_cookie is unavailable. Set Tampermonkey " +
                    "config mode to Advanced and allow cookie access."));
                return;
            }

            GM_cookie.list(details, function (cookies, error) {
                if (error) {
                    reject(new Error("GM_cookie.list(" + JSON.stringify(details) +
                        ") failed: " + String(error)));
                    return;
                }
                resolve(cookies || []);
            });
        });
    }

    // Union two cookie lists, dropping duplicates by name/domain/path.
    function mergeCookies(a, b) {
        var seen = {};
        var out = [];
        [a, b].forEach(function (list) {
            (list || []).forEach(function (c) {
                var key = c.name + "|" + (c.domain || "") + "|" + (c.path || "/");
                if (seen[key]) return;
                seen[key] = true;
                out.push(c);
            });
        });
        return out;
    }

    // True when a cookie domain (possibly ".zerodha.com") would be sent to host.
    function domainCovers(domain, host) {
        var d = (domain || "").replace(/^\./, "");
        if (!d) return false;
        return host === d || host.slice(-(d.length + 1)) === "." + d;
    }

    // Print a value without dumping the whole secret on every line. The full
    // header is logged once at the end.
    function mask(value) {
        if (!value) return "(empty)";
        if (value.length <= 10) return value;
        return value.substring(0, 6) + "..." + value.substring(value.length - 4);
    }

    // "N (X non-HttpOnly, Y HttpOnly)" - the HttpOnly count is what tells us
    // whether GM_cookie can see HttpOnly cookies at all.
    function describeCounts(cookies) {
        var httpOnly = cookies.filter(function (c) { return !!c.httpOnly; }).length;
        return cookies.length + " (" + (cookies.length - httpOnly) +
            " non-HttpOnly, " + httpOnly + " HttpOnly)";
    }

    function logCookie(cookie, index) {
        var value = cookie.value || "";
        console.log(SCRIPT_TAG, "#" + index, cookie.name,
            "domain=" + (cookie.domain || "(none)"),
            "path=" + (cookie.path || "/"),
            "httpOnly=" + !!cookie.httpOnly,
            "secure=" + !!cookie.secure,
            "len=" + value.length,
            "value=" + mask(value));
    }

    // Read the console cookie set. Both a domain query and a url query are
    // made and merged, so a quirk in either filter cannot silently drop
    // cookies. Falls back to the unfiltered list for diagnostics when both
    // come back empty.
    function readConsoleCookies() {
        return Promise.all([
            listCookies({ domain: CONSOLE_HOST }),
            listCookies({ url: CONSOLE_URL })
        ]).then(function (results) {
            console.log(SCRIPT_TAG, "[GM_cookie domain=" + CONSOLE_HOST + "]",
                describeCounts(results[0]));
            console.log(SCRIPT_TAG, "[GM_cookie url=" + CONSOLE_URL + "]",
                describeCounts(results[1]));

            var merged = mergeCookies(results[0], results[1]);
            console.log(SCRIPT_TAG, "merged unique cookies:", describeCounts(merged));

            if (merged.length > 0) {
                return merged;
            }

            console.log(SCRIPT_TAG, "no cookies matched either console query - " +
                "falling back to the unfiltered list for diagnostics");
            return listCookies({}).then(function (all) {
                console.log(SCRIPT_TAG, "[GM_cookie unfiltered] cookies:",
                    describeCounts(all));
                return all;
            });
        });
    }

    // ── Port detection ────────────────────────────────────────────────────

    function isValidPort(port) {
        return Number.isInteger(port) && port > 0 && port <= 65535;
    }

    // The CLI is the only thing that puts capturePort in the URL. Without it
    // the script stays log-only, so an ordinary page load captures nothing.
    function getCapturePort() {
        var rawPort = new URLSearchParams(window.location.search).get("capturePort");
        if (!rawPort) return null;
        var port = parseInt(rawPort, 10);
        return isValidPort(port) ? port : null;
    }

    // ── UI helpers ────────────────────────────────────────────────────────

    // Overlay auto-removes after durationMs so it does not linger on screen.
    function showOverlay(text, isSuccess, durationMs) {
        var bg = isSuccess ? "#28a745" : "#dc3545";
        var el = document.createElement("div");
        el.id = "zerodha-console-capture-overlay";
        el.style.cssText = "position:fixed;top:20px;right:20px;background:" + bg +
            ";color:white;padding:16px 24px;border-radius:8px;font-size:16px;" +
            "z-index:9999;box-shadow:0 4px 12px rgba(0,0,0,0.3);max-width:400px;";
        el.textContent = text;
        document.body.appendChild(el);
        setTimeout(function () {
            if (el.parentNode) el.parentNode.removeChild(el);
        }, durationMs || 4000);
        return el;
    }

    function fallbackCopy(header) {
        GM_setClipboard(header);
        console.warn(SCRIPT_TAG, "POST failed - copied console cookie to " +
            "clipboard instead");
        showOverlay("console cookie copied to clipboard! Paste it in the terminal.",
            true, 8000);
    }

    // Strip only capturePort via history.replaceState: no reload, and a refresh
    // does not re-POST because the param is gone from the address bar.
    function stripCapturePortFromUrl() {
        var url = new URL(window.location.href);
        if (!url.searchParams.has("capturePort")) return;
        url.searchParams.delete("capturePort");
        window.history.replaceState(window.history.state, "", url.toString());
        console.log(SCRIPT_TAG, "removed capturePort from URL (refresh will not re-send)");
    }

    // ── Capture + send ────────────────────────────────────────────────────

    function postToCLI(port, header, csrf) {
        var url = "http://127.0.0.1:" + port + CAPTURE_PATH;
        console.log(SCRIPT_TAG, "posting console cookie (" + header.length +
            " chars) to", url);

        GM_xmlhttpRequest({
            method: "POST",
            url: url,
            headers: { "Content-Type": "application/json" },
            data: JSON.stringify({
                cookie: header,
                csrf: csrf,
                origin: window.location.host,
                capturedAt: new Date().toISOString()
            }),
            onload: function (resp) {
                console.log(SCRIPT_TAG, "POST returned", resp.status);
                if (resp.status === 200) {
                    showOverlay("console cookie sent to CLI!", true);
                    stripCapturePortFromUrl();
                } else {
                    fallbackCopy(header);
                }
            },
            onerror: function (resp) {
                console.error(SCRIPT_TAG, "POST failed:", resp.status);
                fallbackCopy(header);
            }
        });
    }

    // ── Main ──────────────────────────────────────────────────────────────

    function run() {
        console.log(SCRIPT_TAG, "loaded on", window.location.href);

        // Diagnostic only, never a read path: page JS cannot see HttpOnly
        // cookies, so this tells us which console cookies are HttpOnly.
        var raw = document.cookie || "";
        var docNames = raw
            ? raw.split(";").map(function (p) { return p.trim().split("=")[0]; })
            : [];
        console.log(SCRIPT_TAG, "[document.cookie] visible cookies:", docNames.length,
            "- names:", docNames.join(", ") || "(none)");

        readConsoleCookies().then(function (cookies) {
            if (!cookies || cookies.length === 0) {
                console.error(SCRIPT_TAG, "no cookies at all. Log in to " +
                    CONSOLE_URL + " in this browser, and set cookie access = All " +
                    "in Tampermonkey.");
                return;
            }

            cookies.forEach(function (c, i) { logCookie(c, i + 1); });

            var httpOnlyCount = cookies.filter(function (c) { return !!c.httpOnly; }).length;
            if (httpOnlyCount === 0) {
                // console.zerodha.com sets HttpOnly cookies (session, __cf_bm,
                // _cfuvid). Seeing none means GM_cookie cannot read HttpOnly
                // cookies, so a capture would silently be missing them.
                console.error(SCRIPT_TAG, "GM_cookie returned no HttpOnly cookies. " +
                    "console.zerodha.com sets HttpOnly cookies (session, __cf_bm, " +
                    "_cfuvid). Set Tampermonkey cookie access = All, and if it is " +
                    "already All, install Tampermonkey Beta (Stable bug 2727).");
            }

            var applicable = cookies.filter(function (c) {
                return domainCovers(c.domain, CONSOLE_HOST);
            });

            if (applicable.length === 0) {
                var domains = cookies.map(function (c) { return c.domain || "(none)"; });
                console.error(SCRIPT_TAG, "no cookie domain covers " + CONSOLE_HOST +
                    " (" + cookies.length + " cookie(s) on other domains: " +
                    domains.join(", ") + "). Open the console host you are " +
                    "actually logged in to.");
                return;
            }

            // Refuse to send a set the CLI cannot use. A missing session means
            // HttpOnly cookies are invisible, and the API would reject the
            // header on the first request.
            var names = applicable.map(function (c) { return c.name; });
            var missing = REQUIRED_COOKIES.filter(function (name) {
                return names.indexOf(name) === -1;
            });
            if (missing.length > 0) {
                var msg = "captured set is incomplete, missing: " + missing.join(", ") +
                    ". HttpOnly cookies are probably invisible - set Tampermonkey " +
                    "cookie access = All, or install Tampermonkey Beta (Stable bug " +
                    "2727). Nothing was sent.";
                console.error(SCRIPT_TAG, msg);
                showOverlay("✗ incomplete cookie set - missing " + missing.join(", ") +
                    ". See console.", false, 10000);
                return;
            }

            // Longest path first, then name, so the assembled header is
            // deterministic and roughly matches browser send order.
            applicable.sort(function (a, b) {
                var pa = (a.path || "/").length;
                var pb = (b.path || "/").length;
                if (pa !== pb) return pb - pa;
                return a.name < b.name ? -1 : a.name > b.name ? 1 : 0;
            });

            var header = applicable
                .map(function (c) { return c.name + "=" + c.value; })
                .join("; ");

            console.log(SCRIPT_TAG, "assembled Cookie header: " + applicable.length +
                " cookie(s), " + header.length + " chars");
            console.log(SCRIPT_TAG, header);

            var csrf = null;
            for (var i = 0; i < applicable.length; i++) {
                if (applicable[i].name === "public_token") {
                    csrf = applicable[i].value;
                    break;
                }
            }
            console.log(SCRIPT_TAG, "public_token (CSRF token): " + csrf);

            var port = getCapturePort();
            if (!port) {
                console.log(SCRIPT_TAG, "no capturePort in URL - console log only. " +
                    "Re-open with ?capturePort=<port> to send.");
                return;
            }

            // Delay the POST so the page has settled before we hand the cookie
            // to the CLI.
            console.log(SCRIPT_TAG, "sending console cookie in 1000ms to port " + port);
            setTimeout(function () {
                postToCLI(port, header, csrf);
            }, 1000);
        }).catch(function (err) {
            console.error(SCRIPT_TAG, err.message);
            showOverlay("✗ " + err.message, false, 10000);
        });
    }

    run();
})();
