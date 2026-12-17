// Регресійні тести безпеки NodeGoat (РГР).
// Кожен тест відтворює атаку проти ізольованого стенда й перевіряє, що застосунок її відбиває.
// До виправлень тести ПАДАЮТЬ (це і є ручне підтвердження вразливості), після — проходять.
// Запуск: BASE_URL=http://127.0.0.1:4000 node --test tests/security/
import { test, before } from "node:test";
import assert from "node:assert/strict";

const BASE = process.env.BASE_URL || "http://127.0.0.1:4000";

async function login(userName, password) {
    // спершу отримуємо сесію та (якщо ввімкнено) CSRF-токен зі сторінки входу
    const page = await fetch(`${BASE}/login`, { redirect: "manual" });
    let cookie = (page.headers.get("set-cookie") || "").split(";")[0];
    const html = await page.text();
    const csrf = (html.match(/name="_csrf" value="([^"]+)"/) || [])[1];
    const body = new URLSearchParams({ userName, password });
    if (csrf) body.set("_csrf", csrf);
    const res = await fetch(`${BASE}/login`, {
        method: "POST",
        redirect: "manual",
        headers: { "content-type": "application/x-www-form-urlencoded", cookie },
        body
    });
    const setCookie = res.headers.get("set-cookie");
    if (setCookie) cookie = setCookie.split(";")[0];
    assert.equal(res.status, 302, `login ${userName} failed`);
    return { cookie, setCookie: setCookie || page.headers.get("set-cookie") || "" };
}

const get = (path, cookie) => fetch(`${BASE}${path}`, { headers: { cookie }, redirect: "manual" });

async function csrfToken(path, cookie) {
    const html = await (await get(path, cookie)).text();
    return (html.match(/name="_csrf" value="([^"]+)"/) || [])[1];
}

let user1;
before(async () => { user1 = await login("user1", "User1_123"); });

test("V1 SSJS-ін'єкція (eval) у /contributions не виконує код", async () => {
    // Нешкідливий PoC за часом: якщо eval виконує вхідні дані, сервер «зависає» на 1,5 с.
    // (res.end(...) як PoC не годиться — подвійна відповідь валить процес і ламає інші тести.)
    const body = new URLSearchParams({
        preTax: "(function(){var t=Date.now();while(Date.now()-t<1500);return 1})()",
        afterTax: "1", roth: "1"
    });
    const token = await csrfToken("/contributions", user1.cookie);
    if (token) body.set("_csrf", token);
    const started = Date.now();
    const res = await fetch(`${BASE}/contributions`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded", cookie: user1.cookie },
        body
    });
    await res.text();
    const elapsed = Date.now() - started;
    assert.equal(res.status, 200);
    assert.ok(elapsed < 1000, `сервер виконав переданий JavaScript (відповідь через ${elapsed} мс)`);
});

test("V2 NoSQL-ін'єкція ($where) у /allocations не повертає чужі дані", async () => {
    const res = await get(`/allocations/2?threshold=${encodeURIComponent("1'; return 1 == '1")}`, user1.cookie);
    const owners = owners_of(await res.text());
    assert.ok(owners.every(o => o === "John Doe"), `ін'єкція повернула розподіли: ${owners.join(", ")}`);
});

// user1 = John Doe (userId 2), user2 = Will Smith (userId 3), admin = Node Goat Admin
const owners_of = html => [...html.matchAll(/Asset Allocations for ([^<]+)/g)].map(m => m[1].trim());

test("V3 IDOR: user1 не бачить розподіли user2 через /allocations/3", async () => {
    const owners = owners_of(await (await get("/allocations/3", user1.cookie)).text());
    assert.ok(!owners.includes("Will Smith"), "сторінка показала дані іншого користувача");
});

test("V4 SSRF: /research не звертається до внутрішнього сервісу", async () => {
    const res = await get("/research?url=http://internal-api/&symbol=status.txt", user1.cookie);
    const text = await res.text();
    assert.ok(!text.includes("FAKE-TOKEN-0000"), "відповідь містить дані внутрішнього API");
});

test("V5 Open redirect: /learn не перенаправляє на сторонній домен", async () => {
    const res = await get("/learn?url=https://evil.example/phish", user1.cookie);
    const loc = res.headers.get("location") || "";
    assert.ok(!/^https?:\/\/evil\.example/i.test(loc), `редирект на ${loc}`);
});

test("V6 Broken access control: звичайний користувач не має доступу до /benefits", async () => {
    const res = await get("/benefits", user1.cookie);
    assert.notEqual(res.status, 200, "сторінка адміністратора доступна user1");
});

test("V7 XSS: поля профілю (firstName/lastName) екрануються у відповіді", async () => {
    // Профіль відображає введені firstName/lastName і у формі (value="{{lastName}}"),
    // і в навбарі ({{firstName}} {{lastName}}). За autoescape:false payload
    // потрапляє у HTML без екранування (розрив атрибута + активний <script>).
    const marker = `xss${Date.now()}`;
    const payload = `"><script>window.${marker}=1</script>`;
    const token = await csrfToken("/profile", user1.cookie);
    const body = new URLSearchParams({
        firstName: "John", lastName: payload,
        ssn: "123-45-6789", dob: "1990-01-01", address: "1 A St",
        bankAcc: "12345678", bankRouting: "00000000"
    });
    if (token) body.set("_csrf", token);
    const res = await fetch(`${BASE}/profile`, {
        method: "POST", redirect: "manual",
        headers: { "content-type": "application/x-www-form-urlencoded", cookie: user1.cookie }, body
    });
    const posted = await res.text();
    const dash = await (await get("/dashboard", user1.cookie)).text();
    assert.ok(!(posted + dash).includes(`<script>window.${marker}=1</script>`),
        "введене ім'я відображається без екранування — активний XSS у профілі");
});

test("V8 CSRF: POST /profile без токена відхиляється", async () => {
    const res = await fetch(`${BASE}/profile`, {
        method: "POST", redirect: "manual",
        headers: { "content-type": "application/x-www-form-urlencoded", cookie: user1.cookie },
        body: new URLSearchParams({ firstName: "CSRF", lastName: "Victim", ssn: "", dob: "", address: "", bankAcc: "", bankRouting: "" })
    });
    assert.equal(res.status, 403, `запит без CSRF-токена прийнято (статус ${res.status})`);
});

test("V9 Сесійна cookie: HttpOnly, SameSite і нестандартна назва", async () => {
    const sc = user1.setCookie;
    assert.match(sc, /HttpOnly/i, "cookie без HttpOnly");
    assert.match(sc, /SameSite=(Lax|Strict)/i, "cookie без атрибута SameSite — вразливість до CSRF");
    assert.ok(!/connect\.sid/.test(sc), "стандартна назва connect.sid розкриває Express");
});

test("V8b CSRF-функційність: адмін зберігає пільги з токеном (форма містить _csrf)", async () => {
    // Регресія на виправлення csurf: форма POST /benefits має містити _csrf,
    // інакше після ввімкнення csurf адміністратор отримує 403 при збереженні.
    const admin = await login("admin", "Admin_123");
    const page = await (await get("/benefits", admin.cookie)).text();
    const token = (page.match(/name="_csrf" value="([^"]+)"/) || [])[1];
    const userId = (page.match(/name="userId" value="([^"]+)"/) || [])[1];
    assert.ok(token, "форма /benefits не містить поля _csrf — адмін отримає 403");
    const body = new URLSearchParams({ userId, benefitStartDate: "2026-01-01", _csrf: token });
    const res = await fetch(`${BASE}/benefits`, {
        method: "POST", redirect: "manual",
        headers: { "content-type": "application/x-www-form-urlencoded", cookie: admin.cookie }, body
    });
    assert.notEqual(res.status, 403, `збереження пільг відхилено (статус ${res.status})`);
});

test("V10 Заголовки безпеки та відсутність X-Powered-By", async () => {
    const res = await get("/login");
    assert.equal(res.headers.get("x-powered-by"), null, "X-Powered-By розкриває Express");
    assert.ok(res.headers.get("x-frame-options") || /frame-ancestors/.test(res.headers.get("content-security-policy") || ""),
        "немає захисту від clickjacking");
    assert.equal(res.headers.get("x-content-type-options"), "nosniff");
});
