import test from "node:test";
import assert from "node:assert/strict";
import worker from "./worker.mjs";

function fixture(t, status = 200, ok = true) {
  const deliveries = [];
  const keys = [];
  const limiter = { limit: async ({ key }) => { keys.push(key); return { success: true }; } };
  const env = { BOT_TOKEN: "test", WEBHOOK_SECRET: "secret", OWNER_CHAT_ID: "17", TOTAL: limiter, PER_SENDER: limiter, avatar: new Uint8Array([255,216,255,217]), welcome: new Uint8Array([255,216,255,217]) };
  t.mock.method(globalThis, "fetch", async (url, init) => {
    assert.equal(init.redirect, "manual");
    if (init.body instanceof FormData) {
      assert.equal(init.body.get("avatar").type,"image/jpeg");
      deliveries.push({ url, photo: JSON.parse(init.body.get("photo")) });
    } else deliveries.push({ url, ...JSON.parse(init.body) });
    return Response.json({ ok, result: { message_id: 123 } }, { status });
  });
  const send = (path, opts) => worker.fetch(new Request("https://example.test" + path, opts), env);
  const headers = { "X-Rxvpn-Version": "0.21.0", "CF-Connecting-IP": "192.0.2.10", "Content-Type": "text/plain" };
  const form = (body, extra = {}) => send("/feedback", { method: "POST", body, headers: { ...headers, ...extra } });
  const dm = (message = {}, secret = "secret") => send("/telegram", {
    method: "POST", headers: { "X-Telegram-Bot-Api-Secret-Token": secret },
    body: JSON.stringify({ message: { chat: { id: 39, type: "private" }, from: { is_bot: false }, message_id: 1, text: "hello", ...message } })
  });
  return { deliveries, keys, env, form, dm, send };
}

test("form sends just text and version to the fixed owner", async t => {
  const { form, deliveries, keys } = fixture(t);
  assert.equal((await form("  <hello>  ", { "X-Chat-Id": "81" })).status, 204);
  assert.deepEqual(deliveries, [{ url: "https://api.telegram.org/bottest/sendMessage", chat_id: "17", text: "rxvpn 0.21.0\n\n<hello>", link_preview_options: { is_disabled: true } }]);
  assert.deepEqual(keys, ["app:192.0.2.10", "feedback"]);
});

test("form rejects empty, invalid, oversized and rate-limited input", async t => {
  const { form, env, deliveries } = fixture(t);
  assert.equal((await form(" ")).status, 400);
  assert.equal((await form("😀".repeat(1001))).status, 400);
  assert.equal((await form("a".repeat(8001))).status, 413);
  assert.equal((await form("ok", { "Content-Type": "application/json" })).status, 415);
  assert.equal((await form("ok", { "X-Rxvpn-Version": "unknown" })).status, 400);
  env.PER_SENDER = { limit: async () => ({ success: false }) };
  assert.equal((await form("ok")).status, 429);
  assert.equal(deliveries.length, 0);
});

test("webhook authenticates the sender and routes private text and attachments", async t => {
  const { dm, deliveries } = fixture(t);
  assert.equal((await dm({}, "wrong")).status, 403);
  assert.equal((await dm({ chat: { id: -20, type: "group" } })).status, 204);
  assert.equal((await dm({ from: { is_bot: true } })).status, 204);
  assert.equal((await (await dm({ text: "/id" })).json()).text, "39");
  const welcome = await (await dm({ text: "/start" })).json();
  assert.equal(welcome.method, "sendPhoto");
  assert.match(welcome.caption, /VPN-клиент для Windows/);
  assert.equal(deliveries.length, 0);
  for (const payload of [{ text: "отзыв" }, { text: undefined, document: {} }, { text: undefined, photo: [{}] }]) {
    const ack = await (await dm(payload)).json();
    assert.equal(ack.chat_id, 39);
    assert.equal(ack.text, "Сообщение доставлено разработчику.");
  }
  assert.equal(deliveries.length, 3);
  assert.deepEqual(deliveries[0], { url: "https://api.telegram.org/bottest/copyMessage", chat_id: "17", from_chat_id: 39, message_id: 1 });
});

test("home, downloads and feedback categories work through the visible buttons", async t => {
  const { dm, deliveries } = fixture(t);
  const open = async text => (await dm({ text })).json();
  const home = await open("/start");
  const [download, feedback] = home.reply_markup.keyboard[0];
  const link = await open(download.text);
  assert.equal(link.reply_markup.inline_keyboard[0][0].url, "https://github.com/rxsk7/rxVPN/releases/latest");
  const types = (await open(feedback.text)).reply_markup.keyboard.flat();
  const bot = { is_bot: true, username: "rxvpn666_bot" };
  for (const [choice, label] of [[types[0],"Ошибка"],[types[1],"Пожелание"]]) {
    const prompt = await open(choice.text);
    assert.ok(prompt.reply_markup.force_reply);
    await dm({ text: "пример", reply_to_message: { from: bot, text: prompt.text } });
    assert.equal(deliveries.at(-1).text, label + " · Telegram\n\nпример");
    await dm({ text: undefined, photo: [{}], caption: "фото", reply_to_message: { from: bot, text: prompt.text } });
    assert.equal(deliveries.at(-1).caption, label + " · Telegram\n\nфото");
  }
  assert.deepEqual((await open(types[2].text)).reply_markup, home.reply_markup);
  const count = deliveries.length;
  await open("/profile");
  assert.equal(deliveries.length, count);
  await dm({ chat: { type:"private", id:17 }, text:"/profile" });
  assert.deepEqual(deliveries.slice(count).map(v=>v.url.split("/").pop()),["setMyName","setMyShortDescription","setMyDescription","setMyCommands","setChatMenuButton","setMyProfilePhoto"]);
});

test("responds accurately when Telegram rejects a delivery or the owner is missing", async t => {
  const { form, dm, send, env } = fixture(t, 200, false);
  assert.equal((await form("test")).status, 502);
  assert.equal((await dm()).status, 502);
  delete env.OWNER_CHAT_ID;
  assert.equal((await form("test")).status, 503);
  assert.equal((await (await dm({ text: "/id" })).json()).text, "39");
  assert.equal((await send("/feedback", {})).status, 405);
  assert.equal((await send("/", {})).status, 404);
});

test("rejects an upstream redirect without following it or acknowledging delivery", async t => {
  const { form, dm, deliveries } = fixture(t, 307, false);
  assert.equal((await form("test")).status, 502);
  assert.equal((await dm()).status, 502);
  assert.equal(deliveries.length, 2);
});
