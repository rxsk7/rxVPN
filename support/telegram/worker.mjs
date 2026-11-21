class HttpError extends Error {
  constructor(status) { super(); this.status = status; }
}

// Bound memory even on a chunked request with no Content-Length.
async function readText(request, max) {
  if (Number(request.headers.get("Content-Length")) > max) throw new HttpError(413);
  const reader = request.body?.getReader();
  if (!reader) throw new HttpError(400);
  const bytes = new Uint8Array(max);
  let size = 0;
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    if (size + value.length > max) {
      await reader.cancel();
      throw new HttpError(413);
    }
    bytes.set(value, size);
    size += value.length;
  }
  try { return new TextDecoder("utf-8", { fatal: true }).decode(bytes.subarray(0, size)); }
  catch { throw new HttpError(400); }
}

async function telegram(env, method, params) {
  const upload = params instanceof FormData;
  const response = await fetch(`https://api.telegram.org/bot${env.BOT_TOKEN}/${method}`, {
    method: "POST",
    headers: upload ? undefined : { "Content-Type": "application/json" },
    body: upload ? params : JSON.stringify(params),
    redirect: "manual",
    signal: AbortSignal.timeout(10000)
  });
  if (response.status === 429) throw new HttpError(429);
  if (!response.ok) throw new HttpError(502);
  const result = await response.json();
  if (!result.ok) throw new HttpError(502);
  return result.result;
}

async function admit(env, key) {
  if (!(await env.PER_SENDER.limit({ key })).success ||
      !(await env.TOTAL.limit({ key: "feedback" })).success) throw new HttpError(429);
}

const DOWNLOAD = "⬇ Скачать rxvpn";
const FEEDBACK = "✉ Обратная связь";
const BUG = "🐞 Сообщить об ошибке";
const IDEA = "💡 Предложить улучшение";
const BACK = "‹ Главное меню";
const RELEASES = "https://github.com/rxsk7/rxVPN/releases/latest";
const INTRO = "rxvpn — VPN-клиент для Windows. Добавь свой сервер или подписку и выбери, какие сайты и программы будут подключаться через VPN.\n\nЗдесь можно скачать приложение, сообщить об ошибке или предложить улучшение.";
const COVER = "https://rxvpn-feedback.rxmv-vpn.workers.dev/welcome.jpg";
const BUG_PROMPT = "Что произошло? Напиши версию rxvpn, что ты делал и что увидел. Можно приложить скриншот.";
const IDEA_PROMPT = "Что бы ты хотел изменить в rxvpn? Расскажи, в какой ситуации тебе пригодится эта функция.";
const COMMANDS = [
  ["start", "Открыть главное меню"], ["download", "Скачать rxvpn для Windows"],
  ["feedback", "Написать разработчику"], ["bug", "Сообщить об ошибке"], ["idea", "Предложить улучшение"]
].map(([command, description]) => ({ command, description }));
const keyboard = rows => ({ keyboard: rows.map(row => row.map(text => ({ text }))), resize_keyboard: true });
const HOME = keyboard([[DOWNLOAD, FEEDBACK]]);
const TYPES = keyboard([[BUG], [IDEA], [BACK]]);

export async function applyProfile(env) {
  await telegram(env, "setMyName", { name: "rxvpn · Помощь и отзывы" });
  await telegram(env, "setMyShortDescription", { short_description: "Скачать rxvpn для Windows, сообщить об ошибке или предложить улучшение." });
  await telegram(env, "setMyDescription", { description: INTRO + "\n\nНажми «Старт», чтобы открыть меню." });
  await telegram(env, "setMyCommands", { commands: COMMANDS });
  await telegram(env, "setChatMenuButton", { menu_button: { type: "commands" } });
  const photo = new FormData();
  photo.set("photo", JSON.stringify({ type: "static", photo: "attach://avatar" }));
  photo.set("avatar", new Blob([env.avatar], { type: "image/jpeg" }), "rxvpn.jpg");
  await telegram(env, "setMyProfilePhoto", photo);
}

function reply(chat, text, markup) {
  // The webhook response itself can send an acknowledgement after a successful copy.
  return Response.json({ method: "sendMessage", chat_id: chat, text, reply_markup: markup });
}

async function fromTelegram(request, env) {
  if (!env.WEBHOOK_SECRET || request.headers.get("X-Telegram-Bot-Api-Secret-Token") !== env.WEBHOOK_SECRET) {
    throw new HttpError(403);
  }
  let update;
  try { update = JSON.parse(await readText(request, 65536)); }
  catch (e) { throw e instanceof HttpError ? e : new HttpError(400); }
  const m = update?.message;
  if (m?.chat?.type !== "private" || !Number.isSafeInteger(m.chat.id) || !Number.isSafeInteger(m.message_id) || m.from?.is_bot) {
    return new Response(null, { status: 204 });
  }
  const chat = m.chat.id;
  const action = m.text?.startsWith("/") ? m.text.split(/\s/, 1)[0].replace(/@rxvpn666_bot$/i, "") : m.text;
  if (action === "/id") return reply(chat, String(chat));
  if (action === "/start") {
    return Response.json({ method: "sendPhoto", chat_id: chat, photo: COVER, caption: INTRO, reply_markup: HOME });
  }
  if (action === BACK) return reply(chat, INTRO, HOME);
  if (action === "/download" || action === DOWNLOAD) {
    return reply(chat, "Открой выпуск на GitHub и выбери portable ZIP в разделе Assets.", {
      inline_keyboard: [[{ text: "Скачать с GitHub", url: RELEASES }]]
    });
  }
  if (action === "/feedback" || action === FEEDBACK) {
    return reply(chat, "О чём хочешь написать? Если ждёшь ответ, добавь свой @username к сообщению.", TYPES);
  }
  if (action === "/profile" && String(chat) === env.OWNER_CHAT_ID) {
    await applyProfile(env);
    return reply(chat, "Описание и команды обновлены.", HOME);
  }
  if (action === "/bug" || action === BUG || action === "/idea" || action === IDEA) {
    return reply(chat, action === "/bug" || action === BUG ? BUG_PROMPT : IDEA_PROMPT, { force_reply: true });
  }
  if (!env.OWNER_CHAT_ID) return reply(chat, "Обратная связь пока не подключена. Попробуй позже.");
  if (action?.startsWith("/")) return reply(chat, INTRO, HOME);
  if (!m.text && !m.photo && !m.document) return reply(chat, "Пришли текст, снимок экрана или файл.");
  try { await admit(env, `tg:${chat}`); }
  catch (e) {
    if (e.status === 429) return reply(chat, "Слишком много сообщений. Попробуй через минуту.");
    throw e;
  }
  const prompt = m.reply_to_message?.from?.is_bot && m.reply_to_message.from.username?.toLowerCase() === "rxvpn666_bot"
    ? m.reply_to_message.text : null;
  const label = prompt === BUG_PROMPT ? "Ошибка" : prompt === IDEA_PROMPT ? "Пожелание" : "";
  const heading = label && (label + " · Telegram\n\n");
  if (label && m.text && heading.length + m.text.length <= 4096) {
    await telegram(env, "sendMessage", { chat_id: env.OWNER_CHAT_ID, text: heading + m.text, link_preview_options: { is_disabled: true } });
  } else {
    const params = { chat_id: env.OWNER_CHAT_ID, from_chat_id: chat, message_id: m.message_id };
    if (label && !m.text && heading.length + (m.caption || "").length <= 1024) {
      params.caption = heading + (m.caption || "");
    }
    const copied = await telegram(env, "copyMessage", params);
    if (label && params.caption === undefined) {
      // The original already reached the owner. A failed category label must not duplicate it.
      await telegram(env, "sendMessage", { chat_id: env.OWNER_CHAT_ID, text: label,
        reply_parameters: { message_id: copied.message_id } }).catch(() => {});
    }
  }
  return reply(chat, "Сообщение доставлено разработчику.", HOME);
}

async function fromClient(request, env) {
  if (!env.OWNER_CHAT_ID) throw new HttpError(503);
  if (request.headers.get("Content-Type")?.split(";")[0].trim().toLowerCase() !== "text/plain") throw new HttpError(415);
  const version = request.headers.get("X-Rxvpn-Version") || "";
  if (!/^\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(version)) throw new HttpError(400);
  const ip = request.headers.get("CF-Connecting-IP");
  if (!ip) throw new HttpError(400);
  const text = (await readText(request, 8000)).trim();
  if (!text || text.length > 2000) throw new HttpError(400);
  await admit(env, `app:${ip}`);
  await telegram(env, "sendMessage", {
    chat_id: env.OWNER_CHAT_ID, text: `rxvpn ${version}\n\n${text}`, link_preview_options: { is_disabled: true }
  });
  return new Response(null, { status: 204 });
}

export default {
  async fetch(request, env) {
    const path = new URL(request.url).pathname;
    try {
      if (path === "/welcome.jpg" && (request.method === "GET" || request.method === "HEAD")) {
        return new Response(request.method === "HEAD" ? null : env.welcome, {
          headers: { "Content-Type": "image/jpeg", "Cache-Control": "public, max-age=3600" }
        });
      }
      if (path !== "/feedback" && path !== "/telegram") throw new HttpError(404);
      if (request.method !== "POST") throw new HttpError(405);
      if (!env.BOT_TOKEN) throw new HttpError(503);
      return path === "/telegram" ? await fromTelegram(request, env) : await fromClient(request, env);
    } catch (e) {
      return new Response(null, { status: e instanceof HttpError ? e.status : 502 });
    }
  }
};
