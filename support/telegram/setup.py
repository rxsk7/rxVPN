"""Connect a deployed rxvpn Worker to its Telegram bot from the owner's terminal."""
import getpass
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BOT = "rxvpn666_bot"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def deploy(npx):
    # Keep stdout attached to the terminal so Wrangler can register the first subdomain.
    with tempfile.TemporaryDirectory() as directory:
        output = Path(directory) / "deploy.jsonl"
        proc = subprocess.run(
            [npx, "--yes", "wrangler@4", "deploy"], cwd=ROOT,
            env={**os.environ, "WRANGLER_OUTPUT_FILE_PATH": str(output)},
        )
        if proc.returncode:
            sys.exit("Wrangler не завершил публикацию. Проверь сообщение выше и повтори запуск мастера.")
        if output.is_file():
            for line in output.read_text(encoding="utf-8").splitlines():
                record = json.loads(line)
                if record.get("type") == "deploy" and record.get("worker_name") == "rxvpn-feedback":
                    for address in record.get("targets", []):
                        if isinstance(address, str) and re.fullmatch(r"https://rxvpn-feedback\.[a-z0-9-]+\.workers\.dev", address):
                            return address
    sys.exit("Wrangler не подтвердил публичный адрес rxvpn-feedback на workers.dev.")


def main():
    npx = shutil.which("npx.cmd" if sys.platform == "win32" else "npx")
    if not npx:
        sys.exit("Нужны Node.js и npx.")
    if not sys.stdin.isatty():
        sys.exit("Запусти мастер в обычном терминале для скрытого ввода токена.")
    token = getpass.getpass("Токен от BotFather (ввод скрыт): ").strip()
    if not re.fullmatch(r"[0-9]+:[A-Za-z0-9_-]+", token):
        sys.exit("Проверь формат токена.")
    opener = urllib.request.build_opener(NoRedirect())

    def api(method, **args):
        req = urllib.request.Request(
            f"https://api.telegram.org/bot{token}/{method}",
            data=json.dumps(args).encode(), headers={"Content-Type": "application/json"},
        )
        try:
            with opener.open(req, timeout=15) as response:
                result = json.load(response)
        except (OSError, ValueError):
            sys.exit(f"Telegram не подтвердил {method}. Токен и адрес Worker можно проверить и повторить настройку.")
        if not result.get("ok"):
            sys.exit(f"Ошибка Telegram при вызове {method}.")
        return result["result"]

    def put(values):
        # Secrets travel on stdin only. Disable CLI debug output to avoid exposing them.
        proc = subprocess.run(
            [npx, "--yes", "wrangler@4", "secret", "bulk"], cwd=ROOT,
            input=json.dumps(values), text=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            env={**os.environ, "WRANGLER_LOG": "error"},
        )
        if proc.returncode:
            sys.exit("Cloudflare не сохранил секреты. Проверь вход Wrangler и попробуй ещё раз.")

    if api("getMe")["username"].lower() != BOT:
        sys.exit(f"Этот токен принадлежит другому боту. Нужен @{BOT}.")
    worker = deploy(npx)
    existing = api("getWebhookInfo").get("url")
    hook = worker + "/telegram"
    if existing and existing != hook:
        sys.exit("У бота уже подключён другой webhook. Проверь его в Telegram перед переносом.")
    secret = secrets.token_urlsafe(32)
    put({"BOT_TOKEN": token, "WEBHOOK_SECRET": secret})
    api("setWebhook", url=hook, secret_token=secret, allowed_updates=["message"])
    if api("getWebhookInfo").get("url") != hook:
        sys.exit("Telegram пока не подтвердил адрес Worker.")
    chat = input(f"Отправь /id в личный чат @{BOT} и введи число из ответа: ").strip()
    if not re.fullmatch(r"[1-9][0-9]{0,15}", chat):
        sys.exit("Нужен номер личного чата из ответа бота.")
    recipient = api("getChat", chat_id=chat)
    if recipient.get("type") != "private" or str(recipient.get("id")) != chat:
        sys.exit("Telegram не подтвердил личный чат.")
    print("Получатель:", recipient.get("first_name", ""), recipient.get("last_name", ""), chat)
    if input("Сохранить этот чат для отзывов и отправить в него одно тестовое сообщение? [да/нет] ").strip().lower() != "да":
        sys.exit("Получатель не сохранён.")
    put({"OWNER_CHAT_ID": chat})
    print("Получатель сохранён. Адрес для сборки rxvpn:", worker + "/feedback")
    probe = urllib.request.Request(
        worker + "/feedback", data="Проверка подключения обратной связи rxvpn.".encode(),
        headers={"Content-Type": "text/plain; charset=utf-8", "X-Rxvpn-Version": "0.21.0",
                 "User-Agent": "rxvpn/0.21.0 (setup)"},
    )
    failure = ""
    for attempt in range(3):
        try:
            with opener.open(probe, timeout=18) as response:
                if response.status != 204:
                    failure = f"HTTP {response.status}"
                else:
                    failure = ""
            break
        except urllib.error.HTTPError as e:
            failure = f"HTTP {e.code}"
            if e.code != 503 or attempt == 2:
                break
            time.sleep(3)
        except OSError as e:
            failure = str(e.reason if isinstance(e, urllib.error.URLError) else e)
            break
    if failure:
        sys.exit(f"Доставка тестового сообщения пока не подтверждена ({failure}). "
                 "Проверь чат с ботом. Настройки уже сохранены.")
    print("Telegram подтвердил доставку тестового сообщения.")


if __name__ == "__main__":
    main()
