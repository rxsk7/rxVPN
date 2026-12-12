"""Выпуск rxvpn одной командой: тесты → сборка → архив → подписанный manifest.json → проверка.

    python dev/release.py "что нового одной строкой" [--prev 0.17.2] [--skip-tests]

После сборки exe запускается сам (--smoke) на пустой временной папке данных: настоящее окно
должно получить ответ get_view и нарисовать главную. Не ответило за SMOKE_WAIT секунд —
выпуск останавливается до упаковки и подписи.

Что должно быть готово заранее:
  * версия поднята в core/Cargo.toml, src-tauri/Cargo.toml, i18n-macros/Cargo.toml,
    src-tauri/tauri.conf.json (и Cargo.lock);
  * в dist/rxvpn/README.txt сверху «rxvpn X.Y.Z» и «Что нового в X.Y.Z»;
  * в блоке «Что нового» окна (ui/index.html, #whatsnew) есть строки про X.Y;
  * всё закоммичено (exe собирается ровно из коммита).
Ключ подписи — вне репозитория: RXVPN_KEY_DIR (по умолчанию ../rxvpn-keys) с файлами
rxvpn-update.key и pubkey.txt. Репозиторий обновлений — RXVPN_UPDATE_REPO (rxsk7/rxVPN).

Ничего не публикует: в конце — три файла в dist и их SHA-256. Релиз на GitHub — руками.
"""
import csv
import ctypes
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
# Из worktree можно явно выбрать общую папку выдачи.
DIST = os.path.abspath(os.environ.get("RXVPN_DIST_DIR") or os.path.join(ROOT, "dist"))
REPO = os.environ.get("RXVPN_UPDATE_REPO", "rxsk7/rxVPN")
KEYS = os.environ.get("RXVPN_KEY_DIR", os.path.normpath(os.path.join(ROOT, "..", "rxvpn-keys")))


# Сколько ждать ответа окна: холодный старт WebView2 на новом профиле — секунд 5–15.
SMOKE_WAIT = 90


def die(msg):
    print("СТОП:", msg)
    sys.exit(1)


def run(cmd, cwd=ROOT, env=None, capture=False):
    print("→", " ".join(cmd))
    r = subprocess.run(cmd, cwd=cwd, env=env, text=True, encoding="utf-8", errors="replace",
                       stdout=subprocess.PIPE if capture else None)
    if r.returncode != 0:
        die(f"команда завершилась с кодом {r.returncode}")
    return r.stdout if capture else ""


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def audit_windows(features=()):
    if not shutil.which("cargo-audit"):
        die("для выпуска нужен cargo-audit")
    # RustSec checks Cargo.lock, which also contains optional dependencies
    # outside of the normal Windows build graph.
    graph = run([
        "cargo", "tree", "--locked", "--target", "x86_64-pc-windows-msvc",
        "-p", "rxvpn", "-e", "normal,build", "--prefix", "none", *features,
    ], capture=True)
    args = ["cargo", "audit", "--target-os", "windows", "--target-arch", "x86_64"]
    if not any(line.startswith("crypto-bigint v0.5.5") for line in graph.splitlines()):
        print("  RUSTSEC-2026-0387: crypto-bigint 0.5.5 отсутствует в графе сборки Windows x64")
        args.extend(["--ignore", "RUSTSEC-2026-0387"])
    run(args)


def stage_release(built, ver, prev, key, pub, notes, stage):
    portable = os.path.join(stage, "rxvpn")
    # Copy only distribution assets. A portable installation may also hold private data.
    from pathlib import Path
    source = Path(DIST) / "rxvpn"
    assets = ["README.txt", "WebView2Loader.dll"] + [
        "data/core/" + name for name in (
            "core.sha256", "geoip-ru.dat", "geoip.dat", "geosite-ru.dat", "geosite.dat",
            "LICENSE", "LICENSE-Wintun", "wintun.dll", "xray.exe",
        )
    ]
    for name in assets:
        src = source / name
        dst = Path(portable) / name
        if not src.is_file() or src.is_symlink() or src.resolve() != source.resolve() / name:
            die(f"проверь файл поставки {name}")
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)
    exe = os.path.join(portable, "rxvpn.exe")
    shutil.copyfile(built, exe)
    zip_path = os.path.join(stage, f"rxvpn-portable-{ver}.zip")
    run([sys.executable, "dev/pack.py", portable, zip_path])
    with zipfile.ZipFile(zip_path) as archive:
        expected = sorted("rxvpn/" + name for name in assets + ["rxvpn.exe"])
        if sorted(archive.namelist()) != expected:
            die("неожиданный состав ZIP")
        with archive.open("rxvpn/rxvpn.exe") as zipped:
            if hashlib.file_digest(zipped, "sha256").hexdigest() != sha256(exe):
                die("rxvpn.exe в архиве отличается от файла для обновления")

    url = f"https://github.com/{REPO}/releases/download/v{ver}/rxvpn.exe"
    out = run(["cargo", "run", "--locked", "-q", "-p", "rxvpn-core", "--example", "sign", "--", "sign", key, exe, ver, url, notes], capture=True)
    if json.loads(out)["notes"] != notes:
        die("«что нового» в манифесте исказилось (кодировка консоли?)")
    man_path = os.path.join(stage, "manifest.json")
    with open(man_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(out)
    check = ["cargo", "run", "--locked", "-q", "-p", "rxvpn-core", "--example", "verify_manifest", "--", man_path, exe, REPO, pub]
    ok = run(check + [prev], capture=True)
    if "OK" not in ok or "совпадает: true; размер совпадает: true" not in ok:
        die(f"манифест не прошёл проверку с версии {prev}:\n{ok}")
    back = subprocess.run(check + [ver], cwd=ROOT, text=True, encoding="utf-8", errors="replace", stdout=subprocess.PIPE).stdout
    if "не новее" not in back:
        die(f"манифест принят на ту же версию {ver} — откат не запрещён:\n{back}")

    # Keep the public files untouched until the staged ZIP and updater agree.
    os.replace(exe, os.path.join(DIST, "rxvpn", "rxvpn.exe"))
    os.replace(zip_path, os.path.join(DIST, os.path.basename(zip_path)))
    os.replace(man_path, os.path.join(DIST, "manifest.json"))


def toml_version(path):
    for line in open(os.path.join(ROOT, path), encoding="utf-8"):
        if line.startswith("version = "):
            return line.split('"')[1]
    die(f"нет версии в {path}")


def whatsnew_has(html, ver):
    """Есть ли в блоке «Что нового» окна (#whatsnew) номер версии x.y (0.19.1 → «0.19»)."""
    m = re.search(r'id="whatsnew".*?(?=</section>)', html, re.S)
    xy = ".".join(ver.split(".")[:2])
    return bool(m and re.search(r"(?<![\d.])" + re.escape(xy) + r"(?!\d)", m.group(0)))


def smoke(built, ver, blocked_profile=False, arch_v2=False):
    """Запустить собранный exe на пустой папке данных и дождаться, что настоящее окно ответило.

    Копия exe + пустая data рядом (портативный режим) во временной папке, запуск с --smoke:
    rxvpn в этом режиме не берёт замок второго запуска и не трогает систему, окно зовёт
    настоящий get_view, рисует главную и вызывает smoke_ready — программа пишет
    data\\smoke.json и выходит. Работающий rxvpn не затрагивается.

    С правами администратора --smoke не работает (и не должен), поэтому из консоли с правами
    exe запускается без них: runas /trustlevel:0x20000.
    """
    tmp = tempfile.mkdtemp(prefix="rxvpn-smoke-")
    exe = os.path.join(tmp, "rxvpn.exe")
    mark = os.path.join(tmp, "data", "smoke.json")

    def alive():
        # Наш exe — единственный с таким путём: работающий rxvpn сюда не попадёт.
        r = subprocess.run(["powershell", "-NoProfile", "-Command",
                            "@(Get-CimInstance Win32_Process -Filter \"Name='rxvpn.exe'\" | Where-Object { $_.ExecutablePath -eq $env:RXVPN_SMOKE_EXE }).ProcessId"],
                           env=dict(os.environ, RXVPN_SMOKE_EXE=exe), text=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        return [int(x) for x in r.stdout.split() if x.isdigit()]

    try:
        shutil.copyfile(built, exe)
        loader = os.path.join(DIST, "rxvpn", "WebView2Loader.dll")
        if sha256(loader) != "86545b66cdb0603bc26b626fb9ad610cb6e71f28d468f5ea66df23b03dda96d5":
            die("WebView2Loader.dll не совпадает с проверенной portable-библиотекой")
        shutil.copyfile(loader, os.path.join(tmp, "WebView2Loader.dll"))
        os.mkdir(os.path.join(tmp, "data"))
        if blocked_profile:
            profile = os.path.join(tmp, "data", "webview")
            os.mkdir(profile)
            with open(os.path.join(profile, "EBWebView"), "xb"):
                pass
        admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
        print(f"→ автопроверка окна: {exe} --smoke (жду до {SMOKE_WAIT} с{', запуск без прав администратора' if admin else ''})")
        if admin:
            # mkdtemp оставляет доступ владельцу (при повышении это часто Administrators).
            # Обычной копии нужен RX на exe и запись только в собственную папку data.
            system = ctypes.create_unicode_buffer(32768)
            if not ctypes.windll.kernel32.GetSystemDirectoryW(system, len(system)):
                raise ctypes.WinError()
            def tool(name):
                return os.path.join(system.value, name + ".exe")
            who = subprocess.check_output([tool("whoami"), "/user", "/fo", "csv", "/nh"])
            sid = next(csv.reader([who.decode("ascii", errors="replace")]))[1]
            if not re.fullmatch(r"S-1-(?:[0-9]+-)*[0-9]+", sid):
                die("не удалось определить SID для проверки окна")
            for path, rights in [(tmp, "(OI)(CI)RX"), (os.path.join(tmp, "data"), "(OI)(CI)M")]:
                subprocess.run([tool("icacls"), path, "/grant", f"*{sid}:{rights}"], check=True, stdout=subprocess.DEVNULL)
            if arch_v2:
                subprocess.Popen([exe, "--smoke"], cwd=tmp)
            else:
                subprocess.run([tool("runas"), "/trustlevel:0x20000", subprocess.list2cmdline([exe, "--smoke"])], cwd=tmp, check=True)
        else:
            subprocess.Popen([exe, "--smoke"], cwd=tmp)
        started = time.monotonic()
        seen = False  # процесс хоть раз видели — иначе «вышел сразу» не отличить от «ещё не запустился»
        while not os.path.isfile(mark):
            waited = time.monotonic() - started
            pids = alive()
            seen = seen or bool(pids)
            if waited > SMOKE_WAIT:
                for pid in pids:
                    subprocess.run(["taskkill", "/F", "/T", "/PID", str(pid)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                die(f"окно не ответило на get_view за {SMOKE_WAIT} с — exe не пакую и не подписываю")
            if not pids and (seen or waited > 15) and not os.path.isfile(mark):
                die("rxvpn --smoke вышел, не дождавшись окна (нет smoke.json) — exe не пакую и не подписываю")
            time.sleep(0.5)
        got = None
        for _ in range(10):  # файл пишется одним вызовом, но не читаем его на полуслове
            try:
                got = json.load(open(mark, encoding="utf-8"))
                break
            except ValueError:
                time.sleep(0.2)
        if not got or got.get("version") != ver:
            die(f"автопроверка: окно ответило версией {got and got.get('version')}, а выпускается {ver}")
        if not got.get("keys") or not got.get("mini_keys") or got.get("welcome") is not True:
            die(f"автопроверка: окно ответило, но главная не та (пустая папка данных → мастер первого запуска): {got}")
        expected = "webview-recovery" if blocked_profile else "webview"
        if not os.path.isdir(os.path.join(tmp, "data", expected, "EBWebView")):
            die(f"WebView2 не создал EBWebView в {expected}")
        print(f"  окно ответило за {time.monotonic() - started:.0f} с: версия {got['version']}, полей в get_view — {got['keys']}, мастер первого запуска и мини-окно показаны")
    finally:
        for _ in range(20):  # WebView2 отпускает профиль не сразу
            shutil.rmtree(tmp, ignore_errors=True)
            if not os.path.exists(tmp):
                break
            time.sleep(0.5)


def main():
    flags = sys.argv[1:]
    # Значение после --prev — не «что нового».
    skip = {flags.index("--prev") + 1} if "--prev" in flags else set()
    args = [a for i, a in enumerate(flags) if not a.startswith("--") and i not in skip]
    if len(args) != 1 or not args[0].strip():
        die('нужна строка «что нового»: python dev/release.py "…"')
    notes = args[0].strip()
    if len(notes) > 500:
        die("«что нового» длиннее 500 знаков — в окне обновления обрежется")

    # 1. Версия везде одна.
    ver = json.load(open(os.path.join(ROOT, "src-tauri", "tauri.conf.json"), encoding="utf-8"))["version"]
    v2 = tuple(map(int, ver.split("."))) >= (0, 21, 0)
    workspace_features = ["--features", "rxvpn/arch-v2"] if v2 else []
    for p in ["core/Cargo.toml", "src-tauri/Cargo.toml", "i18n-macros/Cargo.toml"]:
        if toml_version(p) != ver:
            die(f"{p}: версия {toml_version(p)}, а в tauri.conf.json — {ver}")
    readme = os.path.join(DIST, "rxvpn", "README.txt")
    text = open(readme, encoding="utf-8-sig").read()
    if not text.startswith(f"rxvpn {ver} ") or f"Что нового в {ver}" not in text:
        die(f"dist/rxvpn/README.txt: сверху должно быть «rxvpn {ver}» и «Что нового в {ver}»")
    xy = ".".join(ver.split(".")[:2])
    if not whatsnew_has(open(os.path.join(ROOT, "ui", "index.html"), encoding="utf-8").read(), ver):
        die(f"ui/index.html: в блоке «Что нового» (#whatsnew) нет ни слова про {xy} — допиши строки и перевод в ui/locales/en.js")
    if os.name != "nt":
        die("выпуск — только в Windows (автопроверка окна запускает rxvpn.exe)")

    # 2. Прошлая версия — для проверки манифеста «как у пользователя».
    prev = None
    if "--prev" in flags:
        prev = flags[flags.index("--prev") + 1]
    else:
        old = os.path.join(DIST, "manifest.json")
        if os.path.exists(old):
            prev = json.load(open(old, encoding="utf-8"))["version"]
    if not prev or prev == ver:
        die(f"не знаю прошлую версию (в dist/manifest.json — {prev}); укажи --prev X.Y.Z")

    # 3. Чистое дерево: exe должен собираться из коммита.
    if run(["git", "status", "--porcelain"], capture=True).strip():
        die("есть незакоммиченные изменения — закоммить или убери")
    commit = run(["git", "rev-parse", "--short", "HEAD"], capture=True).strip()

    # 4. Ключи.
    key = os.path.join(KEYS, "rxvpn-update.key")
    pub_file = os.path.join(KEYS, "pubkey.txt")
    if not os.path.isfile(key) or not os.path.isfile(pub_file):
        die(f"нет ключа подписи в {KEYS} (rxvpn-update.key, pubkey.txt)")
    pub = open(pub_file, encoding="utf-8").read().strip().split("=")[-1]
    if len(pub) != 64:
        die("pubkey.txt: нужен ключ из 64 hex-символов")

    # 5. Тесты, переводы, известные уязвимости.
    if "--skip-tests" not in flags:
        run(["cargo", "test", "--locked", "--workspace", *workspace_features])
        py_env = dict(os.environ, PYTHONIOENCODING="utf-8")
        run([sys.executable, "scripts/i18n_check.py"], env=py_env)
    audit_windows(workspace_features)

    # 6. Сборка с вшитыми репозиторием и ключом обновлений.
    env = dict(os.environ, RXVPN_UPDATE_REPO=REPO, RXVPN_UPDATE_PUBKEY=pub)
    build_features = ["--features", "arch-v2"] if v2 else []
    run(["cargo", "tauri", "build", "--no-bundle", *build_features], cwd=os.path.join(ROOT, "src-tauri"), env=env)
    built = os.path.join(ROOT, "target", "release", "rxvpn.exe")
    data = open(built, "rb").read()
    for must in (REPO.encode(), pub.encode(), f"rxvpn/{ver}".encode()):
        if must not in data:
            die(f"в собранном exe нет {must.decode()} — не та сборка")
    # 6½. Настоящее окно собранного exe отвечает — только потом пакуем и подписываем.
    smoke(built, ver, arch_v2=v2)
    if v2:
        smoke(built, ver, blocked_profile=True, arch_v2=v2)
    # 7–8. Временная выдача на том же томе, подпись и проверка перед заменой.
    with tempfile.TemporaryDirectory(prefix=".rxvpn-release-", dir=DIST) as stage:
        stage_release(built, ver, prev, key, pub, notes, stage)
    shutil.copyfile(readme, os.path.join(DIST, "README.txt"))
    exe = os.path.join(DIST, "rxvpn", "rxvpn.exe")
    zip_path = os.path.join(DIST, f"rxvpn-portable-{ver}.zip")
    man_path = os.path.join(DIST, "manifest.json")

    print(f"\nrxvpn {ver} (коммит {commit}) — готово. Обновление с {prev} принимается, на {ver} — отклоняется.\n")
    for name, path in [(f"rxvpn-portable-{ver}.zip", zip_path), ("rxvpn\\rxvpn.exe", exe), ("manifest.json", man_path)]:
        print(f"  {sha256(path)}  dist\\{name}")
    print(f"\nДальше: запушь main, создай релиз v{ver} на https://github.com/{REPO}/releases/new, прикрепи три файла.")
    print("После релиза: sh dev/trim-target.sh")


if __name__ == "__main__":
    main()
