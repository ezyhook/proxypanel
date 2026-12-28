#!/usr/bin/env bash
# Установка/обновление ProxyPanel для текущего пользователя (Debian, Ubuntu, Arch Linux).
# Запускать от обычного пользователя, НЕ от root:  ./install.sh
#
#   ~/main/bin                        бинарники (sing-box, hysteria, wireproxy, wireproxy-awg, wg-obfuscator)
#   ~/main/.config/proxypanel         конфиги
#   ~/main/.local/share/proxypanel    приложение + venv
#
# Корень можно сменить:  PP_MAIN=/path ./install.sh
set -euo pipefail

if [[ $EUID -eq 0 ]]; then
  echo "Запустите от обычного пользователя (sudo спросится, где нужно)." >&2
  exit 1
fi

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MAIN="${PP_MAIN:-$HOME/main}"
BIN_DIR="$MAIN/bin"
CONF_DIR="$MAIN/.config/proxypanel"
APP_DIR="$MAIN/.local/share/proxypanel"
UNIT_DIR="$HOME/.config/systemd/user"
PY="$APP_DIR/venv/bin/python"
OLD_CONF="$HOME/.config/proxypanel"
OLD_APP="$HOME/.local/share/proxypanel"

if ! systemctl --user show -p Version >/dev/null 2>&1; then
  echo "Недоступен systemd --user. Запустите ./install.sh в своей сессии из обычного терминала." >&2
  exit 1
fi

echo "==> Системные пакеты"
# shellcheck source=/dev/null
source /etc/os-release
case " $ID ${ID_LIKE:-} " in
  *" arch "*)
    packages=(python autossh libnotify openbsd-netcat proxychains-ng iproute2 xdg-utils)
    query=(pacman -Q)
    ;;
  *" debian "*|*" ubuntu "*)
    packages=(python3-venv autossh libnotify-bin netcat-openbsd proxychains4)
    query=(dpkg -s)
    ;;
  *)
    echo "Дистрибутив $ID не поддерживается. Нужен Arch Linux, Debian или Ubuntu." >&2
    exit 1
    ;;
esac
missing=()
for pkg in "${packages[@]}"; do
  "${query[@]}" "$pkg" >/dev/null 2>&1 || missing+=("$pkg")
done
if ((${#missing[@]})); then
  echo "    ставлю: ${missing[*]}"
  if [[ ${query[0]} == pacman ]]; then
    # Не обновляем базы отдельно от системы (pacman -Sy приводит к частичному обновлению).
    sudo pacman -S --needed "${missing[@]}"
  else
    sudo apt-get update -qq
    sudo apt-get install -y "${missing[@]}"
  fi
fi

umask 077
mkdir -p "$BIN_DIR" "$MAIN/.config" "$APP_DIR/static" "$UNIT_DIR"

# ── миграция со старой раскладки (~/.config/proxypanel) ──
if [[ -d "$OLD_CONF" && ! -L "$OLD_CONF" ]]; then
  if [[ ! -e "$CONF_DIR" ]]; then
    echo "==> Переношу конфиги $OLD_CONF → $CONF_DIR"
    mv "$OLD_CONF" "$CONF_DIR"
    ln -s "$CONF_DIR" "$OLD_CONF"
    rm -rf "${CONF_DIR:?}/run"   # скрипты пересоздадутся с новыми путями
  else
    echo "!!  Есть и $OLD_CONF, и $CONF_DIR — старый не трогаю, используется новый."
  fi
fi
mkdir -p "$CONF_DIR"
chmod 700 "$CONF_DIR"   # здесь будут ключи WireGuard и пароли

echo "==> Приложение → $APP_DIR"
install -m 0644 "$SRC/app.py" "$APP_DIR/app.py"
install -m 0644 "$SRC/awg.py" "$SRC/awg_build.py" "$SRC/awg_profiles.py" "$SRC/awg_probe.py" "$APP_DIR/"
install -m 0644 "$SRC/static/index.html" "$APP_DIR/static/index.html"
install -m 0644 "$SRC/static/logo.svg" "$APP_DIR/static/logo.svg"
install -m 0644 "$SRC/requirements.txt" "$APP_DIR/requirements.txt"

echo "==> pp-run → $BIN_DIR/pp-run (+ ссылка в ~/.local/bin, чтобы работал в терминале)"
install -m 0755 "$SRC/pp-run" "$BIN_DIR/pp-run"
mkdir -p "$HOME/.local/bin"
ln -sf "$BIN_DIR/pp-run" "$HOME/.local/bin/pp-run"

echo "==> Python venv и зависимости"
# После смены версии Python в Arch ссылка на python3 может работать, а pip в venv уже нет.
if [[ ! -x "$PY" ]] || ! "$PY" -m pip --version >/dev/null 2>&1; then
  python3 -m venv "$APP_DIR/venv"
fi
"$PY" -m pip install -q --upgrade pip
"$PY" -m pip install -q -r "$APP_DIR/requirements.txt"

FRESH=0
if [[ ! -f "$CONF_DIR/proxies.yaml" ]]; then
  echo "==> Создаю $CONF_DIR/proxies.yaml из примера — отредактируйте его"
  install -m 0600 "$SRC/proxies.example.yaml" "$CONF_DIR/proxies.yaml"
  for f in "$SRC"/examples/*; do  # образцы конфигов клиентов, на которые ссылается пример
    [[ -e "$CONF_DIR/$(basename "$f")" ]] || install -m 0600 "$f" "$CONF_DIR/$(basename "$f")"
  done
  FRESH=1
fi

echo "==> systemd unit панели"
ENV_MAIN=""
[[ "$MAIN" != "$HOME/main" ]] && ENV_MAIN="Environment=\"PP_MAIN=$MAIN\""
cat > "$UNIT_DIR/pp-panel.service" <<EOF
[Unit]
Description=ProxyPanel web UI
StartLimitIntervalSec=0

[Service]
Type=simple
ExecStart="$PY" "$APP_DIR/app.py"
Environment=PYTHONUNBUFFERED=1
$ENV_MAIN
Restart=always
RestartSec=3

[Install]
WantedBy=default.target
EOF
chmod 0644 "$UNIT_DIR/pp-panel.service"

systemctl --user daemon-reload
systemctl --user enable pp-panel.service >/dev/null

echo "==> Linger: user-сервисы стартуют при загрузке, ещё до входа в систему"
if [[ "$(loginctl show-user "$USER" -p Linger --value 2>/dev/null)" != "yes" ]]; then
  sudo loginctl enable-linger "$USER"
fi

echo "==> Бинарники: ставлю отсутствующие в $BIN_DIR (с GitHub)"
export PP_MAIN="$MAIN"
if ! "$PY" "$APP_DIR/app.py" install missing; then
  echo "!!  Не всё удалось скачать — GitHub может быть недоступен напрямую."
  echo "    Позже: панель → «Компоненты», там загрузка пойдёт и через ваш туннель (updates.proxy: auto)."
fi

if [[ $FRESH == 0 ]]; then
  echo "==> Применяю конфиг"
  "$PY" "$APP_DIR/app.py" apply >/dev/null || echo "!!  apply с ошибкой — откройте панель → «Конфиг»"
fi

systemctl --user restart pp-panel.service

echo "==> Проверяю готовность HTTP API панели"
PANEL_PID=$(systemctl --user show pp-panel.service -p MainPID --value)
if ! PANEL_URL=$("$PY" "$APP_DIR/app.py" wait-ready "$PANEL_PID"); then
  echo "!! Панель не готова. Проверьте: journalctl --user -u pp-panel.service -n 50 --no-pager" >&2
  exit 1
fi

# старое приложение больше не нужно
if [[ -d "$OLD_APP" && "$OLD_APP" != "$APP_DIR" ]]; then
  rm -rf "$OLD_APP"
fi

case ":$PATH:" in
  *":$BIN_DIR:"*) ;;
  *) echo
     echo "Подсказка: чтобы бинарники из $BIN_DIR были доступны в терминале, добавьте в ~/.profile:"
     echo "    export PATH=\"$BIN_DIR:\$PATH\""
     echo "(туннелям это не нужно — панель сама подставляет $BIN_DIR)";;
esac

if [[ $FRESH == 1 ]]; then
  cat <<EOF

Готово. Дальше:
  1. Положите конфиги клиентов (hysteria, wireproxy, AmneziaWG, wg-obfuscator) в $CONF_DIR
  2. Опишите туннели в панели → «Конфиг» (или в $CONF_DIR/proxies.yaml)
  3. «Сохранить и применить»
EOF
fi
echo
echo "Панель: $PANEL_URL"
if [[ -n ${HYPRLAND_INSTANCE_SIGNATURE:-} || ${XDG_CURRENT_DESKTOP:-} == *Hyprland* ]]; then
  echo "Hyprland: для уведомлений нужен запущенный mako, swaync или другой демон уведомлений."
  echo "Проверка в панели → «События» → «Тест уведомления»."
fi
