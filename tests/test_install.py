"""Проверка install.sh в отдельном HOME без sudo, системных пакетов и сети."""
import os
import subprocess
from pathlib import Path

import pytest

INSTALL = Path(__file__).resolve().parents[1] / "install.sh"
pytestmark = pytest.mark.skipif(os.geteuid() == 0, reason="install.sh запускается обычным пользователем")

# Подменяем системные команды только в процессе Bash, который выполняет install.sh.
SHELL = r"""
source() { [[ $1 == /etc/os-release ]] && ID=$DISTRO; }
systemctl() { echo "$*" >>"$HOME/systemctl.log"; [[ $SESSION == yes ]]; }
loginctl() { echo yes; }
pacman() { [[ $1 == -Q && " $INSTALLED " == *" $2 "* ]]; }
dpkg() { [[ $1 == -s && " $INSTALLED " == *" $2 "* ]]; }
sudo() { echo "$*" >>"$HOME/sudo.log"; }
python3() {
    [[ $1 == -m && $2 == venv ]] || exit 2
    mkdir -p "$3/bin"
    ln -s /bin/true "$3/bin/python"
}
. "$1"
"""


def install(home, distro, installed="", session="yes", check=True):
    env = {"HOME": str(home), "PATH": "/usr/bin:/bin", "USER": "tester", "DISTRO": distro,
           "INSTALLED": installed, "SESSION": session, "XDG_CURRENT_DESKTOP": "Hyprland"}
    return subprocess.run(["bash", "-c", SHELL, "bash", INSTALL], env=env, text=True, capture_output=True, check=check)


def test_arch_install_and_update(tmp_path):
    packages = "python autossh libnotify openbsd-netcat proxychains-ng iproute2 xdg-utils"
    result = install(tmp_path, "arch", installed="iproute2")
    requests = tmp_path / "sudo.log"
    assert requests.read_text().splitlines() == [
        "pacman -S --needed python autossh libnotify openbsd-netcat proxychains-ng xdg-utils"
    ]
    assert "Hyprland" in result.stdout
    assert "--user enable pp-panel.service" in (tmp_path / "systemctl.log").read_text()
    assert (tmp_path / ".local/bin/pp-run").resolve() == tmp_path / "main/bin/pp-run"
    for module in ("awg.py", "awg_profiles.py", "awg_probe.py", "awg_build.py"):
        assert (tmp_path / "main/.local/share/proxypanel" / module).read_bytes() == (INSTALL.parent / module).read_bytes()
    config = tmp_path / "main/.config/proxypanel/proxies.yaml"
    assert config.stat().st_mode & 0o777 == 0o600
    config.write_text("tunnels: {}\n")
    requests.unlink()
    install(tmp_path, "arch", installed=packages)
    assert not requests.exists()
    assert config.read_text() == "tunnels: {}\n"
    assert not (tmp_path / ".config/hypr").exists()


@pytest.mark.parametrize("distro", ["debian", "ubuntu"])
def test_apt_install(tmp_path, distro):
    install(tmp_path, distro, installed="autossh")
    assert (tmp_path / "sudo.log").read_text().splitlines() == [
        "apt-get update -qq", "apt-get install -y python3-venv libnotify-bin netcat-openbsd proxychains4"
    ]


def test_no_user_session_stops_before_install(tmp_path):
    result = install(tmp_path, "arch", session="no", check=False)
    assert result.returncode != 0
    assert "systemd --user" in result.stderr
    assert not (tmp_path / "sudo.log").exists()
    assert not (tmp_path / "main").exists()
