#!/bin/sh
# Installs chatum for the current user and runs the daemon in the background.
# Every running chatumd of this user is stopped first, whatever its version.
#   ./install.sh          install, or replace an older version
#   ./install.sh remove   uninstall
# The ID, contacts and history in ~/.local/share/chatum stay in both cases.
set -eu
os=@OS@
arch=@ARCH@
bin=$HOME/.local/bin
config=${XDG_CONFIG_HOME:-$HOME/.config}
unit=$config/systemd/user/chatumd.service
autostart=$config/autostart/chatumd.desktop

shells="$HOME/.bashrc $HOME/.zshrc $HOME/.shrc"
mark="# added by chatum"

fail() { echo "$*" >&2; exit 1; }
systemd() { systemctl --user show-environment > /dev/null 2>&1; }

# Prints the other lines of the crontab.
other_jobs() { crontab -l 2> /dev/null | grep -vF "$mark" || true; }

# Removes our line from a file. The file is replaced only by a complete new one, so nothing is lost
# on a full disk. It may be a link.
without_mark() {
    real=$(readlink -f "$1") || return 1
    new=$real.chatum.$$
    if cp -p "$real" "$new" && { grep -vF "$mark" "$real" > "$new" || [ $? = 1 ]; } &&
        mv -f "$new" "$real"; then
        return 0
    fi
    rm -f "$new"
    return 1
}

running() {
    if [ "$os" = FreeBSD ]; then
        ps -x -U "$(id -u)" -o pid= -o stat= -o comm= |
            while read -r pid stat name; do
                case "$stat $name" in
                    Z*) ;;
                    *" chatumd") echo "$pid" ;;
                esac
            done
        return
    fi
    for p in /proc/[0-9]*; do
        # A process that has ended but is still listed has no exe.
        if [ -O "$p" ] && [ "$(cat "$p/comm" 2> /dev/null)" = chatumd ] &&
            readlink "$p/exe" > /dev/null 2>&1; then
            echo "${p#/proc/}"
        fi
    done
}

# Asks first, so that the database is closed properly, then kills.
stop_all() {
    for signal in TERM KILL; do
        pids=$(running)
        [ -n "$pids" ] || return 0
        echo "Stopping the running chatumd:" $pids
        kill -s $signal $pids 2> /dev/null || true
        n=0
        while [ $n -lt 10 ] && [ -n "$(running)" ]; do
            sleep 1
            n=$((n + 1))
        done
    done
    [ -z "$(running)" ] || fail "The running chatumd cannot be stopped."
}

cd "$(dirname "$0")"
[ "$(id -u)" != 0 ] || fail "Run this as the user who will chat, without sudo."

if [ "${1:-}" = remove ]; then
    if systemd; then systemctl --user disable --now chatumd 2> /dev/null || true; fi
    stop_all
    for f in $shells; do
        if grep -qF "$mark" "$f" 2> /dev/null; then
            without_mark "$f" || echo "Cannot change $f, remove the line \"$mark\" yourself." >&2
        fi
    done
    if [ "$os" = FreeBSD ] && crontab -l 2> /dev/null | grep -qF "$mark"; then
        other_jobs | crontab -
    fi
    rm -f "$bin/chatum" "$bin/chatumd" "$unit" "$autostart"
    if systemd; then systemctl --user daemon-reload; fi
    echo "Removed. Your ID, contacts and history are still in ~/.local/share/chatum."
    exit 0
fi
[ $# = 0 ] || fail "Use: ./install.sh [remove]"

[ "$(uname -s)" = "$os" ] || fail "This archive is for $os, this computer runs $(uname -s)."
[ "$(uname -m)" = "$arch" ] || fail "This archive is for $arch, this computer is $(uname -m)."
./chatum version > /dev/null || fail "chatum does not run here. It needs @NEEDS@."

if systemd; then systemctl --user stop chatumd 2> /dev/null || true; fi
stop_all

mkdir -p "$bin"
for f in chatum chatumd; do
    cp "$f" "$bin/.$f.new"
    chmod 755 "$bin/.$f.new"
    mv -f "$bin/.$f.new" "$bin/$f"
done
echo "Installed $("$bin/chatum" version) into $bin."

if systemd; then
    mkdir -p "$(dirname "$unit")"
    cp chatumd.service "$unit"
    rm -f "$autostart"
    systemctl --user daemon-reload
    systemctl --user enable chatumd
    systemctl --user restart chatumd
    sleep 2
    systemctl --user is-active --quiet chatumd ||
        fail "The daemon does not run, see: journalctl --user -u chatumd"
    if loginctl enable-linger 2> /dev/null ||
        { [ -t 0 ] && echo "Your password is needed to start chatumd with the computer." &&
            sudo loginctl enable-linger "$(id -un)"; }; then
        echo "It starts with the computer and keeps running after logout."
    else
        echo "It stops when you log out. To keep it running: sudo loginctl enable-linger $(id -un)"
    fi
else
    log=$HOME/.local/share/chatum/chatumd.log
    mkdir -p "$(dirname "$log")" "$(dirname "$autostart")"
    chmod 700 "$(dirname "$log")"
    nohup "$bin/chatumd" > "$log" 2>&1 < /dev/null &
    pid=$!
    sleep 2
    kill -0 "$pid" 2> /dev/null || { cat "$log" >&2; fail "The daemon does not run."; }
    printf '[Desktop Entry]\nType=Application\nName=chatumd\nExec="%s"\nNoDisplay=true\n' \
        "$bin/chatumd" > "$autostart"
    if [ "$os" = FreeBSD ]; then
        { other_jobs; echo "@reboot \"$bin/chatumd\" >> \"$log\" 2>&1 $mark"; } | crontab -
        echo "The daemon runs now and starts with the computer (see crontab -l)."
    else
        echo "There is no systemd for this user. The daemon runs now and starts when you log in to a desktop."
        echo "On a computer without a desktop add this line with crontab -e:  @reboot $bin/chatumd"
    fi
fi

case ":$PATH:" in
    *":$bin:"*) echo "Open the chat with: chatum" ;;
    *)
        for f in $shells; do
            if [ -e "$f" ] && ! grep -qF "$mark" "$f"; then
                printf '\nexport PATH="$HOME/.local/bin:$PATH" %s\n' "$mark" >> "$f"
            fi
        done
        echo "Open the chat in a new terminal with: chatum   (or here: $bin/chatum)"
        ;;
esac
other=$(command -v chatum || true)
if [ -n "$other" ] && [ "$other" != "$bin/chatum" ]; then
    echo "Note: there is another chatum in $other, remove it." >&2
fi
