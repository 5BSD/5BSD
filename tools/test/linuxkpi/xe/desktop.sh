#!/bin/sh
# Isolate Plasma from the user's settings, session bus and autostart files.
set -eu
umask 077
ulimit -c 0
here=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
[ "$(id -u)" -ne 0 ] || { echo "Use an unprivileged video group account."; exit 1; }
case "${1-}" in
--session)
    case "$HOME" in "$here"/desktop.*) ;; *) exit 2 ;; esac
    [ "$XDG_RUNTIME_DIR" = "$HOME/run" ] || exit 2
    cd "$HOME"
    qdbus6 org.kde.KWin /KWin supportInformation >kwin-info
    kscreen-doctor -o >outputs
    plasmashell >plasma.log 2>&1 &
    shell=$!
    trap 'kill "$shell" 2>/dev/null || true' EXIT
    n=0
    while [ "$n" -lt 25 ]; do
        kill -0 "$shell"
        if qdbus6 org.kde.plasmashell /PlasmaShell org.kde.PlasmaShell.evaluateScript \
          'print(desktops().length + " " + panels().length)' >shell-state 2>dbus.log &&
          grep -Eq '^[1-9][0-9]* [1-9][0-9]*' shell-state; then
            break
        fi
        n=$((n+1))
        sleep 1
    done
    [ "$n" -lt 25 ]
    glxinfo -B >glx-info
    sleep 3
    kill -0 "$shell"
    kquitapp6 plasmashell
    wait "$shell"
    trap - EXIT
    touch completed
    exit
    ;;
--virtual) ;;
*) echo "usage: $0 --virtual" >&2; exit 2 ;;
esac
kldstat -q -n xe.ko || { echo "Xe must already be loaded."; exit 1; }
[ -x /usr/local/lib/libexec/kactivitymanagerd ] ||
    [ -x "$here/kde-root/usr/local/lib/libexec/kactivitymanagerd" ] ||
    { echo "Missing plasma6-kactivitymanagerd."; exit 1; }
work=$(mktemp -d "$here/desktop.XXXXXXXX")
echo "Logs in $work"
export HOME=$work XDG_RUNTIME_DIR=$work/run XDG_CONFIG_HOME=$work/config
export XDG_CACHE_HOME=$work/cache XDG_DATA_HOME=$work/data XDG_STATE_HOME=$work/state
export XDG_SESSION_TYPE=wayland XDG_CURRENT_DESKTOP=KDE KDE_FULL_SESSION=true
unset DISPLAY WAYLAND_DISPLAY DBUS_SESSION_BUS_ADDRESS
mkdir -m 700 "$XDG_RUNTIME_DIR" "$XDG_CONFIG_HOME" "$XDG_DATA_HOME" "$XDG_CACHE_HOME" "$XDG_STATE_HOME"
cd "$work"
if [ ! -x /usr/local/lib/libexec/kactivitymanagerd ]; then
    kde=$here/kde-root/usr/local
    export LD_LIBRARY_PATH=$kde/lib QT_PLUGIN_PATH=$kde/lib/qt6/plugins
    mkdir -p "$XDG_DATA_HOME/dbus-1/services"
    sed "s|Exec=/usr/local/|Exec=$kde/|" "$kde/share/dbus-1/services/org.kde.ActivityManager.service" >"$XDG_DATA_HOME/dbus-1/services/org.kde.ActivityManager.service"
fi
# No splash service runs in this isolated session. Avoid launching a waiter
# that survives KWin and causes timeout(1) to wait for a stray descendant.
mkdir -p "$XDG_DATA_HOME/dbus-1/services"
printf '%s\n' '[D-BUS Service]' 'Name=org.kde.KSplash' 'Exec=/usr/bin/false' \
    >"$XDG_DATA_HOME/dbus-1/services/org.kde.KSplash.service"
export PULSE_SERVER=unix:$XDG_RUNTIME_DIR/pulse/native
timeout -k 5 55 dbus-run-session -- kwin_wayland "$1" --xwayland --no-lockscreen \
    --exit-with-session "$here/desktop.sh --session" >session.log 2>&1
test -f completed
for output in kwin-info glx-info; do
    grep -Fq 'OpenGL renderer string: Mesa Intel(R) Graphics (LNL)' "$output" ||
        { echo "Lunar Lake hardware rendering missing in $output"; exit 1; }
done
cat shell-state
grep -E 'Compositing Type|OpenGL renderer string' kwin-info glx-info
