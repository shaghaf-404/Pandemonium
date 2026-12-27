#!/bin/bash
# Opens the live wall with its own look (large font); the normal terminal keeps its settings.
pgrep -f 'live/wall.sh' >/dev/null && { notify-send "Pandemonium" "The demo screen is already open. Alt+Tab shows it" 2>/dev/null; exit 0; }
export XDG_CONFIG_HOME=~/pandemonium/live/look GSETTINGS_BACKEND=keyfile; mkdir -p $XDG_CONFIG_HOME
s() { gsettings set org.gnome.Ptyxis "$1" "$2"; }
s default-columns 190; s default-rows 46; s use-system-font false; s font-name "Adwaita Mono ${FONT:-13}"; s restore-session false; s restore-window-size false; s interface-style dark; s audible-bell false; s prompt-on-close false
F=$(python3 -c "
import gi; gi.require_version('Gdk','4.0'); from gi.repository import Gdk
m=Gdk.Display.open(None).get_monitors(); print(max(8,int(14*min(x.get_geometry().height for x in m)/1080)))" 2>/dev/null)   # smaller letters on a smaller projector
s font-name "Adwaita Mono ${FONT:-${F:-14}}"
exec ptyxis --standalone --fullscreen -T "Pandemonium live wall" -- bash ~/pandemonium/live/wall.sh
