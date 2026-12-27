#!/bin/bash
# Shows a warning until the charger is in. Changes nothing in the lab.
T="PLUG IN THE CHARGER"; M="The laptop runs on battery. If it gets empty, the lab is cut off."
on() { [ "$(cat /sys/class/power_supply/BAT*/status | head -1)" = Discharging ]; }
on || exit 0
notify-send -u critical -a Pandemonium "$T" "$M"
command -v zenity >/dev/null && { zenity --warning --title="$T" --width=520 --text="<span size='xx-large' weight='bold'>$T</span>\n\n$M\n\nThis window closes by itself when the charger is in." & z=$!; while on && kill -0 $z 2>/dev/null; do sleep 3; done; kill $z 2>/dev/null; }
exit 0
