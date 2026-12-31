#!/bin/sh
# PON / WAN link drop & recovery event logger (event-driven, no polling)
# Invoked by /etc/hotplug.d/zte-pon/99-drop-alert and /etc/hotplug.d/iface/99-drop-alert
LOG=/etc/pon-link-events.log
SINCE=/var/run/pon-link-down-since
MAX=50

kind="$1"
detail="$2"
olt="${3:-}"

[ -n "$kind" ] || exit 0

ts="$(date '+%Y-%m-%d %H:%M:%S')"
now="$(date +%s)"
dur="-"

case "$kind" in
	*_down|*ifdown*)
		echo "$now" > "$SINCE"
		;;
	*_up|*ready*)
		if [ -r "$SINCE" ]; then
			start="$(cat "$SINCE" 2>/dev/null)"
			rm -f "$SINCE"
			case "$start" in
				''|*[!0-9]*) ;;
				*)
					elapsed=$((now - start))
					[ "$elapsed" -ge 0 ] || elapsed=0
					if [ "$elapsed" -ge 3600 ]; then
						dur="$((elapsed / 3600))h $(((elapsed % 3600) / 60))m"
					elif [ "$elapsed" -ge 60 ]; then
						dur="$((elapsed / 60))m $((elapsed % 60))s"
					else
						dur="${elapsed}s"
					fi
					;;
			esac
		fi
		;;
esac

line="$ts|$kind|$detail|$dur|$olt"
echo "$line" >> "$LOG"

n="$(wc -l < "$LOG" 2>/dev/null)"
[ "${n:-0}" -gt "$MAX" ] && {
	tail -n "$MAX" "$LOG" > "$LOG.tmp" && mv "$LOG.tmp" "$LOG"
}

exit 0
