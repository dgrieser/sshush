give_up() {
    echo "ERROR: ${1}" 1>&2
    exit 255
}
pause() {
    sleep 0.2 2> /dev/null || sleep 1
}
if command -v tmux > /dev/null 2>&1; then
    kind=tmux
elif command -v screen > /dev/null 2>&1; then
    kind=screen
else
    echo "sshush: neither tmux nor screen on $(hostname), the command runs directly" 1>&2
    "${SHELL:-/bin/sh}" -c "$(print_command)" < /dev/null
    exit "$?"
fi
umask 077
cache="${HOME}/.cache/sshush"
dir="${cache}/${id}"
case "${dir}" in
    *"'"*) give_up "cannot work in ${dir}" ;;
esac
mkdir -p "${cache}" && mkdir "${dir}" || exit 255
print_command > "${dir}/command"
: > "${dir}/output"
# the exit status appears only after tee wrote the last of the output
cat > "${dir}/run" <<'RUN'
dir=$1
echo "$$" > "${dir}/pid"
{ "${SHELL:-/bin/sh}" -c "$(cat "${dir}/command")" < /dev/null 2>&1; echo "$?" > "${dir}/status.new"; } | tee -a "${dir}/output"
mv "${dir}/status.new" "${dir}/status"
RUN
case "${kind}" in
    tmux)
        # a call at the same moment may make the session first: then it is there
        tmux has-session -t "=${session}" 2> /dev/null || tmux new-session -d -s "${session}" 2> /dev/null \
            || tmux has-session -t "=${session}" || { rm -rf -- "${dir}"; give_up "no tmux session ${session}"; }
        tmux new-window -d -t "=${session}:" -n sshush "sh '${dir}/run' '${dir}'" \
            || { rm -rf -- "${dir}"; give_up "no window in the tmux session ${session}"; }
        ;;
    screen)
        has_screen() {
            screen -ls 2> /dev/null | grep -q "^[[:space:]]*[0-9][0-9]*\.${session}[[:space:]]"
        }
        # screen makes a second session of the same name without a word: one
        # call at a time looks and makes it. The lock is a file the shell itself
        # creates (set -C: only if it is not there); mkdir is not safe for this
        # everywhere, the one of uutils lets several calls win.
        tries=0
        until ( set -C; : > "${cache}/session.lock" ) 2> /dev/null; do
            tries=$(( tries + 1 ))
            if [ "${tries}" -ge 50 ]; then
                # one left by a call that was killed is older than a minute
                if [ -n "$(find "${cache}/session.lock" -mmin +1 2> /dev/null)" ]; then
                    rm -f -- "${cache}/session.lock"
                    tries=0
                    continue
                fi
                rm -rf -- "${dir}"
                give_up "another call is making the screen session ${session}: try again"
            fi
            pause
        done
        if ! has_screen; then
            screen -dmS "${session}"
            # it comes back before the session is there: the next call must see it
            tries=0
            until has_screen; do
                tries=$(( tries + 1 ))
                [ "${tries}" -lt 25 ] || break
                pause
            done
        fi
        rm -f -- "${cache}/session.lock"
        # a session that was just made needs a moment before it takes commands
        tries=0
        until screen -S "${session}" -X screen -t sshush sh "${dir}/run" "${dir}" > /dev/null 2>&1; do
            tries=$(( tries + 1 ))
            [ "${tries}" -lt 25 ] || { rm -rf -- "${dir}"; give_up "no window in the screen session ${session}"; }
            pause
        done
        ;;
esac
echo "sshush: ${kind} session ${session}, result in ${dir}" 1>&2

offset=0
emit() {
    size=$(wc -c < "${dir}/output")
    [ "${size}" -gt "${offset}" ] || return 0
    tail -c "+$(( offset + 1 ))" "${dir}/output" | head -c "$(( size - offset ))"
    offset=${size}
}
looks=0
while [ ! -f "${dir}/status" ]; do
    emit
    looks=$(( looks + 1 ))
    if [ "$(( looks % 10 ))" -eq 0 ]; then
        if [ ! -f "${dir}/pid" ]; then
            [ "${looks}" -lt 50 ] || give_up "the command did not start in the ${kind} session ${session}"
        elif ! kill -0 "$(cat "${dir}/pid")" 2> /dev/null; then
            # the command may have ended between the look at the status and this one
            [ ! -f "${dir}/status" ] || break
            emit
            give_up "the command is gone and left no exit status (was its window closed?)"
        fi
    fi
    pause
done
emit
status=$(cat "${dir}/status")
exit "${status:-255}"
