export TRIAGE="${TRIAGE:-$HOME/pwnbench}"
export TRIAGE_VENV="${TRIAGE_VENV:-$HOME/.ctf-venv}"

alias tri='cd "$TRIAGE"'
alias tri-act='source "$TRIAGE_VENV/bin/activate"'
alias tri-py='"$TRIAGE_VENV/bin/python"'
alias tri-pip='"$TRIAGE_VENV/bin/pip"'

tri-install() { "$TRIAGE_VENV/bin/pip" install -r "$TRIAGE/requirements-web.txt" "unicorn==2.1.4"; }

triage() { ( cd "$TRIAGE" && "$TRIAGE_VENV/bin/python" main.py "$@" ); }
triage-serve() { triage "$@"; }
triage-server() { triage "$@"; }
triage-sync() { tri-install; }

autopwn() { ( cd "$TRIAGE" && "$TRIAGE_VENV/bin/python" -m triage_web.autopwn "$(realpath -- "${1:?usage: autopwn ./binary [args]}")" "${@:2}" ); }

pwnit() { "$TRIAGE_VENV/bin/pwn" template "${1:?usage: pwnit ./binary}" > exploit.py && chmod +x exploit.py && echo "wrote ./exploit.py"; }
