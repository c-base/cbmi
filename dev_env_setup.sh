#!/bin/bash
set -euo pipefail

if [[ -n "${BASH_SOURCE[0]:-}" ]]; then
    cd "$(dirname "${BASH_SOURCE[0]}")"
elif [[ ! -f manage.py || ! -f cbmi/settings.py ]]; then
    # Keep supporting the original bootstrap command piped to bash.
    git clone https://github.com/c-base/cbmi.git cbmi
    cd cbmi
fi

git submodule update --init --recursive
"${PYTHON:-python3.13}" -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
echo "In $(pwd), run 'source .venv/bin/activate' and 'python -m pytest'."
