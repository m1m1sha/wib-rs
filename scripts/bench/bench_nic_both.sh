#!/bin/sh
set -eu
script_dir=$(CDPATH= cd -P "$(dirname "$0")" && pwd)
root=$(CDPATH= cd -P "$script_dir/../.." && pwd)
python=${PYTHON:-python}
duration=${WIB_DURATION:-300}
port=${WIB_PORT:-9997}
"$python" "$script_dir/bench_nic.py" "${WIB_EXE:-$root/target/release/wib.exe}" wib wibFB "$duration" "$port"
"$python" "$script_dir/bench_nic.py" "${WIB_REFERENCE_EXE:-$root/WinIPBroadcast.exe}" WinIPBroadcast cFB "$duration" "$port"
