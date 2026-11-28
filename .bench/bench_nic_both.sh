#!/bin/bash
cd "D:/coder/wib-rs"
echo "=== WIB 300s ==="
python .bench/final_bench.py "./target/release/wib.exe" wib wibFB 300 9997 2>&1
echo "=== C 300s ==="
python .bench/final_bench.py "./WinIPBroadcast.exe" WinIPBroadcast cFB 300 9997 2>&1
echo "=== ALL DONE ==="
