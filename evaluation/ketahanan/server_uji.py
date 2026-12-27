"""Server aplikasi untuk pengujian (database uji, Telegram tiruan, tanpa scheduler).

Dipanggil oleh uji_ketahanan.py:  python server_uji.py <port> <file_pid> [database_url]
"""
import os
import sys

import lingkungan as L

port, pid_file = int(sys.argv[1]), sys.argv[2]
L.siapkan_env(sys.argv[3] if len(sys.argv) > 3 else L.DB_URL)
m, _ = L.muat_aplikasi()
with open(pid_file, 'w') as f:
    f.write(str(os.getpid()))
m.app.run(host='127.0.0.1', port=port, threaded=True, debug=False)
