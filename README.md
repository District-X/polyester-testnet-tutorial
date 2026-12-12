# Tutorial Polyester Testnet — Market Maker Bot di Subaccount lewat Termux

Tutorial ini ditulis berdasarkan praktik langsung yang terverifikasi di Polyester testnet: setup subaccount, pendaftaran API key, preview order, pembelian inventaris, dry-run, dan sesi live pertama bot — semuanya dijalankan dari HP lewat Termux, tanpa browser untuk operasi harian.

Semua dana di tutorial ini adalah **paper asset testnet**. Tidak ada dana asli yang bergerak.

## Peringatan keamanan — baca dulu

- **Private key tidak boleh dibagikan ke siapa pun**, dalam bentuk apa pun: jangan ditempel di chat, jangan di-screenshot, jangan diunggah ke repo. Skrip di tutorial ini tidak pernah mencetak private key; file-nya tersimpan mode `600` di Termux kamu dan hanya dibaca skrip saat menandatangani request.
- Yang didaftarkan ke Polyester hanya **public key**. Periksa public key karakter per karakter sebelum mendaftarkannya, dan pastikan scope-nya subaccount bot, bukan Main Account.
- Bot memakai **dua API key yang sengaja berbeda**:
  - **Key Main Account** (key klaim): untuk klaim harian dan baca status. Dibuat terpisah, tidak dipakai bot.
  - **Key subaccount** (key bot): hanya Spot Trading Write + Balances Read, sisanya None. Tanpa klaim, tanpa swap, tanpa transfer, tanpa withdraw. Kalau key ini bocor, kerusakannya terbatas pada trading paper asset di subaccount itu.
- Jangan pernah memakai key atau wallet mainnet untuk bot ini.
- Market making menggerus ekuitas paper lewat fee: strategi ini mengejar volume testnet, bukan profit. Ekuitas subaccount akan menyusut perlahan dan ditopang klaim harian.

## Yang dibutuhkan

- Akun Polyester testnet yang sudah login dengan wallet EVM yang kompatibel dan punya paper asset di Main Account.
- HP Android dengan Termux dan Python 3.
- Koneksi internet rumahan/seluler. API Polyester menolak IP datacenter/VPS (HTTP 403 Cloudflare) — bot harus jalan dari HP atau koneksi rumah, bukan server cloud.
- File skrip dari repo ini: `generate_bot_key.py`, `polyester_bot.py`, `polyester_daily.py`. Semua Python murni, tanpa instalasi paket tambahan.

## Gambaran alur

Setup sekali di browser (subaccount + key + policy + pendanaan), sesudah itu harian cukup satu perintah di Termux. Browser tidak dibuka lagi untuk operasi bot.

---

## Langkah 1 — Buat subaccount

Di UI Polyester, buka menu **Subaccounts** dan buat subaccount baru khusus bot, misalnya diberi nama `Market Maker Bot`. Catat **ID subaccount**-nya. Semua dana dan order bot terisolasi di subaccount ini; saldo Main Account tidak tersentuh bot.

## Langkah 2 — Danai subaccount

Transfer internal dari Main Account ke subaccount bot, misalnya **1.000 USDT**. Pastikan dana masuk ke saldo **Trading** subaccount (order spot membelanjakan saldo Trading, bukan Funding). Verifikasi nanti lewat bacaan saldo di Langkah 8.

## Langkah 3 — Generate keypair bot di Termux

Unduh file skrip dari repo ini ke folder Download HP, lalu di Termux:

```
cd ~/storage/downloads
```
Tekan Enter sesudah menempel perintah ini.

```
python3 generate_bot_key.py
```
Tekan Enter sesudah menempel perintah ini.

Output-nya hanya **public key** (64 karakter hex). Private key tersimpan otomatis di `~/.bot-private-key` (mode 600) dan tidak pernah ditampilkan. Skrip menolak jalan kalau file itu sudah ada, supaya key lama tidak tertimpa tidak sengaja. Salin public key-nya.

Catatan: jalankan bot di sesi Termux terpisah dari proses lain yang sedang berjalan di HP (misalnya node validator). Buat sesi baru supaya tidak mengganggu tugas yang sedang berjalan di Termux.

## Langkah 4 — Daftarkan public key

Di UI Polyester, buka **API Keys** dan daftarkan public key dari Langkah 3 (Bring Your Own Key). Pilihan yang menentukan:

- **Scope: subaccount bot** yang dibuat di Langkah 1 — bukan Main Account.
- Beri label yang jelas, misalnya `Muse Bot`, supaya tidak tertukar dengan key Main.
- Catat **Key ID** yang diberikan (`ak_...`). Key ID bukan rahasia; private key tetap di HP.

## Langkah 5 — Policy key bot

Key yang baru terdaftar **belum punya izin apa pun**. Tanpa policy, semua panggilan ditolak server dengan `API_KEY_POLICY_REQUIRED`. Buka key bot di daftar API Keys, masuk layar izinnya, dan set persis:

- Spot Trading → **Write**
- Balances → **Read**
- Sisanya **None** semua: Outgoing Internal Transfers, External Withdrawals, Address Book, Account Activity, Swap, Convert Dust, Claim Daily Reward, dan seluruh Account Permissions.
- IP whitelist biarkan kosong (IP HP berubah-ubah).

Tekan **Save Changes** sampai tidak ada perubahan belum tersimpan. Perubahan izin berlaku dalam ±215 detik; tunggu ±4 menit sebelum menguji.

Hati-hati jangan mengedit key yang salah: pastikan Key ID di layar adalah key bot yang baru dibuat hari ini, bukan key Main lama.

## Langkah 6 — Policy subaccount

Izin efektif adalah irisan policy key dan policy subaccount — keduanya harus mengizinkan trading. Di tab **Permissions** subaccount bot, pastikan:

- Spot Trading → **Write**
- Trading Status → **Active**
- External Withdrawals → **None**

Tanpa policy subaccount yang mengizinkan trading, subaccount terkunci read-only walau policy key sudah benar.

## Langkah 7 — Siapkan skrip bot

Pastikan tiga file skrip ada di `~/storage/downloads`, lalu set Key ID bot di sesi Termux Polyester:

```
export POLYESTER_BOT_KEY_ID=ak_YOUR_BOT_KEY_ID
```
Tekan Enter sesudah menempel perintah ini. Ganti `ak_YOUR_BOT_KEY_ID` dengan Key ID dari Langkah 4. Export ini hidup selama sesi Termux tidak mati.

Untuk skrip harian (saldo/order), kredensial yang sama dipakai lewat dua variabel:

```
export POLYESTER_API_KEY_ID=ak_YOUR_BOT_KEY_ID
```
Tekan Enter sesudah menempel perintah ini.

```
export POLYESTER_API_PRIVATE_KEY=$(cat ~/.bot-private-key)
```
Tekan Enter sesudah menempel perintah ini. Private key dibaca dari file dan tidak tampil di layar.

Cek saldo subaccount untuk memastikan pendanaan Langkah 2 sudah di Trading:

```
python3 polyester_daily.py balances
```
Tekan Enter sesudah menempel perintah ini. Yang diharapkan: USDT tampil di kolom TRADING dan AVAILABLE, FUNDING 0.

## Langkah 8 — Preview: uji tanpa membuat order

```
python3 polyester_bot.py preview
```
Tekan Enter sesudah menempel perintah ini.

Preview membuktikan empat hal tanpa membuat order apa pun: key terauthentikasi, policy terpasang, scope subaccount benar, dan bentuk order limit diterima server. Hasil yang diharapkan untuk sisi BUY: `"admissible": true`.

Sisi SELL pada tahap ini wajar ditolak `INSUFFICIENT_FUNDS` karena subaccount baru punya USDT, belum punya aset dasar (BTC) untuk dijual. Itu bukan error — itu inventaris yang belum dibeli, diselesaikan di Langkah 9.

Kalau yang muncul `API_KEY_POLICY_REQUIRED`, policy key bot belum menempel: ulangi Langkah 5 pada key yang benar, simpan, tunggu ±4 menit, lalu preview lagi.

## Langkah 9 — Beli inventaris sisi jual

Market maker butuh dua sisi: USDT untuk bid, BTC untuk ask. Beli inventaris BTC secukupnya, misalnya $100, bertahap preview dulu:

```
python3 polyester_daily.py preview-buy BTC-USDT --usd 100
```
Tekan Enter sesudah menempel perintah ini. Lanjutkan hanya kalau `"admissible": true`.

```
python3 polyester_daily.py buy BTC-USDT --usd 100 --confirm
```
Tekan Enter sesudah menempel perintah ini.

Kalau perintah buy timeout atau error jaringan, **jangan jalankan ulang** — outcome-nya belum diketahui; cek dulu lewat saldo dan daftar order. Sesudah sukses, ulangi preview Langkah 8: kedua sisi sekarang harus `admissible: true` dan ditutup baris `PREVIEW PASS`.

## Langkah 10 — Dry-run

```
python3 polyester_bot.py run
```
Tekan Enter sesudah menempel perintah ini.

Dry-run membaca orderbook dan saldo, menghitung quote dua sisi, dan menjalankan preview — tanpa menempatkan order dan tanpa menyentuh dead-man switch. Lanjutkan ke live hanya kalau kedua preview `admissible= True`.

## Langkah 11 — Sesi live pertama (kecil)

Mulai dari batas kecil untuk membuktikan mekaniknya, bukan mengejar volume:

```
python3 polyester_bot.py run --live --minutes 5 --max-orders 20
```
Tekan Enter sesudah menempel perintah ini. Sesi berjalan di foreground beberapa menit; biarkan Termux terbuka dan jangan digeser dari recent apps.

Selama sesi, bot:

1. Melewati gerbang preview dua sisi sebelum order pertama.
2. Meng-arm dead-man switch 60 detik dan me-refresh-nya selama sesi — kalau proses mati, order terbuka dibatalkan server dalam 60 detik.
3. Menempatkan order limit post-only dua sisi ($25/sisi, spread 20 bps secara default) dan me-requote tiap ±10 detik dengan membatalkan ordernya sendiri (prefix `mm-`). Pair tidak di-requote sebelum order lamanya terkonfirmasi hilang, dan orderbook yang spread-nya terlalu lebar, depth-nya terlalu tipis, atau midpoint-nya melompat terlalu jauh dilewati.
4. Berhenti pada batas menit/jumlah order atau 5 error, lalu membatalkan order sendiri. Dead-man switch hanya di-disarm sesudah order sendiri terkonfirmasi bersih (pembacaan open orders dipaginasi); bila tidak terkonfirmasi, switch dibiarkan ter-arm dan output mengatakannya.

Ctrl+C aman untuk berhenti di tengah: cleanup yang sama tetap dijalankan.

## Langkah 12 — Verifikasi sesudah sesi

```
python3 polyester_daily.py balances
```
Tekan Enter sesudah menempel perintah ini.

```
python3 polyester_daily.py orders
```
Tekan Enter sesudah menempel perintah ini.

Yang diharapkan: `No open orders.` dan saldo berubah hanya sebesar fill serta fee sesi itu. Fill parsial kecil adalah hasil normal sesi pertama.

## Rutinitas harian

Setiap menjalankan rutinitas harian, pastikan Termux tetap hidup/menyala: aktifkan `termux-wake-lock`, aktifkan background data, dan matikan penghemat baterai untuk Termux. Setelah menyelesaikan rutinitas harian, penghemat baterai bisa dihidupkan kembali.

```
termux-wake-lock
```
Tekan Enter sesudah menempel perintah ini, sekali saja sebelum sesi pertama.

Sesudah setup sekali ini, harian hanya satu perintah per sesi di sesi Termux Polyester:

```
python3 polyester_bot.py run --live --minutes 60 --max-orders 3600 --inventory-frac 0.4
```
Tekan Enter sesudah menempel perintah ini, lalu biarkan bot bekerja sendiri sampai batasnya tercapai.

Klaim harian paper asset dikerjakan terpisah dari Main Account; hasil klaim bisa ditransfer berkala ke subaccount untuk menopang ekuitas bot. Browser tidak diperlukan untuk operasi bot.

## Kenapa versi pertama hanya BTC-USDT

Bot versi pertama ini sengaja hanya mengerjakan satu pair, **BTC-USDT**. Itu titik mulai, bukan tujuan akhir.

Alasannya: mekaniknya harus terbukti aman dulu sebelum diperluas — gerbang preview dua sisi, requote dengan membatalkan order sendiri, dead-man switch, dan cleanup saat sesi berhenti. Satu pair berarti satu inventaris dua sisi (USDT untuk bid, BTC untuk ask), jadi saat ada yang salah, penyebabnya mudah diaudit: saldo, order, dan fill semuanya menunjuk ke satu pasar yang sama. Menambah pair sebelum mekanik itu terbukti hanya memperbanyak tempat kesalahan bisa bersembunyi.

Jangan berhenti di satu pair. Satu pair membuat seluruh risiko inventaris menumpuk di satu aset: kalau sisi jual terus ter-fill, inventaris BTC terkuras dan sesi tidak bisa lagi quoting dua sisi sampai inventaris diseimbangkan ulang. Volume juga hanya datang dari satu orderbook.

Peta jalan pengembangannya adalah multi-pair dengan alokasi ekuitas:

- **BTC 50%**
- **SOL 12,5%**
- **ETH 12,5%**
- **XRP 12,5%**
- **BONK 12,5%**

Setiap pair memegang inventaris dua sisinya sendiri di dalam anggaran bersama dari ekuitas subaccount, sehingga satu aset yang terkuras tidak menghentikan pair lain dan volume tersebar ke beberapa orderbook. Naik ke tahap itu hanya sesudah sesi satu pair terbukti bersih berulang kali — bukan sebagai langkah pertama.

Tahap itu sekarang sudah terwujud di bot versi ini dan terbukti live: kelima pair quoting bersamaan dalam satu sesi. Tiga mekanik tambahan yang membuatnya bisa jalan tanpa campur tangan manual:

- **Auto-inventory** — saat sesi live mulai, bot membeli inventaris aset dasar tiap pair sampai target bobotnya (preview dulu tiap beli, ada cap per beli dan total). Kamu tidak perlu membeli inventaris tiap pair satu per satu.
- **Auto-rebalance** — pair yang inventarisnya melebihi target bobot dijual kelebihannya di awal sesi, sehingga USDT untuk sisi BUY pulih. Ini penting sesudah sesi panjang saat harga turun: fill BUY menumpukkan inventaris dan menguras USDT sampai tidak cukup untuk satu order beli pun, dan tanpa rebalance bot menolak start.
- **Pair yang gagal dilewati** — pair yang tidak dikenal, nonaktif, orderbook-nya kosong, atau preview-nya ditolak dilewati dengan alasan tercetak; sesi tetap berjalan di pair yang lolos, bukan batal seluruhnya.

Sesi multi-pair pertama yang terbukti memasang 1.013 order dalam 60 menit dan berhenti bersih oleh batas waktu, dengan baris `skip ... insufficient available` sesekali di sisi BUY — itu perilaku yang dirancang, bukan kegagalan.

## Parameter bot

- `--pairs` — daftar pair berbobot, default `BTC-USDT:50,SOL-USDT:12.5,ETH-USDT:12.5,XRP-USDT:12.5,BONK-USDT:12.5`.
- `--symbol` — jalan pintas satu pair, menimpa `--pairs`.
- `--notional` — USD per sisi per pair, default `25`.
- `--inventory-frac` — porsi alokasi bobot yang dipegang sebagai inventaris aset dasar, default `0.65`. Turunkan (mis. `0.4`) bila USDT sempit, supaya sisa USDT cukup menampung order BUY semua pair sekaligus.
- `--max-inventory-buy` / `--max-inventory-total` — cap auto-inventory dan auto-rebalance, default `400` / `600`.
- `--no-auto-inventory` — matikan auto-inventory dan auto-rebalance.
- `--spread-bps` — spread total dalam basis point, default `20`.
- `--max-book-spread-bps` / `--min-book-depth-usd` / `--max-mid-jump-bps` — batas kewajaran orderbook: spread maksimum (default `500`), depth top-5 minimum per sisi dalam USD (default `25`), dan lompatan midpoint maksimum terhadap referensi sesi (default `1000`). Book yang melanggar dilewati, tidak di-quote dan tidak di-market-trade.
- `--minutes` — batas durasi sesi live, default `10`.
- `--interval` — jeda requote dalam detik, default `10`.
- `--max-orders` — batas jumlah order per sesi, default `40`.
- `--max-notional` — cap notional per sisi, default `50`; `--notional` tidak boleh melewatinya.
- `--live` — tanpa flag ini, `run` selalu dry-run.

Naikkan parameter bertahap sesudah sesi kecil terbukti bersih. Notional besar dengan inventaris tipis membuat satu sisi cepat habis dan sesi berhenti oleh error `INSUFFICIENT_FUNDS`.

## Masalah umum

- **`API_KEY_POLICY_REQUIRED`** — policy key bot belum ditempel atau belum efektif. Periksa Langkah 5 pada key yang benar (Key ID cocok), simpan, tunggu ±4 menit.
- **SELL `INSUFFICIENT_FUNDS` saat preview pertama** — inventaris aset dasar belum dibeli. Selesaikan Langkah 9.
- **HTTP 403 dari API** — bot dijalankan dari IP datacenter/VPS. Pindahkan ke HP atau koneksi rumahan.
- **Mengedit key yang salah** — key Main dan key bot punya Key ID berbeda dan izin yang sengaja berbeda. Selalu cocokkan Key ID di layar sebelum mengubah izin.
- **Sesi berhenti karena 5 error** — baca baris error terakhir di output; penyebab tersering inventaris satu sisi habis. Top-up inventaris atau kecilkan `--notional`.
- **`skip ... insufficient available` di tengah sesi** — bukan error fatal. Pembatalan order lama di server tidak seketika, jadi saldo order lama bisa masih ter-reserve sesaat saat order pengganti dipasang. Bot menunggu konfirmasi cancel selesai sebelum memasang pengganti (bila belum terkonfirmasi, pair dilewati satu siklus — tidak ditumpuk quote baru), dan bila satu sisi tetap ditolak `INSUFFICIENT_FUNDS`, sisi itu dilewati satu siklus sementara sisi lain tetap quoting. Sesi yang sehat berakhir karena batas menit/jumlah order, bukan karena error ini.
- **`cancel warning: ORDER_ALREADY_TERMINAL`** — jinak. Ordernya keburu fill (atau berakhir) sebelum perintah cancel sampai; itu tanda fill aktif, bukan kerusakan.
- **Transaksi bot tidak terlihat di Activity** — fill spot tidak tampil di tab Activity. Buka tab **Orders** dengan pemilih akun diarahkan ke subaccount bot; di sanalah riwayat order dan fill bot berada.
- **Preview SELL tidak admissible saat start** — inventaris aset dasar terlalu tipis untuk satu order jual. Bot menolak start dalam keadaan pincang; seimbangkan inventaris dulu (beli aset dasar secukupnya lewat Langkah 9), baru jalankan sesi.
- **Order menggantung sesudah proses mati** — dead-man switch membatalkannya dalam 60 detik. Verifikasi dengan perintah `orders` di Langkah 12.
- **HP mati di tengah sesi** — sama seperti proses mati: heartbeat berhenti, dead-man switch membatalkan order terbuka dalam 60 detik, inventaris tetap utuh di subaccount. Hidupkan HP, jalankan dry-run untuk melihat saldo terkini, lalu mulai sesi live lagi; auto-rebalance menyesuaikan inventaris dengan keadaan terakhir.
- **Semua preview BUY ditolak `INSUFFICIENT_FUNDS` saat start** — USDT terkuras fill sesi sebelumnya. Bot versi ini memperbaikinya sendiri lewat auto-rebalance di awal sesi live; dry-run menampilkan rencana `rebalance sells planned` sebelum apa pun dieksekusi.

## Catatan risiko

- Ini testnet: paper asset tidak bernilai uang. Jangan pernah memakai pola ini dengan dana asli tanpa memahami seluruh risikonya.
- Fee maker menggerus ekuitas sebanding volume; sesi panjang dengan spread rapat mempercepat gerusan itu.
- Inventaris bisa menumpuk di satu sisi saat harga bergerak satu arah; bot melewati sisi yang kehabisan saldo dan tetap quoting sisi lain, dan menyeimbangkan ulang inventaris di awal sesi berikutnya lewat auto-rebalance. Di tengah sesi tidak ada rebalance — penumpukan satu arah selama sesi panjang tetap mungkin.
- File private key wajib regular file milik pengguna sendiri dengan mode `600` dan bukan symlink; bot menolak membacanya bila tidak. Penandatanganan memakai backend Ed25519 `cryptography` yang constant-time bila terpasang (`pkg install python-cryptography` di Termux); tanpa itu dipakai fallback Python murni dengan ladder fixed-length yang tidak dijamin constant-time.
- Private key di HP adalah satu-satunya salinan. Kalau file `~/.bot-private-key` hilang, key harus dicabut di UI dan keypair baru dibuat dari Langkah 3.
