# CTFScout

**Single-file CLI untuk triase, analisis terarah, dan write-up otomatis soal CTF.**

CTFScout membantu membaca artefak challenge tanpa langsung menembakkan semua analisis. Pilih mode dan subkategori sesuai dugaan soal, lihat bukti yang dipakai, lalu simpan hasilnya sebagai laporan Markdown atau JSON.

> Fokus proyek ini adalah workflow analisis lokal untuk latihan CTF. Gunakan hanya pada file, target, dan layanan yang memang Anda miliki atau mendapat izin untuk diuji.

## Fitur utama

- Mode `triage` untuk mengenali tipe artefak sebelum analisis mendalam.
- Mode terarah untuk `crypto`, `stego`, `forensik`, `reverse`, `pwn`, dan `misc`.
- Subkategori crypto seperti Caesar, Atbash, Vigenere, Affine, Substitution, XOR, encoding, RSA, dan hash.
- Subkategori stego, forensik, reverse engineering, pwn, serta miscellaneous yang dapat dipilih satu per satu.
- Rute eksplisit dari instruksi soal. Contohnya `hex -> Atbash`, `Affine a,b`, XOR key, Vigenere key, dan mapping substitution.
- Tebakan key dengan skor kandidat untuk Caesar, Atbash, Affine, substitution, dan XOR. Kandidat tetap ditandai sebagai tebakan dan tidak dianggap flag tanpa bukti.
- Analisis gabungan dan nested layers untuk challenge yang memakai lebih dari satu teknik.
- Ekstraksi flag mengikuti format soal, termasuk placeholder seperti `picoCTF{PESAN_ASLI}` yang tidak dilaporkan sebagai flag final.
- Write-up otomatis berisi command, bukti, route decoding, kandidat, dan langkah reproduksi.
- Output `report.md`, `report.json`, dan `plaintext_candidates.txt` bila kandidat plaintext ditemukan.
- Self-test bawaan untuk regression testing tanpa dependency eksternal.

## Persyaratan

- Python 3.9 atau lebih baru.
- Dependency eksternal bersifat opsional. Fitur dasar berjalan dengan standard library.
- Tool sistem seperti `file`, `strings`, `exiftool`, `binwalk`, `tshark`, atau `checksec` hanya dipakai bila tersedia dan mode membutuhkan.

## Instalasi

```powershell
git clone https://github.com/<username>/ctfscout.git
cd ctfscout
python ctfscout.py --selftest
```

CTFScout adalah single-file tool, jadi tidak ada langkah build khusus.

## Quick start

Triase dulu untuk challenge yang belum jelas:

```powershell
python ctfscout.py challenge.txt --mode triage --no-run
```

Tampilkan semua mode dan subkategori:

```powershell
python ctfscout.py --list-modes
```

Fokus pada satu kategori:

```powershell
python ctfscout.py challenge.txt --mode crypto --no-run
```

Fokus pada subkategori:

```powershell
python ctfscout.py challenge.txt --mode crypto:affine --no-run
python ctfscout.py challenge.txt --mode crypto:vigenere --no-run
python ctfscout.py challenge.txt --mode stego:png --no-run
python ctfscout.py capture.pcap --mode forensik:pcap --no-run
```

Gabungkan beberapa subkategori bila challenge memang memiliki beberapa lapisan:

```powershell
python ctfscout.py challenge.txt --mode crypto:hex,crypto:xor --no-run
```

Tambahkan hint dari soal bila tersedia:

```powershell
python ctfscout.py challenge.txt --mode crypto:atbash --hint "Tukar setiap huruf dengan pasangan cerminnya" --no-run
```

Simpan laporan ke folder tertentu:

```powershell
python ctfscout.py challenge.txt --mode crypto:affine -o out --no-run
```

Output utama:

- `out/report.md` untuk write-up yang mudah dibaca.
- `out/report.json` untuk pemrosesan lanjutan.
- `out/plaintext_candidates.txt` untuk daftar plaintext kandidat jika tersedia.

## Alur kerja yang disarankan

1. Jalankan `--mode triage` saat jenis challenge belum jelas.
2. Pilih kategori dan subkategori dari hasil triase.
3. Baca bagian bukti dan route decoding pada report.
4. Perlakukan key atau plaintext kandidat sebagai hipotesis sampai ada bukti yang cocok.
5. Pada soal gabungan, jalankan beberapa subkategori dalam satu command atau lanjutkan berdasarkan route yang tertulis di soal.
6. Gunakan `--selftest` setelah melakukan perubahan kode.

## Catatan desain

CTFScout memisahkan triase dari analisis lanjutan agar output tidak penuh tebakan yang tidak relevan. Parser instruksi eksplisit diprioritaskan sebelum heuristik. Setiap kandidat menyimpan alasan dan skor sehingga hasilnya dapat diaudit di write-up.

## Struktur repository

```text
ctfscout.py       # aplikasi CLI utama
examples/         # contoh input dan dokumentasi penggunaan
README.md         # dokumentasi proyek
CHANGELOG.md      # ringkasan perubahan
LICENSE           # lisensi MIT
.gitignore        # file lokal dan output laporan yang diabaikan
```

## Status proyek

Versi ini siap dipakai sebagai portfolio prototype. Fokus berikutnya dapat mencakup pemisahan modul, test suite terpisah, dan plugin analyzer tanpa mengubah workflow CLI.
