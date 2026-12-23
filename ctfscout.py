#!/usr/bin/env python3
"""ctfscout v2 - triase file & target CTF (KECUALI web exploitation).
Pakai:
  python3 ctfscout.py <file>                  # PNG/JPG corrupt otomatis diperbaiki (--no-repair utk mematikan)
  python3 ctfscout.py nc <host> <port> [file1] [file2 ...]
  python3 ctfscout.py <host>:<port> [file1 ...]
  python3 ctfscout.py <https://...>           # fingerprint header, atau unduh+analisis jika file
  python3 ctfscout.py --list-tools [--category stego]
  python3 ctfscout.py --selftest
  python3 ctfscout.py soal.txt --mode triage
  python3 ctfscout.py soal.txt --mode crypto,forensik
Analisis teks mencoba Caesar, Atbash, Vigenère, Affine, substitution, XOR satu-byte,
dan XOR repeating-key. Kandidat key ditulis ke terminal, laporan.json, dan writeup.md.
File yang dianalisis TIDAK PERNAH dieksekusi. Target remote hanya di-probe (connect + baca banner),
tidak pernah dikirim payload serangan. URL hanya di-GET untuk fingerprint/unduh file, bukan eksploitasi.
"""
import argparse, base64, binascii, codecs, hashlib, json, math, os, re, shutil
import socket, struct, subprocess, sys, zipfile, zlib, gzip, bz2, lzma, sqlite3
import urllib.parse, urllib.request, urllib.error, quopri
import xml.etree.ElementTree as ET
from email import policy as _email_policy
from email.parser import BytesParser as _BytesParser
import ipaddress
from collections import Counter
from dataclasses import dataclass, field

MAGIC = [
    (b"\x89PNG\r\n\x1a\n", "png"), (b"\xff\xd8\xff", "jpg"), (b"GIF8", "gif"),
    (b"BM", "bmp"), (b"RIFF", "riff"),
    (b"PK\x03\x04", "zip"), (b"PK\x05\x06", "zip"), (b"%PDF", "pdf"),
    (b"\x7fELF", "elf"), (b"MZ", "exe"), (b"\x1f\x8b", "gz"), (b"BZh", "bz2"),
    (b"\xfd7zXZ", "xz"), (b"Rar!", "rar"), (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"ID3", "mp3"), (b"fLaC", "flac"), (b"OggS", "ogg"),
    (b"SQLite format 3", "sqlite"), (b"\xd4\xc3\xb2\xa1", "pcap"),
    (b"\xa1\xb2\xc3\xd4", "pcap"), (b"\x0a\x0d\x0d\x0a", "pcapng"),
    (b"\xca\xfe\xba\xbe", "class"), (b"-----BEGIN", "pem"),
]
ALIAS = {"jpeg": "jpg", "docx": "zip", "xlsx": "zip", "pptx": "zip", "jar": "zip",
         "apk": "zip", "dll": "exe", "cap": "pcap", "tgz": "gz"}
CATEGORY = {"png": "stego", "jpg": "stego", "gif": "stego", "bmp": "stego",
            "wav": "stego", "mp3": "stego", "flac": "stego", "ogg": "stego",
            "avi": "stego", "webp": "stego",
            "zip": "forensik", "rar": "forensik", "7z": "forensik", "pdf": "forensik",
            "pcap": "forensik", "pcapng": "forensik", "sqlite": "forensik", "xml": "forensik",
            "elf": "reverse", "exe": "reverse", "class": "reverse",
            "pem": "crypto", "log": "forensik"}
HINT_WORDS = {"stego": ["hidden", "image", "picture", "audio", "tersembunyi", "gambar", "lsb"],
              "forensik": ["pcap", "packet", "memory", "disk", "log", "capture", "traffic", "network"],
              "crypto": ["rsa", "cipher", "encrypt", "decrypt", "key", "hash", "xor", "vigenere",
                         "caesar", "atbash", "affine", "substitution", "substitusi", "cermin"],
              "reverse": ["binary", "reverse", "password", "crackme", "decompile", "patch"],
              "pwn": ["overflow", "shell", "nc ", "remote", "exploit", "canary", "rop", "libc"]}
GREEN, YEL, RED, DIM, END = "\033[92m", "\033[93m", "\033[91m", "\033[2m", "\033[0m"
OFFICE_EXT = {"docx", "xlsx", "pptx"}
XML_EXT = {"xml", "svg", "xhtml", "plist", "rss", "atom"}


@dataclass
class Tool:
    name: str; check: str; install: str; categories: list
    filetypes: list = field(default_factory=list)
    when: str = ""; gui: bool = False


TOOLS_DB = [
    Tool("file", "file", "sudo apt install file", ["umum"], when="Deteksi tipe file dari magic bytes"),
    Tool("exiftool", "exiftool", "sudo apt install libimage-exiftool-perl", ["umum", "stego", "forensik"], when="Baca metadata EXIF/komentar/author"),
    Tool("binwalk", "binwalk", "sudo apt install binwalk", ["umum", "stego", "forensik"], when="Cari & ekstrak file tersembunyi di dalam file"),
    Tool("strings", "strings", "sudo apt install binutils", ["umum"], when="Ambil teks terbaca dari file biner"),
    Tool("xxd", "xxd", "sudo apt install xxd", ["umum"], when="Lihat hexdump, cek byte mentah"),
    Tool("xmllint", "xmllint", "sudo apt install libxml2-utils", ["forensik", "crypto"], ["xml", "svg", "xhtml", "plist"], "Validasi dan format XML secara read-only"),
    Tool("xmlstarlet", "xml", "sudo apt install xmlstarlet", ["forensik"], ["xml", "svg", "xhtml", "plist"], "Query XPath pada elemen dan atribut XML"),
    Tool("foremost", "foremost", "sudo apt install foremost", ["umum", "forensik"], when="Carving file berdasarkan signature (alternatif binwalk)"),
    Tool("zsteg", "zsteg", "sudo gem install zsteg", ["stego"], ["png", "bmp"], "Cek LSB otomatis di semua kombinasi kanal PNG/BMP"),
    Tool("stegsolve", "stegsolve", "unduh StegSolve.jar lalu: java -jar StegSolve.jar", ["stego"], ["png", "bmp", "jpg", "gif"], "Lihat tiap bit-plane secara visual", gui=True),
    Tool("steghide", "steghide", "sudo apt install steghide", ["stego"], ["jpg", "bmp", "wav"], "Ekstrak data dengan password (coba password kosong dulu)"),
    Tool("stegseek", "stegseek", "https://github.com/RickdeJager/stegseek/releases", ["stego"], ["jpg", "bmp", "wav"], "Brute-force password steghide pakai wordlist"),
    Tool("pngcheck", "pngcheck", "sudo apt install pngcheck", ["stego", "repair"], ["png"], "Validasi struktur & CRC chunk PNG; pakai -f untuk coba perbaiki"),
    Tool("zbarimg", "zbarimg", "sudo apt install zbar-tools", ["stego", "misc"], ["png", "jpg"], "Baca QR code / barcode dari gambar"),
    Tool("Aperisolve", "-", "https://aperisolve.com", ["stego"], ["png", "jpg", "bmp"], "Jalankan banyak tool stego sekaligus via web", gui=True),
    Tool("audacity", "audacity", "sudo apt install audacity", ["stego"], ["wav", "mp3"], "Lihat waveform & spektrogram manual", gui=True),
    Tool("sonic-visualiser", "sonic-visualiser", "sudo apt install sonic-visualiser", ["stego"], ["wav", "mp3"], "Spektrogram detail untuk teks/SSTV tersembunyi", gui=True),
    Tool("unzip", "unzip", "sudo apt install unzip", ["forensik"], ["zip", "docx", "xlsx", "pptx", "jar", "apk"], "Lihat & ekstrak isi arsip ZIP"),
    Tool("7z", "7z", "sudo apt install p7zip-full", ["forensik"], ["7z", "zip", "rar"], "Ekstrak arsip 7z/rar/zip"),
    Tool("zip2john", "zip2john", "sudo apt install john", ["forensik"], ["zip"], "Ubah hash password zip jadi format John"),
    Tool("john", "john", "sudo apt install john", ["forensik", "crypto"], when="Crack password hash/zip/pdf/office"),
    Tool("fcrackzip", "fcrackzip", "sudo apt install fcrackzip", ["forensik"], ["zip"], "Brute-force password ZIP langsung"),
    Tool("hashcat", "hashcat", "sudo apt install hashcat", ["crypto", "forensik"], when="Crack hash dengan GPU"),
    Tool("oletools (olevba)", "olevba", "pip install oletools", ["forensik", "reverse"], ["docx", "xlsx", "pptx"], "Analisis macro VBA berbahaya di file Office"),
    Tool("pdfinfo", "pdfinfo", "sudo apt install poppler-utils", ["forensik"], ["pdf"], "Info dasar PDF"),
    Tool("pdftotext", "pdftotext", "sudo apt install poppler-utils", ["forensik"], ["pdf"], "Ekstrak teks termasuk teks tersembunyi"),
    Tool("pdf-parser.py", "pdf-parser.py", "pip install pdf-parser", ["forensik"], ["pdf"], "Bongkar objek/stream PDF"),
    Tool("wireshark", "wireshark", "sudo apt install wireshark", ["forensik"], ["pcap", "pcapng"], "Analisis pcap visual", gui=True),
    Tool("tshark", "tshark", "sudo apt install tshark", ["forensik"], ["pcap", "pcapng"], "Analisis pcap via CLI"),
    Tool("scapy", "scapy", "pip install scapy", ["forensik"], ["pcap"], "Parsing/manipulasi paket custom via Python"),
    Tool("volatility3", "vol3", "pip install volatility3", ["forensik"], ["mem", "dmp", "raw"], "Analisis memory dump"),
    Tool("autopsy", "autopsy", "sudo apt install autopsy", ["forensik"], ["dd", "img", "e01"], "Analisis disk image (GUI)", gui=True),
    Tool("CyberChef", "-", "https://gchq.github.io/CyberChef/", ["crypto"], when="Coba banyak encoding/cipher sekaligus (Magic)", gui=True),
    Tool("Ciphey", "ciphey", "pip install ciphey", ["crypto"], when="Deteksi & decode cipher/encoding otomatis"),
    Tool("hashid", "hashid", "pip install hashid", ["crypto"], when="Tebak jenis algoritma hash"),
    Tool("RsaCtfTool", "RsaCtfTool.py", "git clone https://github.com/RsaCtfTool/RsaCtfTool", ["crypto"], when="Serangan otomatis RSA lemah"),
    Tool("openssl", "openssl", "sudo apt install openssl", ["crypto"], ["pem"], "Parse/konversi kunci PEM"),
    Tool("xortool", "xortool", "pip install xortool", ["crypto"], when="Tebak panjang key & key XOR repeating"),
    Tool("Ghidra", "ghidra", "https://ghidra-sre.org", ["reverse"], ["elf", "exe", "class"], "Decompile binary ke pseudo-C", gui=True),
    Tool("radare2", "r2", "sudo apt install radare2", ["reverse"], ["elf", "exe"], "Disassemble/debug binary via CLI"),
    Tool("Cutter", "cutter", "https://cutter.re", ["reverse"], ["elf", "exe"], "GUI untuk radare2", gui=True),
    Tool("objdump", "objdump", "sudo apt install binutils", ["reverse"], ["elf", "exe"], "Lihat disassembly cepat"),
    Tool("readelf", "readelf", "sudo apt install binutils", ["reverse"], ["elf"], "Lihat header/section/symbol ELF"),
    Tool("strace", "strace", "sudo apt install strace", ["reverse", "pwn"], ["elf"], "Lacak system call saat runtime"),
    Tool("upx", "upx", "sudo apt install upx-ucl", ["reverse"], ["elf", "exe"], "Unpack binary yang di-pack UPX"),
    Tool("jadx", "jadx", "sudo apt install jadx", ["reverse"], ["apk", "jar", "class"], "Decompile APK/JAR"),
    Tool("apktool", "apktool", "sudo apt install apktool", ["reverse"], ["apk"], "Unpack resource & smali APK"),
    Tool("angr", "python3 -c 'import angr'", "pip install angr", ["reverse", "pwn"], when="Symbolic execution"),
    Tool("nc/ncat", "ncat", "sudo apt install ncat netcat", ["pwn"], when="Koneksi manual ke service remote CTF"),
    Tool("socat", "socat", "sudo apt install socat", ["pwn"], when="Koneksi lanjutan (TLS, pipe, relay)"),
    Tool("pwntools", "python3 -c 'import pwn'", "pip install pwntools", ["pwn"], when="Scripting exploit: remote(), process(), ELF(), ROP()"),
    Tool("checksec", "checksec", "sudo apt install checksec", ["pwn", "reverse"], ["elf"], "Cek proteksi biner NX/PIE/Canary/RELRO"),
    Tool("gdb + pwndbg/gef/peda", "gdb", "sudo apt install gdb", ["pwn"], ["elf"], "Debug binary interaktif"),
    Tool("ROPgadget", "ROPgadget", "pip install ropgadget", ["pwn"], ["elf"], "Cari gadget ROP untuk bypass NX"),
    Tool("one_gadget", "one_gadget", "gem install one_gadget", ["pwn"], ["elf"], "Cari gadget libc spawn shell"),
    Tool("patchelf", "patchelf", "sudo apt install patchelf", ["pwn"], ["elf"], "Ganti linker/libc binary"),
    Tool("libc-database", "-", "git clone https://github.com/niklasb/libc-database", ["pwn"], when="Identifikasi versi libc dari leak alamat"),
    Tool("curl", "curl", "sudo apt install curl", ["misc", "umum"], when="Fetch header/isi URL untuk fingerprint"),
    Tool("whois", "whois", "sudo apt install whois", ["misc"], when="Info registrasi domain (OSINT)"),
    Tool("dig", "dig", "sudo apt install dnsutils", ["misc", "forensik"], when="Query DNS manual"),

    # --- perbaikan file corrupt ---
    Tool("ImageMagick (convert)", "convert", "sudo apt install imagemagick", ["stego", "repair"], ["png", "jpg", "gif", "bmp"], "Re-save gambar untuk regenerate struktur file yang valid"),
    Tool("jpegtran", "jpegtran", "sudo apt install libjpeg-turbo-progs", ["stego", "repair"], ["jpg"], "Re-encode/perbaiki JPEG rusak atau terpotong"),
    Tool("ffmpeg", "ffmpeg", "sudo apt install ffmpeg", ["stego", "repair", "forensik"], ["wav", "mp3", "avi", "webp", "gif", "jpg", "png"], "Re-encode media rusak, sering otomatis perbaiki header yang salah"),
    Tool("zip (repair)", "zip", "sudo apt install zip", ["forensik", "repair"], ["zip"], "Perbaiki arsip ZIP rusak: zip -FF broken.zip --out fixed.zip"),
    Tool("qpdf", "qpdf", "sudo apt install qpdf", ["forensik", "repair"], ["pdf"], "Perbaiki xref/struktur PDF rusak: qpdf --qdf --object-streams=disable in.pdf out.pdf"),
    Tool("mutool", "mutool", "sudo apt install mupdf-tools", ["forensik", "repair"], ["pdf"], "Alternatif qpdf untuk rebuild PDF rusak: mutool clean in.pdf out.pdf"),
    Tool("hexedit", "hexedit", "sudo apt install hexedit", ["umum", "repair"], when="Edit byte mentah manual untuk perbaiki header/magic yang sengaja dirusak"),

    # --- tool CTF umum tambahan ---
    Tool("rizin", "rz", "sudo apt install rizin", ["reverse"], ["elf", "exe"], "Fork radare2, alternatif modern untuk disassemble/analisis"),
    Tool("IDA Free", "-", "https://hex-rays.com/ida-free/", ["reverse"], ["elf", "exe"], "Disassembler/decompiler populer (versi gratis untuk basic use)", gui=True),
    Tool("x64dbg", "-", "https://x64dbg.com", ["reverse", "pwn"], ["exe"], "Debugger interaktif untuk binary Windows (GUI)", gui=True),
    Tool("ltrace", "ltrace", "sudo apt install ltrace", ["reverse", "pwn"], ["elf"], "Lacak pemanggilan fungsi library saat runtime (lebih tinggi level dari strace)"),
    Tool("seccomp-tools", "seccomp-tool", "gem install seccomp-tools", ["pwn"], ["elf"], "Lihat syscall yang diizinkan seccomp filter pada binary pwn"),
    Tool("pwninit", "pwninit", "cargo install pwninit", ["pwn"], when="Otomatis setup binary+libc+ld & patch linker untuk soal pwn"),
    Tool("frida", "frida", "pip install frida-tools", ["reverse", "pwn"], ["apk", "elf", "exe"], "Dynamic instrumentation: hook & modifikasi fungsi saat runtime"),
    Tool("sage", "sage", "sudo apt install sagemath", ["crypto"], when="Komputasi matematika berat (serangan RSA/ECC custom, lattice, dsb)"),
    Tool("FeatherDuster", "-", "git clone https://github.com/nccgroup/featherduster", ["crypto"], when="Analisis & serangan otomatis atas skema crypto custom yang lemah"),
    Tool("factordb", "-", "https://factordb.com", ["crypto"], when="Cek apakah modulus N RSA sudah pernah difaktorkan orang lain", gui=True),
    Tool("dcode.fr", "-", "https://dcode.fr", ["crypto", "misc"], when="Identifikasi & solve banyak cipher klasik otomatis via web", gui=True),
    Tool("bulk_extractor", "bulk_extractor", "sudo apt install bulk-extractor", ["forensik"], when="Scan disk/memory image untuk email, kartu kredit, dsb secara massal"),
    Tool("testdisk/photorec", "photorec", "sudo apt install testdisk", ["forensik"], when="Recovery file dari disk image yang rusak/terformat"),
    Tool("ffprobe", "ffprobe", "sudo apt install ffmpeg", ["forensik", "stego"], ["wav", "mp3", "avi"], "Lihat metadata/stream detail file audio-video"),
    Tool("nmap", "nmap", "sudo apt install nmap", ["pwn", "misc"], when="Scan port target sebelum/selain koneksi manual lewat nc"),

    # --- analisis log (access.log, syslog, dsb) ---
    Tool("grep/awk/sed", "grep", "(biasanya sudah ada di Linux)", ["forensik", "umum"], ["log"],
         "Filter & rekap log teks cepat: grep -E pola, awk cetak kolom, sort|uniq -c hitung frekuensi"),
    Tool("lnav", "lnav", "sudo apt install lnav", ["forensik"], ["log"],
         "Log file navigator: auto-deteksi format, highlight error/anomali, bisa query SQL ke log"),
    Tool("goaccess", "goaccess", "sudo apt install goaccess", ["forensik"], ["log"],
         "Dashboard cepat utk access log web: top IP/endpoint/status code/user-agent"),
    Tool("sqlite3/Python sqlite3", "sqlite3", "sudo apt install sqlite3", ["forensik"], ["sqlite"],
         "Baca schema, tabel, trigger/view, record anomali, blob, dan fragmen flag secara read-only"),
]


def find_tools(categories=None, filetype=None):
    res = []
    for t in TOOLS_DB:
        if categories and not (set(categories) & set(t.categories)): continue
        if filetype and t.filetypes and filetype not in t.filetypes: continue
        res.append(t)
    return res


def have(check_cmd):
    base = check_cmd.split()[0].split("/")[0]
    return shutil.which(base) is not None


@dataclass
class Finding:
    level: str; title: str; detail: str = ""


def entropy(b):
    if not b: return 0.0
    n = len(b)
    return -sum(c / n * math.log2(c / n) for c in Counter(b).values())


def printable(b):
    return bool(b) and sum(32 <= c < 127 or c in (9, 10, 13) for c in b) / len(b) >= 0.85


# ================= TAHAP 0: identifikasi =================
def riff_subtype(data):
    if len(data) >= 12 and data[8:12] == b"WAVE": return "wav"
    if len(data) >= 12 and data[8:12] == b"AVI ": return "avi"
    if len(data) >= 12 and data[8:12] == b"WEBP": return "webp"
    return "riff"


def identify(data, path):
    kind = next((k for sig, k in MAGIC if data.startswith(sig)), None)
    if kind == "riff": kind = riff_subtype(data)
    ext = os.path.splitext(path)[1].lower().lstrip(".")
    norm = ALIAS.get(ext, ext)
    # Database SQLite yang terenkripsi biasanya tidak mempertahankan magic
    # ``SQLite format 3``. Ekstensi database tetap memberi sinyal yang cukup
    # untuk mengaktifkan jalur SQLCipher/read-only tanpa menganggap isinya
    # pasti plaintext.
    if kind is None and norm in {"db", "db3", "sqlite", "sqlite3"}:
        kind = "sqlite"
    # XML tidak memiliki magic byte tunggal. Ekstensi XML atau deklarasi
    # ``<?xml`` dipakai sebagai sinyal, lalu parser XML memvalidasi isinya.
    if kind is None and (norm in XML_EXT or re.match(rb"\s*<\?xml\b", data[:4096], re.I)):
        kind = "xml"
    F = []
    known = {k for _, k in MAGIC} | {"wav", "avi", "webp"} | XML_EXT
    if kind and norm in known and norm != kind:
        F.append(Finding("PENTING", "Ekstensi tidak cocok dengan isi sebenarnya",
                  f"Nama file .{ext}, tapi magic bytes menunjukkan file aslinya {kind}. Ganti ekstensi sebelum dibuka tool lain."))
    elif not kind and norm in known:
        F.append(Finding("PENTING", "Header rusak / tidak dikenal",
                  f"Ekstensi .{ext} tapi magic bytes tidak cocok. Cek: xxd {path} | head -n 2"))
    ent = entropy(data[:5_000_000])
    if ent > 7.5:
        F.append(Finding("MENARIK", f"Entropi sangat tinggi ({ent:.2f})", "Kemungkinan terenkripsi/terkompresi."))
    elif ent < 2.0 and len(data) > 100:
        F.append(Finding("MENARIK", f"Entropi sangat rendah ({ent:.2f})", "Data sangat berpola/berulang."))
    return kind, ext, ent, F


# ================= TAHAP 1: pemeriksaan cepat =================
def trailing(data, kind, path):
    ends = {"png": b"IEND\xaeB`\x82", "jpg": b"\xff\xd9", "pdf": b"%%EOF", "gif": b"\x3b"}
    if kind in ends:
        i = data.rfind(ends[kind])
        if i != -1:
            end_pos = i + len(ends[kind])
            extra = data[end_pos:]
            if len(extra) > 8:
                sub_kind = next((k for sig, k in MAGIC if extra.startswith(sig)), None)
                detail = f"Ditemukan {len(extra)} byte tambahan setelah akhir struktur {kind} yang sah (offset {end_pos})."
                if sub_kind:
                    detail += f" Diawali signature {sub_kind} -> kemungkinan file {sub_kind} disisipkan di ekor."
                    cmd = f"dd if={path} bs=1 skip={end_pos} of=hidden.{sub_kind}"
                else:
                    detail += " Belum cocok signature dikenal, coba decode manual."
                    cmd = f"tail -c {len(extra)} {path} | xxd | head -n 20"
                return [Finding("PENTING", "Data tersembunyi setelah akhir file", detail)], extra, cmd, sub_kind
    return [], b"", "", None


def embedded(data, kind):
    """Cari signature file lain di tengah. Signature milik tipe file itu sendiri
    (mis. PK\\x05\\x06 di dalam zip) DILEWATI agar tidak jadi false-positive,
    karena struktur arsip memang berisi signature berulang secara sah."""
    F, hits = [], []
    for sig, k in MAGIC:
        if k == kind:  # lewati self-match: ini perbaikan dari versi sebelumnya
            continue
        if len(sig) >= 4:
            pos = data.find(sig, 1)
            if pos != -1 and pos < len(data) - 8:
                F.append(Finding("MENARIK", f"Signature {k} ditemukan di tengah file (offset {pos})",
                          f"Kemungkinan file {k} tersisip. Coba: dd if=<file> bs=1 skip={pos} of=carved.{k}"))
                hits.append((pos, k))
    return F, hits


def check_corruption(data, kind, ext, path):
    """Deteksi file corrupt/sengaja dirusak (trik CTF umum: header/CRC/offset ditimpa)
    dan sertakan cara perbaikannya. Fungsi baru, tidak mengubah identify()/trailing()/
    embedded() yang sudah teruji - hanya analisis tambahan atas struktur file."""
    F = []
    if kind == "png" and data.startswith(b"\x89PNG\r\n\x1a\n"):
        i, problems, chunks = 8, [], []
        while i + 8 <= len(data):
            length = int.from_bytes(data[i:i + 4], "big")
            ctype = data[i + 4:i + 8]
            if i + 8 + length + 4 > len(data):
                problems.append(f"chunk {ctype!r} di offset {i} melebihi ukuran file (length={length})")
                break
            chunk_data = data[i + 8:i + 8 + length]
            crc_stored = int.from_bytes(data[i + 8 + length:i + 8 + length + 4], "big")
            crc_calc = zlib.crc32(ctype + chunk_data) & 0xffffffff
            if crc_stored != crc_calc:
                problems.append(f"CRC salah pada chunk {ctype.decode(errors='replace')} di offset {i} "
                                 f"(tersimpan=0x{crc_stored:08x}, seharusnya=0x{crc_calc:08x})")
            chunks.append(ctype); i += 8 + length + 4
            if ctype == b"IEND": break
        if chunks and chunks[0] != b"IHDR": problems.append("chunk pertama bukan IHDR (seharusnya selalu pertama)")
        if b"IEND" not in chunks: problems.append("chunk IEND tidak ditemukan/tidak lengkap")
        if problems:
            F.append(Finding("PENTING", "PNG kemungkinan corrupt/sengaja dirusak", "\n".join(problems) +
                "\nPenyelesaian: `pngcheck -f " + path + "` untuk detail per-chunk; perbaiki length/CRC chunk "
                "yang salah lewat Python (struct.pack ukuran + zlib.crc32 ulang), atau re-save lewat ImageMagick "
                "(`convert " + path + " fixed.png`) supaya struktur di-generate ulang dari awal. Kalau cuma dimensi "
                "IHDR yang diubah (trik CTF klasik), coba ganti width/height di IHDR satu per satu sampai valid."))
    elif kind == "jpg":
        problems = []
        if not data.startswith(b"\xff\xd8\xff"): problems.append("SOI marker (FFD8) tidak ditemukan di awal file")
        if not data.rstrip(b"\x00").endswith(b"\xff\xd9"): problems.append("EOI marker (FFD9) tidak ditemukan di akhir (file terpotong)")
        if problems:
            F.append(Finding("PENTING", "JPEG kemungkinan corrupt/terpotong", "\n".join(problems) +
                "\nPenyelesaian: kalau cuma EOI yang hilang, tambahkan manual (`printf '\\xff\\xd9' >> " + path + "`); "
                "atau coba `jpegtran -copy all " + path + " > fixed.jpg` / `ffmpeg -i " + path + " fixed.jpg` untuk "
                "re-encode. Kalau SOI juga rusak, cek apakah 3 byte pertama memang sengaja ditimpa (harusnya FF D8 FF)."))
    elif kind == "gif":
        problems = []
        if data[:6] not in (b"GIF87a", b"GIF89a"): problems.append("header GIF87a/GIF89a tidak valid")
        if not data.rstrip(b"\x00").endswith(b"\x3b"): problems.append("trailer 0x3B tidak ditemukan di akhir file")
        if problems:
            F.append(Finding("PENTING", "GIF kemungkinan corrupt/terpotong", "\n".join(problems) +
                "\nPenyelesaian: tambahkan byte 0x3B di akhir file kalau cuma trailer yang hilang, atau "
                "`convert " + path + " fixed.gif` (ImageMagick) untuk regenerate strukturnya."))
    elif kind == "zip":
        problems = []
        try:
            with zipfile.ZipFile(path) as z:
                bad = z.testzip()
                if bad: problems.append(f"entry '{bad}' gagal CRC check (data di dalamnya rusak)")
        except zipfile.BadZipFile as e:
            problems.append(f"struktur ZIP tidak valid: {e}")
        if b"PK\x05\x06" not in data[-65558:]:
            problems.append("End Of Central Directory (PK\\x05\\x06) tidak ditemukan - file kemungkinan terpotong")
        if problems:
            F.append(Finding("PENTING", "ZIP kemungkinan corrupt/sengaja dirusak", "\n".join(problems) +
                "\nPenyelesaian: `zip -FF " + path + " --out fixed.zip` (repair mode, coba `-F` dulu kalau `-FF` gagal); "
                "`7z x " + path + "` kadang lebih toleran terhadap struktur rusak; atau edit manual offset "
                "central directory di EOCD dengan hex editor kalau sengaja digeser (trik CTF umum)."))
    elif kind == "pdf":
        problems = []
        if not data.startswith(b"%PDF-"): problems.append("header %PDF- tidak ditemukan di awal file")
        if b"%%EOF" not in data[-2048:]: problems.append("trailer %%EOF tidak ditemukan di akhir file (kemungkinan terpotong)")
        if b"startxref" not in data: problems.append("startxref tidak ditemukan - tabel xref kemungkinan hilang/rusak")
        if problems:
            F.append(Finding("PENTING", "PDF kemungkinan corrupt/sengaja dirusak", "\n".join(problems) +
                "\nPenyelesaian: `qpdf --qdf --object-streams=disable " + path + " fixed.pdf` atau "
                "`mutool clean " + path + " fixed.pdf` untuk rebuild xref otomatis. Kalau header %PDF- hilang, "
                "tambahkan manual di awal file (`%PDF-1.7` + newline) lalu coba buka lagi."))
    elif kind in ("wav", "avi", "webp"):
        if len(data) >= 8:
            declared = int.from_bytes(data[4:8], "little"); actual = len(data) - 8
            if declared != actual:
                F.append(Finding("PENTING", f"Ukuran RIFF di header tidak cocok (header={declared}, aktual={actual})",
                    f"File {kind.upper()} (RIFF) menyimpan ukuran filenya sendiri di byte offset 4-8 (little-endian).\n"
                    f"Penyelesaian: hitung ulang (ukuran file - 8) lalu timpa 4 byte itu, misal: "
                    f"python3 -c \"import struct; f=open('{path}','r+b'); f.seek(4); "
                    f"f.write(struct.pack('<I', {actual}))\", lalu coba buka lagi."))
    elif kind == "elf":
        problems = []
        if len(data) < 16 or data[:4] != b"\x7fELF":
            problems.append("magic ELF tidak lengkap/valid")
        else:
            ei_class, ei_data = data[4], data[5]
            if ei_class not in (1, 2): problems.append(f"EI_CLASS tidak valid (0x{ei_class:02x}), seharusnya 1 (32-bit) atau 2 (64-bit)")
            if ei_data not in (1, 2): problems.append(f"EI_DATA tidak valid (0x{ei_data:02x}), seharusnya 1 (little-endian) atau 2 (big-endian)")
        if problems:
            F.append(Finding("PENTING", "ELF header kemungkinan sengaja dirusak (trik CTF umum)", "\n".join(problems) +
                "\nPenyelesaian: bandingkan 16 byte e_ident dengan ELF valid lain (`xxd -l 16 " + path + "`), "
                "lalu patch manual byte yang salah pakai hex editor/python struct/`dd`. Pola soal 'corrupted binary' "
                "biasanya hanya menimpa beberapa byte di e_ident/e_type/e_machine, bukan merusak seluruh file."))
    return F


# ================= DIAGNOSIS & AUTO-REPAIR PNG/JPEG =================
# File asli TIDAK PERNAH ditimpa. Hasil repair ditulis ke folder output.
# Prinsip: ubah sesedikit mungkin byte (supaya data stego/LSB tidak hilang); piksel hanya
# dibangun ulang kalau stream-nya memang sudah rusak.
PNG_SIG = b"\x89PNG\r\n\x1a\n"
PNG_TYPES = [b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tRNS", b"gAMA", b"cHRM", b"sRGB", b"iCCP", b"tEXt",
             b"zTXt", b"iTXt", b"bKGD", b"pHYs", b"tIME", b"sBIT", b"hIST", b"sPLT", b"eXIf", b"acTL",
             b"fcTL", b"fdAT"]
PNG_DEPTHS = {0: (8, 1, 2, 4, 16), 2: (8, 16), 3: (8, 1, 2, 4), 4: (8, 16), 6: (8, 16)}
PNG_CHANNELS = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
RAW_CAP = 300_000_000  # batas dekompresi (anti zip-bomb)


def _crc(b): return zlib.crc32(b) & 0xffffffff
def _chunk(t, d): return struct.pack(">I", len(d)) + t + d + struct.pack(">I", _crc(t + d))


def _png_passes(w, h, bd, ct, il):
    """Daftar (bytes_per_baris, jumlah_baris) tiap pass (Adam7 kalau interlace)."""
    bits = bd * PNG_CHANNELS[ct]
    grid = [(0, 0, 8, 8), (4, 0, 8, 8), (0, 4, 4, 8), (2, 0, 4, 4), (0, 2, 2, 4), (1, 0, 2, 2), (0, 1, 1, 2)] if il else [(0, 0, 1, 1)]
    out = []
    for x0, y0, dx, dy in grid:
        pw, ph = max(0, (w - x0 + dx - 1) // dx), max(0, (h - y0 + dy - 1) // dy)
        if pw and ph: out.append(((pw * bits + 7) // 8, ph))
    return out


def _png_size(w, h, bd, ct, il): return sum((s + 1) * n for s, n in _png_passes(w, h, bd, ct, il))


def _png_bad_filters(raw, w, h, bd, ct, il, limit=None):
    pos, bad = 0, []
    for stride, rows in _png_passes(w, h, bd, ct, il):
        for _ in range(rows):
            if pos >= len(raw): return bad
            if raw[pos] > 4:
                bad.append(pos)
                if limit and len(bad) >= limit: return bad
            pos += stride + 1
    return bad


def _png_consistent(raw, w, h, bd, ct, il):
    return (w > 0 and h > 0 and bd in PNG_DEPTHS.get(ct, ()) and il in (0, 1)
            and _png_size(w, h, bd, ct, il) == len(raw) and not _png_bad_filters(raw, w, h, bd, ct, il, 1))


def _inflate(stream):
    """Dekompresi sejauh mungkin. Return (raw, utuh?)."""
    d, out = zlib.decompressobj(), bytearray()
    try:
        for i in range(0, len(stream), 512):
            out += d.decompress(stream[i:i + 512], RAW_CAP - len(out))
            if d.eof or len(out) >= RAW_CAP: break
    except zlib.error:
        return bytes(out), False
    return bytes(out), d.eof


def _png_chunks(b, notes):
    """Jalan per chunk mulai setelah signature; betulkan nama chunk & field length yang rusak."""
    pos, chunks, n = 0, [], len(b)
    while pos + 8 <= n:
        length, t = int.from_bytes(b[pos:pos + 4], "big"), b[pos + 4:pos + 8]
        off = pos + 8  # offset di file hasil (8 byte signature)

        def crc_ok(name, ln):
            end = pos + 8 + ln
            return end + 4 <= n and _crc(name + b[pos + 8:end]) == int.from_bytes(b[end:end + 4], "big")

        if not chunks and (t != b"IHDR" or length != 13) and b[pos + 21:pos + 29][4:] in PNG_TYPES:
            if t != b"IHDR": notes.append(f"nama chunk pertama rusak ({t!r}) -> IHDR"); t = b"IHDR"
            if length != 13: notes.append(f"length IHDR salah ({length}) -> 13"); length = 13
        if t not in PNG_TYPES:
            cand = next((k for k in PNG_TYPES if crc_ok(k, length)), None)
            if not cand and not crc_ok(t, length):
                cand = next((k for k in (b"IDAT", b"IEND", b"IHDR", b"PLTE")
                             if sum(x != y for x, y in zip(k, t)) <= 2 or k.lower() == t.lower()), None)
            if cand:
                notes.append(f"nama chunk rusak di offset {off}: {t!r} -> {cand.decode()}"); t = cand
        if not crc_ok(t, length):
            end = pos + 12 + length
            plausible = t == b"IEND" or end == n or (end + 8 <= n and b[end + 4:end + 8] in PNG_TYPES)
            if not plausible or (t == b"IEND" and length):
                if t == b"IEND":
                    notes.append(f"length IEND salah ({length}) -> 0"); length = 0
                else:
                    hits = sorted(q for k in PNG_TYPES for q in _find_all(b, k, pos + 8) if q - 8 >= pos + 8)
                    new = next((q - 8 - (pos + 8) for q in hits if crc_ok(t, q - 8 - (pos + 8))), None)
                    if new is None and hits: new = hits[0] - 8 - (pos + 8)
                    if new is None:
                        new = max(0, n - (pos + 8))
                        notes.append(f"chunk {t.decode(errors='replace')} di offset {off} terpotong (length header {length}, tersisa {new})")
                    else:
                        notes.append(f"length chunk {t.decode(errors='replace')} di offset {off} salah ({length}) -> {new}")
                    length = new
        data = b[pos + 8:pos + 8 + length]
        stored = b[pos + 8 + length:pos + 12 + length]
        chunks.append([t, data, len(stored) == 4 and int.from_bytes(stored, "big") == _crc(t + data), off])
        pos += 12 + length
        if t == b"IEND": break
    return chunks, b[pos:]


def _find_all(b, needle, start):
    i = b.find(needle, start)
    while i != -1:
        yield i
        i = b.find(needle, i + 1)


def _ihdr_from_crc(ihdr, stored):
    """Cari IHDR yang CRC-nya cocok dengan CRC tersimpan (trik CTF: dimensi/field diubah)."""
    w, h = struct.unpack(">II", ihdr[:8]); tail = ihdr[8:]
    def ok(c): return _crc(b"IHDR" + c) == stored
    for ct, depths in PNG_DEPTHS.items():
        for bd in depths:
            for il in (0, 1):
                c = ihdr[:8] + bytes([bd, ct, 0, 0, il])
                if ok(c): return c
    for x in range(1, 20001):
        for c in (struct.pack(">II", x, h) + tail, struct.pack(">II", w, x) + tail):
            if ok(c): return c
    base = zlib.crc32(b"IHDR")
    hs = [(struct.pack(">I", y) + tail) for y in range(1, 4097)]
    for x in range(1, 4097):
        pre = zlib.crc32(struct.pack(">I", x), base)
        for rest in hs:
            if zlib.crc32(rest, pre) == stored: return struct.pack(">I", x) + rest
    return None


def _smoothness(raw, stride, bpp):
    """Selisih antar-baris setelah unfilter (makin kecil = lebar makin masuk akal)."""
    prev, total, cnt, pos = bytearray(stride), 0, 0, 0
    for row in range(min(32, len(raw) // (stride + 1))):
        ft, line = raw[pos], bytearray(raw[pos + 1:pos + 1 + stride]); pos += stride + 1
        for x in range(stride):
            a = line[x - bpp] if x >= bpp else 0; up = prev[x]; c = prev[x - bpp] if x >= bpp else 0
            if ft == 1: pr = a
            elif ft == 2: pr = up
            elif ft == 3: pr = (a + up) // 2
            elif ft == 4:
                p = a + up - c; pa, pb, pc = abs(p - a), abs(p - up), abs(p - c)
                pr = a if pa <= pb and pa <= pc else (up if pb <= pc else c)
            else: pr = 0
            line[x] = (line[x] + pr) & 0xFF
            if row: d = abs(line[x] - up); total += min(d, 256 - d); cnt += 1
        prev = line
    return total / max(cnt, 1)


def _ihdr_from_pixels(raw, w, h, bd, ct, il):
    """Turunkan dimensi dari ukuran data piksel. Return (w, h, bd, ct, il, pasti?) atau None."""
    if ct not in PNG_DEPTHS or bd not in PNG_DEPTHS[ct]: ct, bd = 2, 8
    il = il if il in (0, 1) else 0
    if not il and w:
        s = (w * bd * PNG_CHANNELS[ct] + 7) // 8 + 1
        if len(raw) % s == 0 and _png_consistent(raw, w, len(raw) // s, bd, ct, 0): return w, len(raw) // s, bd, ct, 0, True
    combos = [(ct, bd)] + [c for c in ((2, 8), (6, 8), (0, 8), (4, 8)) if c != (ct, bd)]
    for c_t, depth in combos:
        cands, bits = [], depth * PNG_CHANNELS[c_t]
        for x in range(1, 12001):
            s = (x * bits + 7) // 8 + 1
            if len(raw) % s == 0 and _png_consistent(raw, x, len(raw) // s, depth, c_t, 0):
                cands.append((x, len(raw) // s))
        if not cands: continue
        if h:
            same = [c for c in cands if c[1] == h]
            if same: return same[0][0], h, depth, c_t, 0, True
        best = min(cands[:60], key=lambda c: (_smoothness(raw, (c[0] * bits + 7) // 8, max(1, bits // 8))
                                              + abs(math.log(c[0] / c[1]))))
        return best[0], best[1], depth, c_t, 0, False
    return None


def repair_png(data):
    """Return dict(out, fixes, warns, lossy, fatal) atau None kalau bukan PNG sama sekali."""
    fixes, warns, lossy = [], [], False
    if data.startswith(PNG_SIG):
        body = data[8:]
    else:
        s, p = data.find(PNG_SIG), data.find(b"IHDR")
        if s > 0: body = data[s + 8:]; fixes.append(f"{s} byte sampah sebelum signature PNG dibuang")
        elif p >= 4: body = data[p - 4:]; fixes.append("signature PNG rusak/hilang -> ditulis ulang")
        elif data[8:12] == b"\x00\x00\x00\x0d": body = data[8:]; fixes.append("signature PNG rusak -> ditulis ulang")
        elif b"IDAT" in data or b"IEND" in data:
            p = min(q for q in (data.find(b"IDAT"), data.find(b"IEND")) if q != -1)
            body = data[max(0, p - 4):]; fixes.append("signature PNG & IHDR hilang -> dibangun ulang")
        else: return None
    chunks, rest = _png_chunks(body, fixes)
    if not any(c[0] == b"IDAT" for c in chunks):
        return {"out": None, "fixes": fixes, "warns": warns, "lossy": True, "fatal": "chunk IDAT (data piksel) tidak ditemukan"}
    for t, d, ok, off in chunks:
        if not ok and t != b"IEND": fixes.append(f"CRC chunk {t.decode(errors='replace')} di offset {off} salah -> dihitung ulang")

    stream = b"".join(d for t, d, _, _ in chunks if t == b"IDAT")
    raw, complete = _inflate(stream)
    rebuild = False
    if not raw and len(stream) > 2:
        for head in (b"\x78\x9c", b"\x78\x01", b"\x78\xda", b"\x78\x5e"):
            r2, c2 = _inflate(head + stream[2:])
            if len(r2) > len(raw): raw, complete, rebuild = r2, c2, True
            if c2: fixes.append("header zlib di IDAT rusak -> diperbaiki"); break
    if not raw:
        return {"out": None, "fixes": fixes, "warns": warns, "lossy": True, "fatal": "stream IDAT tidak bisa didekompresi sama sekali"}

    head = chunks[0]
    ihdr = head[1] if head[0] == b"IHDR" and len(head[1]) == 13 else None
    w = h = 0; bd, ct, il = 8, 2, 0
    if ihdr: w, h, bd, ct, _, _, il = struct.unpack(">IIBBBBB", ihdr)
    valid = ihdr is not None and bd in PNG_DEPTHS.get(ct, ()) and il in (0, 1) and w > 0 and h > 0 and ihdr[10:12] == b"\x00\x00"
    fits = valid and complete and _png_consistent(raw, w, h, bd, ct, il)
    truncated_only = valid and head[2] and not complete and _png_size(w, h, bd, ct, il) <= RAW_CAP
    if not fits and not truncated_only:
        new = None
        if ihdr and not head[2]:  # CRC IHDR tidak cocok -> CRC lama bisa dipakai sebagai "kunci jawaban"
            off = body.find(b"IHDR")
            c = _ihdr_from_crc(ihdr, int.from_bytes(body[off + 17:off + 21], "big"))
            if c:
                nw, nh, bd, ct, _, _, il = struct.unpack(">IIBBBBB", c)
                if (nw, nh) != (w, h): fixes.append(f"dimensi IHDR diubah orang: {w}x{h} -> {nw}x{nh} (cocok dengan CRC asli)")
                elif c != ihdr: fixes.append("field IHDR (bit depth/color type/interlace) dipulihkan sesuai CRC asli")
                w, h, new = nw, nh, c
        if new is None and complete and not (valid and _png_consistent(raw, w, h, bd, ct, il)):
            g = _ihdr_from_pixels(raw, w, h, bd, ct, il)
            if g:
                nw, nh, bd, ct, il, sure = g
                fixes.append(f"IHDR dihitung ulang dari ukuran data piksel: {w}x{h} -> {nw}x{nh}")
                if nw != w and bd * PNG_CHANNELS[ct] < 8: sure = False
                if not sure: warns.append("dimensi hasil TEBAKAN (bisa lebih dari satu kemungkinan) - cek visual"); lossy = True
                w, h = nw, nh
        if not (w and h and bd in PNG_DEPTHS.get(ct, ())):
            return {"out": None, "fixes": fixes, "warns": warns, "lossy": True, "fatal": "IHDR rusak dan dimensi tidak bisa dipulihkan"}
    ihdr = struct.pack(">IIBBBBB", w, h, bd, ct, 0, 0, il)

    need = _png_size(w, h, bd, ct, il)
    if need > RAW_CAP:
        return {"out": None, "fixes": fixes, "warns": warns, "lossy": True, "fatal": f"dimensi {w}x{h} tidak masuk akal"}
    if len(raw) < need or not complete:
        have_pct = min(100, 100 * len(raw) // need)
        warns.append(f"data piksel hanya ~{have_pct}% utuh; sisanya diisi hitam (data yang hilang tidak bisa dikembalikan)")
        raw = raw[:need] + b"\x00" * (need - len(raw[:need])); rebuild = lossy = True
    bad = _png_bad_filters(raw, w, h, bd, ct, il)
    if bad:
        r = bytearray(raw)
        for i in bad: r[i] = 0
        raw = bytes(r); rebuild = lossy = True
        warns.append(f"{len(bad)} byte filter baris tidak valid di-nol-kan")
    elif complete and any(t == b"IDAT" and not ok for t, _, ok, _ in chunks) and not rebuild:
        warns.append("CRC IDAT salah tetapi stream zlib utuh: kemungkinan hanya field CRC yang diubah")

    out, idat_done = [PNG_SIG, _chunk(b"IHDR", ihdr)], False
    if ct == 3 and not any(c[0] == b"PLTE" for c in chunks):
        out.append(_chunk(b"PLTE", bytes(v for i in range(1 << bd) for v in [i * 255 // ((1 << bd) - 1)] * 3)))
        warns.append("palet (PLTE) hilang -> dipakai palet abu-abu"); lossy = True
    for t, d, _, _ in chunks:
        if t in (b"IHDR", b"IEND"): continue
        if t == b"IDAT" and rebuild:
            if not idat_done: out.append(_chunk(b"IDAT", zlib.compress(raw))); idat_done = True
            continue
        out.append(_chunk(t, d))
    out.append(_chunk(b"IEND", b""))
    if not any(c[0] == b"IEND" for c in chunks): fixes.append("chunk IEND hilang -> ditambahkan")
    out = b"".join(out)
    return {"out": out, "fixes": fixes, "warns": warns, "lossy": lossy, "fatal": None, "tail": len(rest) if chunks[-1][0] == b"IEND" else 0}


JPG_MARKERS = {0xC0, 0xC1, 0xC2, 0xC4, 0xDA, 0xDB, 0xDD, 0xFE} | set(range(0xE0, 0xF0))


def _jpg_next_marker(b, start):
    for q in _find_all(b, b"\xff", start):
        if q + 3 < len(b) and b[q + 1] in JPG_MARKERS:
            end = q + 2 + int.from_bytes(b[q + 2:q + 4], "big")
            if b[q + 1] == 0xDA or (end < len(b) and b[end] == 0xFF): return q
    return -1


def _jpg_guess_marker(p):
    """Tebak jenis segmen dari isinya (p = payload tanpa marker & length)."""
    if p.startswith(b"JFIF\x00"): return 0xE0
    if p.startswith(b"Exif\x00"): return 0xE1
    if p and len(p) % 65 == 0 and all(p[i] <= 3 for i in range(0, len(p), 65)): return 0xDB
    if len(p) > 17 and p[0] in (0, 1, 16, 17) and 17 + sum(p[1:17]) <= len(p): return 0xC4
    if len(p) >= 9 and p[0] == 8 and len(p) == 6 + 3 * p[5]: return 0xC0
    if p and 1 <= p[0] <= 4 and len(p) == 4 + 2 * p[0]: return 0xDA
    return None


def _jpg_damaged_marker(b, pos):
    """Kalau di pos ada segmen utuh yang cuma 2 byte marker-nya ditimpa, return jenisnya."""
    length = int.from_bytes(b[pos + 2:pos + 4], "big")
    end = pos + 2 + length
    if length < 2 or b[end:end + 1] != b"\xff": return None
    return _jpg_guess_marker(bytes(b[pos + 4:end]))


def _jpg_decoder_warnings(blob):
    """Jalankan djpeg atau ImageMagick. Return (gagal_total, pesan_warning) atau None kalau tidak ada."""
    if shutil.which("djpeg"): cmd = ["djpeg"]
    elif shutil.which("magick"): cmd = ["magick", "jpg:-", "null:"]
    elif shutil.which("convert") and os.name != "nt": cmd = ["convert", "jpg:-", "null:"]  # di Windows 'convert' itu tool lain
    else: return None
    try:
        r = subprocess.run(cmd, input=blob, capture_output=True, timeout=30)
    except Exception:
        return None
    return r.returncode != 0 and b"remature" not in r.stderr, r.stderr.decode(errors="replace").strip()


def _jpg_find_dim(blob, off):
    """Salah satu dimensi SOF = 0: cari nilai terbesar yang tidak membuat djpeg kehabisan data."""
    if _jpg_decoder_warnings(blob[:off] + b"\x00\x08" + blob[off + 2:]) is None: return None
    def short(v):
        fatal, msg = _jpg_decoder_warnings(blob[:off] + struct.pack(">H", v) + blob[off + 2:])
        return fatal or "remature" in msg
    lo, hi = 1, 8192
    try:
        if short(lo): return None
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if short(mid): hi = mid - 1
            else: lo = mid
    except Exception:
        return None
    return lo if lo < 8192 else None


def repair_jpeg(data):
    fixes, warns, lossy = [], [], False
    b = data
    if not b.startswith(b"\xff\xd8\xff"):
        ident = re.search(rb"JFIF\x00|Exif\x00", b[:24])
        s = b.find(b"\xff\xd8\xff")
        first_len = int.from_bytes(b[4:6], "big")
        if ident:
            p = ident.start()
            app = b"\xff\xd8\xff" + (b"\xe0" if ident.group()[:1] == b"J" else b"\xe1")
            seg_len = b[p - 2:p] if p >= 6 else struct.pack(">H", 16)
            b = app + seg_len + b[p:]; fixes.append("SOI/marker APP di awal file rusak -> ditulis ulang")
        elif s > 0: b = b[s:]; fixes.append(f"{s} byte sampah sebelum SOI dibuang")
        elif first_len >= 2 and b[4 + first_len:5 + first_len] == b"\xff":
            kind = _jpg_guess_marker(b[6:4 + first_len]) or 0xE0
            b = b"\xff\xd8\xff" + bytes([kind]) + b[4:]; fixes.append("SOI rusak -> ditulis ulang (FFD8)")
        else:
            q = b.find(b"\xff\xdb")
            if q == -1 or b"\xff\xda" not in b: return None
            b = b"\xff\xd8" + b[q:]; fixes.append("header hilang -> dibangun ulang mulai dari tabel kuantisasi")
    b = bytearray(b)
    pos, seen, eoi_at = 2, set(), None
    while pos + 4 <= len(b):
        m = b[pos + 1]
        length = int.from_bytes(b[pos + 2:pos + 4], "big")
        end = pos + 2 + length
        if b[pos] != 0xFF or m not in JPG_MARKERS:
            if b[pos:pos + 2] == b"\xff\xd9": eoi_at = pos; break
            if b[pos] == 0xFF and m == 0xFF: del b[pos]; continue
            guess = _jpg_damaged_marker(b, pos)
            if guess:
                if guess == 0xC0 and b.count(b"\xff\xda") > 1: guess = 0xC2  # banyak scan = progressive
                fixes.append(f"marker rusak di offset {pos} ({bytes(b[pos:pos+2]).hex()}) -> ff{guess:02x}")
                b[pos], b[pos + 1] = 0xFF, guess; continue
            q = _jpg_next_marker(b, pos)
            if q == -1: break
            fixes.append(f"{q - pos} byte rusak di offset {pos} dibuang (resync ke marker berikutnya)")
            del b[pos:q]; continue
        next_ok = end <= len(b) and (m == 0xDA or (end < len(b) and b[end] == 0xFF))
        if not next_ok and end < len(b) and _jpg_damaged_marker(b, end):
            next_ok = True  # length benar; marker segmen BERIKUTNYA yang rusak (ditangani di iterasi depan)
        if not next_ok:
            q = _jpg_next_marker(b, pos + 4)
            if q == -1: break
            fixes.append(f"length segmen ff{m:02x} di offset {pos} salah ({length}) -> {q - pos - 2}")
            b[pos + 2:pos + 4] = struct.pack(">H", q - pos - 2); continue
        seen.add(m)
        if m in (0xC0, 0xC1, 0xC2) and length >= 8:
            if b[pos + 4] != 8 and length == 8 + 3 * b[pos + 9]:
                fixes.append(f"precision SOF salah ({b[pos + 4]}) -> 8"); b[pos + 4] = 8
            hh, ww = struct.unpack(">HH", bytes(b[pos + 5:pos + 9]))
            if not hh and ww:
                v = _jpg_find_dim(bytes(b) if bytes(b).endswith(b"\xff\xd9") else bytes(b) + b"\xff\xd9", pos + 5)
                if v:
                    b[pos + 5:pos + 7] = struct.pack(">H", v); hh = v; lossy = True
                    fixes.append(f"tinggi di SOF = 0 -> dihitung ulang: {v}")
                    warns.append("tinggi JPEG hanya bisa dipastikan per blok (8/16 px): mungkin ada beberapa baris sampah di bawah")
            if not hh or not ww:
                return {"out": None, "fixes": fixes, "warns": warns, "lossy": True,
                        "fatal": f"dimensi di SOF = {ww}x{hh}. JPEG tidak punya CRC, jadi ubah manual di offset {pos + 5} (tinggi) / {pos + 7} (lebar), 2 byte big-endian, lalu jalankan lagi"}
        if m != 0xDA: pos = end; continue
        # data entropi: cari marker asli berikutnya (FF00 & restart marker bukan marker)
        hit = None
        for mo in re.finditer(rb"\xff([^\x00\xff\xd0-\xd7])", bytes(b[end:])):
            if mo.group(1)[0] == 0xD9 or mo.group(1)[0] in (0xC4, 0xDA, 0xDB, 0xDD, 0xFE):
                hit = (end + mo.start(), mo.group(1)[0]); break
        if not hit: break
        if hit[1] == 0xD9: eoi_at = hit[0]; break
        pos = hit[0]
    missing = [name for name, ms in (("tabel kuantisasi (DQT)", {0xDB}), ("frame header (SOF)", {0xC0, 0xC1, 0xC2}),
                                     ("start of scan (SOS)", {0xDA})) if not (seen & ms)]
    if missing:
        return {"out": None, "fixes": fixes, "warns": warns, "lossy": True, "fatal": "segmen wajib hilang/rusak: " + ", ".join(missing)}
    tail, no_eoi = 0, eoi_at is None
    if no_eoi:
        b += b"\xff\xd9"; fixes.append("marker EOI (FFD9) hilang -> ditambahkan")
    else:
        tail = len(b) - eoi_at - 2
        b = b[:eoi_at + 2]
    return {"out": bytes(b), "fixes": fixes, "warns": warns, "lossy": lossy, "fatal": None, "tail": tail, "no_eoi": no_eoi}


def _unwrap_image(data):
    """Seluruh file di-XOR atau dibalik urutan byte-nya (bukan sekadar header rusak)."""
    rev = data[::-1]
    if rev.startswith(PNG_SIG) or (rev.startswith(b"\xff\xd8\xff") and rev.rstrip(b"\x00").endswith(b"\xff\xd9")):
        return rev, "urutan byte file terbalik -> dibalik"
    known = PNG_SIG + b"\x00\x00\x00\x0dIHDR"
    if len(data) > 16:
        ks = bytes(a ^ b for a, b in zip(data[:16], known))
        for p in range(1, 9):
            if any(ks[:p]) and all(ks[i] == ks[i % p] for i in range(16)):
                key = ks[:p]
                return bytes(c ^ key[i % p] for i, c in enumerate(data)), f"seluruh file di-XOR dengan key {key.hex()} -> dibalikkan"
        k = data[0] ^ 0xFF
        if k and data[1] ^ k == 0xD8 and data[2] ^ k == 0xFF and data[-1] ^ k == 0xD9:
            return data.translate(bytes(i ^ k for i in range(256))), f"seluruh file di-XOR 1 byte (0x{k:02x}) -> dibalikkan"
    return data, None


def verify_image(blob, kind):
    """(True/False/None, pesan). None = tidak ada decoder untuk memastikan."""
    msg, ok = "", None
    try:
        import io, warnings
        from PIL import Image
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with Image.open(io.BytesIO(blob)) as im: im.load()
        ok = True
    except ImportError: pass
    except Exception as e: ok, msg = False, str(e)
    dec = _jpg_decoder_warnings(blob) if kind == "jpg" else None
    if dec:
        fatal, warn = dec
        if fatal: ok, msg = False, warn
        else:
            if ok is None: ok = True
            if warn: msg = warn.splitlines()[0]
    return ok, msg


def repair_image(data, ext):
    """Diagnosis + repair. Return None kalau bukan gambar PNG/JPG, selain itu dict:
    kind, status ('valid'|'diperbaiki'|'sebagian'|'gagal'), fixes, warns, out."""
    data2, wrap = _unwrap_image(data)
    want = ALIAS.get(ext, ext)
    head = data2[:64]
    looks_png = head.startswith(PNG_SIG) or head[1:4] == b"PNG" or b"IHDR" in head
    looks_jpg = head.startswith(b"\xff\xd8\xff") or re.search(rb"JFIF\x00|Exif\x00", head[:24]) is not None
    if looks_png: order = ["png"]
    elif looks_jpg: order = ["jpg"]
    elif any(data2.startswith(s) for s, k in MAGIC): return None   # tipe lain yang jelas (zip, pdf, dst.)
    elif want == "png" or (b"IDAT" in data2 and b"IEND" in data2): order = ["png", "jpg"]
    elif want == "jpg" or (b"\xff\xdb" in data2 and b"\xff\xda" in data2): order = ["jpg", "png"]
    else: return None
    kind = r = None
    for k in order:
        try: r = (repair_png if k == "png" else repair_jpeg)(data2)
        except Exception as e:
            r = {"out": None, "fixes": [], "warns": [], "lossy": True, "fatal": f"parser gagal: {e}"}
        if r: kind = k; break
    if not r:
        return {"kind": order[0], "status": "gagal", "fixes": [], "out": None,
                "warns": ["struktur gambar tidak bisa dikenali (header & penanda internal rusak/hilang, atau terenkripsi)"]}
    fixes = ([wrap] if wrap else []) + r["fixes"]
    warns = r["warns"] + ([r["fatal"]] if r["fatal"] else [])
    res = {"kind": kind, "fixes": fixes, "warns": warns, "out": r["out"]}
    if r["out"] is None:
        res["status"] = "gagal"; return res
    if not fixes:  # tidak ada kerusakan struktur -> cek apakah benar bisa di-decode
        ok, msg = verify_image(data2, kind)
        if ok is False or msg:
            res["warns"] = warns + [f"struktur terlihat normal, tapi decoder melapor: {msg}. Data gambar di dalamnya kemungkinan "
                                    "rusak/dimensinya diubah; tidak bisa diperbaiki otomatis"]
            res["status"], res["out"] = "gagal", None
        else:
            res["status"], res["out"] = "valid", None
        return res
    ok, msg = verify_image(r["out"], kind)
    lossy = r["lossy"]
    if ok is False:
        res["warns"].append(f"hasil masih gagal di-decode: {msg}"); res["status"] = "gagal"
        return res
    if msg:
        res["warns"].append(f"decoder melapor: {msg} (sebagian gambar mungkin rusak/abu-abu)"); lossy = True
    elif r.get("no_eoi") and (b"\xff\xc2" in r["out"] or _jpg_decoder_warnings(r["out"]) is None):
        res["warns"].append("EOI hilang: file mungkin terpotong, cek bagian bawah gambar"); lossy = True
    if ok is None: res["warns"].append("Pillow tidak terpasang (pip install pillow): hasil belum diverifikasi dengan decoder")
    res["status"] = "sebagian" if (lossy or ok is None) else "diperbaiki"
    return res


def apply_repair(data, path, ext, outdir):
    """Jalankan repair_image(), tulis hasilnya, kembalikan (hasil, [Finding])."""
    r = repair_image(data, ext)
    if r is None: return None, []
    name = "PNG" if r["kind"] == "png" else "JPEG"
    r["path"] = None
    if r["status"] == "valid":
        return r, [Finding("INFO", f"Integritas {name}: tidak corrupt (struktur & decode OK)")]
    lines = [f"- diperbaiki: {x}" for x in r["fixes"]] + [f"! {x}" for x in r["warns"]]
    if r["out"] is not None:
        stem = os.path.splitext(os.path.basename(path))[0]
        r["path"] = os.path.join(outdir, f"repaired_{stem}.{r['kind']}")
        with open(r["path"], "wb") as fh: fh.write(r["out"])
        lines.append(f"Hasil repair: {r['path']} (file asli tidak diubah)")
        lines.append(f"Verifikasi manual: " + (f"pngcheck -v {r['path']}" if r["kind"] == "png" else f"file {r['path']}"))
    label = {"diperbaiki": "BERHASIL diperbaiki", "sebagian": "diperbaiki SEBAGIAN", "gagal": "GAGAL diperbaiki otomatis"}[r["status"]]
    return r, [Finding("PENTING", f"{name} kemungkinan corrupt/sengaja dirusak -> {label}", "\n".join(lines))]


def interesting_strings(data):
    words = re.findall(rb"[ -~]{6,}", data)
    keys = (b"flag", b"pass", b"secret", b"key", b"admin", b"token", b"http", b"BEGIN", b"ftp://", b"ssh")
    hit = [w.decode()[:120] for w in words if any(k in w.lower() for k in keys)]
    seen, uniq = set(), []
    for h in hit:
        if h not in seen: seen.add(h); uniq.append(h)
    return [Finding("MENARIK", f"{len(uniq)} string mencurigakan ditemukan", "\n".join(uniq[:12]))] if uniq else []


SECRET_RE = re.compile(
    rb"\b[A-Za-z_][A-Za-z0-9_]{0,24}?(?:KEY|PASS(?:WORD)?|SECRET|TOKEN|PWD)[A-Za-z0-9_]*\s*[:=]\s*[\"']?([!-~]{3,64}?)[\"']?(?=[\s,;\"'<>]|$)",
    re.IGNORECASE)
_SECRET_JUNK = {b"here", b"value", b"xxx", b"changeme", b"null", b"none", b"true", b"false"}


def find_candidate_secrets(data):
    """Cari token 'NAMA_KEY=nilai' / 'password: nilai' dst di DALAM file - calon key/password yang
    BISA LANGSUNG dicoba otomatis, beda dari interesting_strings() yang cuma menampilkan baris
    mentahnya tanpa ditindaklanjuti."""
    seen, out = set(), []
    for m in SECRET_RE.finditer(data):
        v = m.group(1)
        if v and v.lower() not in _SECRET_JUNK and v not in seen:
            seen.add(v); out.append(v)
    return out[:8]


def exploit_discovered_secrets(data, path, flag_re):
    """Untuk tiap candidate key/password yang ketemu DI DALAM FILE ITU SENDIRI, langsung coba:
    XOR repeating-key (apa adanya, dan kalau terlihat hex/base64, versi decode-nya juga).
    Melapor hasil KONKRET (flag ketemu / rasio printable / cuplikan + command persis yang
    memakai nama file asli), bukan cuma saran generik 'coba tool X'."""
    F, extra_flags = [], {}
    if len(data) > 20_000_000: return F, extra_flags
    for sec in find_candidate_secrets(data):
        variants = [("apa adanya", sec)]
        if re.fullmatch(rb"[0-9a-fA-F]{4,64}", sec) and len(sec) % 2 == 0:
            try: variants.append(("hex->byte", binascii.unhexlify(sec)))
            except Exception: pass
        try: variants.append(("base64->byte", base64.b64decode(sec + b"=" * (-len(sec) % 4), validate=True)))
        except Exception: pass
        secname = sec.decode(errors="replace")
        best = None
        for label, key in variants:
            if not key: continue
            out = bytes(b ^ key[i % len(key)] for i, b in enumerate(data))
            cmd = (f"python3 -c \"d=open('{path}','rb').read(); k={key!r}; "
                   f"print(bytes(b^k[i%len(k)] for i,b in enumerate(d)))\"")
            m = flag_re.search(out)
            if m:
                flag = m.group().decode(errors="ignore")
                extra_flags[flag] = (f"XOR repeating-key '{secname}' ({label})", "Tinggi")
                F.append(Finding("PENTING",
                    f"Key '{secname}' yang ada di file ini -> dicoba XOR repeating-key -> KETEMU FLAG",
                    f"Key diambil otomatis dari string '{secname}' yang ditemukan di file ini sendiri "
                    f"(varian: {label}). Flag: {flag}\nUlangi manual:\n{cmd}"))
                best = None
                break
            ratio = sum(32 <= c < 127 or c in (9, 10, 13) for c in out) / max(1, len(out))
            if best is None or ratio > best[0]: best = (ratio, label, cmd, out)
        else:
            if best and best[0] >= 0.6:
                ratio, label, cmd, out = best
                F.append(Finding("MENARIK" if ratio < 0.9 else "PENTING",
                    f"Key '{secname}' yang ada di file ini -> dicoba XOR repeating-key ({label}): {ratio*100:.0f}% hasil printable",
                    f"Belum ada flag yang kena regex, tapi hasilnya "
                    f"{'kemungkinan besar teks bermakna' if ratio >= 0.9 else 'sebagian terlihat seperti teks'} - cek manual:\n"
                    f"{cmd}\nCuplikan: {out[:120]!r}"))
    return F, extra_flags


# ================= TAHAP 2: decoder berantai + crypto klasik =================
def _b64(b):
    s = re.sub(rb"\s+", b"", b); return base64.b64decode(s + b"=" * (-len(s) % 4), validate=True)
def _b32(b):
    s = re.sub(rb"\s+", b"", b).upper(); return base64.b32decode(s + b"=" * (-len(s) % 8))
def _hex(b): return binascii.unhexlify(re.sub(rb"\s+|0x", b"", b))
def _bin(b):
    s = re.sub(rb"\s+", b"", b)
    if not re.fullmatch(rb"[01]+", s) or len(s) % 8: raise ValueError
    return bytes(int(s[i:i + 8], 2) for i in range(0, len(s), 8))
def _rot13(b): return codecs.decode(b.decode("latin-1"), "rot13").encode("latin-1")
def _b85(b): return base64.b85decode(re.sub(rb"\s+", b"", b))
def _atbash(b):
    out = bytearray(b)
    for i, c in enumerate(b):
        if 97 <= c <= 122: out[i] = 122 - (c - 97)
        elif 65 <= c <= 90: out[i] = 90 - (c - 65)
    return bytes(out)

DECODERS = [("base64", _b64), ("base32", _b32), ("base85", _b85), ("hex", _hex),
            ("binary", _bin), ("rot13", _rot13), ("atbash", _atbash),
            ("url", urllib.parse.unquote_to_bytes), ("reverse", lambda b: b[::-1]),
            ("zlib", zlib.decompress), ("gzip", gzip.decompress),
            ("bz2", bz2.decompress), ("lzma", lzma.decompress)]


def chain(seed, flag_re, depth, cap=300):
    out_hits, seen, nodes, q = [], set(), 0, [(seed, [])]
    while q and nodes < cap:
        cur, path = q.pop(0)
        for name, fn in DECODERS:
            try: out = fn(cur)
            except Exception: continue
            if not out or out == cur or out in seen: continue
            seen.add(out); nodes += 1
            for m in flag_re.finditer(out):
                out_hits.append((" -> ".join(path + [name]), m.group().decode(errors="ignore")))
            if len(path) + 1 < depth and len(out) < 20000 and (printable(out) or name in ("zlib", "gzip", "bz2", "lzma")):
                q.append((out, path + [name]))
    return out_hits


def chain_outputs(seed, depth, cap=300):
    """Kembalikan hasil decoder berantai agar format flag dari soal dapat diisi."""
    seen, nodes, q, outputs = set(), 0, [(seed, [])], []
    while q and nodes < cap:
        cur, path = q.pop(0)
        for name, fn in DECODERS:
            try:
                out = fn(cur)
            except Exception:
                continue
            if not out or out == cur or out in seen:
                continue
            seen.add(out); nodes += 1
            next_path = path + [name]
            outputs.append((next_path, out))
            if len(next_path) < depth and len(out) < 20_000 and (printable(out) or name in ("zlib", "gzip", "bz2", "lzma")):
                q.append((out, next_path))
    return outputs


def extract_flag_format(data):
    """Ambil prefix format seperti picoCTF{PESAN_ASLI} dari deskripsi soal."""
    match = re.search(rb"(?i)(?:format|flag)\s*[:=]\s*([A-Za-z0-9_-]+)\{PESAN_ASLI\}", data)
    return match.group(1).decode(errors="replace") if match else None


def explicit_substitution_decode(data):
    """Decode data memakai pemetaan plaintext->ciphertext yang tertulis di soal."""
    match = re.search(rb"plaintext\s+([A-Za-z]{26})\s*(?:->|" + b"\xe2\x86\x92" + rb")\s*ciphertext\s*([A-Za-z]{26})", data, re.I)
    if not match:
        return None
    plain_alpha = match.group(1).upper()
    cipher_alpha = match.group(2).upper()
    inverse = dict(zip(cipher_alpha, plain_alpha))
    data_match = re.search(rb"(?mi)^\s*Data\s*:\s*([A-Za-z0-9_ -]+)\s*$", data)
    if not data_match:
        return None
    token = data_match.group(1).strip()
    route = "pemetaan plaintext->ciphertext eksplisit"
    if re.fullmatch(rb"(?:[0-9a-fA-F]{2})+", token):
        try:
            token = binascii.unhexlify(token)
            route = "hex -> pemetaan plaintext->ciphertext eksplisit"
        except (binascii.Error, ValueError):
            return None
    decoded = bytearray()
    for value in token:
        upper = value - 32 if 97 <= value <= 122 else value
        if upper in inverse:
            mapped = inverse[upper]
            decoded.append(mapped + 32 if 97 <= value <= 122 else mapped)
        else:
            decoded.append(value)
    return bytes(decoded), token.decode(errors="replace"), route


def _data_token(data, label="Data"):
    match = re.search(rb"(?mi)^\s*" + re.escape(label.encode()) + rb"\s*:\s*([^\s]+)\s*$", data)
    return match.group(1) if match else None


def directed_crypto_decode(data):
    """Ikuti instruksi eksplisit pada soal sebelum memakai tebakan statistik."""
    text = data.decode(errors="ignore")
    lower = text.lower()
    token = _data_token(data)
    if not token:
        return None
    raw = token
    route = []
    if re.fullmatch(rb"(?:[0-9a-fA-F]{2})+", raw) and ("hex" in lower or "byte" in lower):
        try:
            raw = binascii.unhexlify(raw)
            route.append("hex")
        except (binascii.Error, ValueError):
            return None
    if "xor" in lower:
        match = re.search(r"0x([0-9a-fA-F]{1,2})", text)
        if match:
            key = int(match.group(1), 16)
            raw = bytes(value ^ key for value in raw)
            route.append(f"xor key=0x{key:02X}")
            return raw, " -> ".join(route), f"key 0x{key:02X}"
    if "vigenere" in lower:
        match = re.search(r"kunci\s+([A-Za-z]+)", text, re.I)
        if match:
            key = match.group(1).upper()
            raw = vigenere_decrypt(raw, bytes(ord(char) - 65 for char in key))
            route.append(f"vigenere key={key}")
            return raw, " -> ".join(route), f"key {key}"
    if "affine" in lower:
        match = re.search(r"\ba\s*=\s*(\d+)\D+\bb\s*=\s*(\d+)", text, re.I)
        if match:
            a_value, b_value = int(match.group(1)) % 26, int(match.group(2)) % 26
            inverse = next((candidate for candidate in range(26)
                            if (a_value * candidate) % 26 == 1), None)
            if inverse is not None:
                output = bytearray()
                for value in raw:
                    if 65 <= value <= 90:
                        output.append(65 + inverse * ((value - 65) - b_value) % 26)
                    elif 97 <= value <= 122:
                        output.append(97 + inverse * ((value - 97) - b_value) % 26)
                    else:
                        output.append(value)
                route.append(f"affine a={a_value}, b={b_value}, inverse={inverse}")
                return bytes(output), " -> ".join(route), f"a={a_value}, b={b_value}, inverse={inverse}"
    if "plaintext" in lower and "ciphertext" in lower:
        explicit = explicit_substitution_decode(data)
        if explicit:
            return explicit[0], explicit[2], "pemetaan eksplisit"
    direct_map = re.search(rb"ciphertext\s*(?:->|" + b"\xe2\x86\x92" + rb")\s*plaintext\s*(?:adalah|:)\s*([A-Za-z]{26})", data, re.I)
    if direct_map:
        plain_alpha = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        inverse = dict(zip(plain_alpha, direct_map.group(1).upper()))
        output = bytearray()
        for value in raw:
            upper = value - 32 if 97 <= value <= 122 else value
            mapped = inverse.get(upper, value)
            output.append(mapped + 32 if 97 <= value <= 122 and upper in inverse else mapped)
        return bytes(output), " -> ".join(route + ["peta ciphertext->plaintext"]), "arah peta dekripsi"
    if "atbash" in lower or "cermin" in lower:
        if "balik" in lower or "reverse" in lower:
            raw = raw[::-1]
            route.append("reverse")
        raw = _atbash(raw)
        route.append("atbash")
        return raw, " -> ".join(route), "tanpa key"
    if "key:" in lower and "base64" in lower and "kata kunci" in lower:
        key_match = re.search(rb"(?mi)^\s*KEY\s*:\s*([^\s]+)\s*$", data)
        if key_match:
            try:
                keyword = base64.b64decode(key_match.group(1), validate=True).decode().upper()
                cipher_alpha = "".join(dict.fromkeys(keyword + "ABCDEFGHIJKLMNOPQRSTUVWXYZ"))
                inverse = dict(zip(cipher_alpha, "ABCDEFGHIJKLMNOPQRSTUVWXYZ"))
                output = bytes(ord(inverse.get(chr(value), chr(value))) for value in raw)
                return output, " -> ".join(route + ["base64 key -> keyed substitution"]), f"keyword {keyword}"
            except (ValueError, UnicodeError, binascii.Error):
                pass
    return None


def directed_manual_command(data):
    """Buat perintah Python mandiri sesuai instruksi crypto eksplisit."""
    token = _data_token(data)
    if not token:
        return ""
    text = data.decode(errors="ignore")
    lower = text.lower()
    token_text = token.decode(errors="replace")
    is_hex = bool(re.fullmatch(rb"(?:[0-9a-fA-F]{2})+", token)) and ("hex" in lower or "byte" in lower)
    raw_expr = f"bytes.fromhex({token_text!r})" if is_hex else f"{token!r}"
    lines = ["from base64 import b64decode", "import string", f"raw = {raw_expr}"]
    if "xor" in lower:
        match = re.search(r"0x([0-9a-fA-F]{1,2})", text)
        if match:
            lines += [f"raw = bytes(value ^ 0x{match.group(1)} for value in raw)", "print(raw.decode(errors='replace'))"]
    elif "vigenere" in lower:
        match = re.search(r"kunci\s+([A-Za-z]+)", text, re.I)
        if match:
            key = match.group(1).upper()
            lines += [f"key = {key!r}; out=[]; index=0",
                      "for value in raw:",
                      "    if 65 <= value <= 90: out.append(65 + (value - 65 - (ord(key[index % len(key)]) - 65)) % 26); index += 1",
                      "    elif 97 <= value <= 122: out.append(97 + (value - 97 - (ord(key[index % len(key)]) - 65)) % 26); index += 1",
                      "    else: out.append(value)", "print(bytes(out).decode(errors='replace'))"]
    elif "affine" in lower:
        match = re.search(r"\ba\s*=\s*(\d+)\D+\bb\s*=\s*(\d+)", text, re.I)
        if match:
            a_value, b_value = int(match.group(1)) % 26, int(match.group(2)) % 26
            inverse = next((candidate for candidate in range(26) if (a_value * candidate) % 26 == 1), None)
            if inverse is not None:
                lines += [f"a={a_value}; b={b_value}; inverse={inverse}; out=[]",
                          "for value in raw:",
                          "    if 65 <= value <= 90: out.append(65 + inverse * ((value - 65) - b) % 26)",
                          "    elif 97 <= value <= 122: out.append(97 + inverse * ((value - 97) - b) % 26)",
                          "    else: out.append(value)", "print(bytes(out).decode(errors='replace'))"]
            else:
                return ""
    elif "plaintext" in lower and "ciphertext" in lower:
        match = re.search(r"plaintext\s+([A-Za-z]{26})\s*(?:->|→)\s*ciphertext\s*([A-Za-z]{26})", text, re.I)
        if match:
            lines += [f"plain={match.group(1).upper()!r}; cipher={match.group(2).upper()!r}",
                      "inverse=dict(zip(cipher, plain)); print(''.join(inverse.get(chr(value), chr(value)) for value in raw))"]
    elif "ciphertext" in lower and "plaintext" in lower:
        match = re.search(r"ciphertext\s*(?:->|→)\s*plaintext\s*(?:adalah|:)\s*([A-Za-z]{26})", text, re.I)
        if match:
            lines += [f"mapping={match.group(1).upper()!r}; print(''.join(mapping[value - 65] if 65 <= value <= 90 else chr(value) for value in raw))"]
    elif "key:" in lower and "base64" in lower and "kata kunci" in lower:
        match = re.search(r"(?im)^\s*KEY\s*:\s*([^\s]+)", text)
        if match:
            lines += [f"keyword=b64decode({match.group(1)!r}).decode().upper()",
                      "alphabet=''.join(dict.fromkeys(keyword + string.ascii_uppercase))",
                      "inverse=dict(zip(alphabet, string.ascii_uppercase)); print(''.join(inverse.get(chr(value), chr(value)) for value in raw))"]
    elif "atbash" in lower or "cermin" in lower:
        if "balik" in lower or "reverse" in lower:
            lines.append("raw = raw[::-1]")
        lines += ["print(bytes(90-(value-65) if 65<=value<=90 else 122-(value-97) if 97<=value<=122 else value for value in raw).decode(errors='replace'))"]
    else:
        return ""
    return "python3 - <<'PY\n" + "\n".join(lines) + "\nPY"


def find_formatted_flags(data, depth, deep=False, hint="", allowed_ciphers=None):
    """Isi placeholder PESAN_ASLI dari hasil decode berantai."""
    prefix = extract_flag_format(data)
    if not prefix:
        return {}, [], None
    directed = directed_crypto_decode(data)
    if directed and allowed_ciphers:
        route_text = directed[1].lower()
        route_family = ("caesar" if "caesar" in route_text else
                        "atbash" if "atbash" in route_text else
                        "vigenere" if "vigenere" in route_text else
                        "affine" if "affine" in route_text else
                        "xor" if "xor" in route_text else
                        "substitution" if ("pemetaan" in route_text or "substitution" in route_text or "keyed" in route_text) else
                        "encoding")
        if route_family not in allowed_ciphers:
            directed = None
    if directed:
        decoded, route, key_note = directed
        if re.fullmatch(rb"[A-Za-z0-9][A-Za-z0-9_-]{2,100}", decoded):
            payload = decoded.decode(errors="replace")
            flag = f"{prefix}{{{payload}}}"
            return {flag: (route + " -> isi format flag", "Tinggi")}, [
                Finding("PENTING", f"Format flag {prefix}{{PESAN_ASLI}} berhasil diisi",
                        f"Pesan asli: {payload}\nFlag: {flag}\nJalur decode: {route}\n{key_note}")
            ], prefix
    explicit = explicit_substitution_decode(data) if not allowed_ciphers or "substitution" in allowed_ciphers else None
    if explicit:
        decoded, source_token, route = explicit
        payload = decoded.decode(errors="replace")
        if re.fullmatch(rb"[A-Za-z0-9][A-Za-z0-9_-]{2,100}", decoded):
            flag = f"{prefix}{{{payload}}}"
            return {flag: (route + " -> isi format flag", "Tinggi")}, [
                Finding("PENTING", f"Format flag {prefix}{{PESAN_ASLI}} berhasil diisi",
                        f"Pesan asli: {payload}\nFlag: {flag}\nData cipher: {source_token}\nJalur decode: {route}")
            ], prefix
    seeds = [data] if len(data) <= 100_000 else []
    seeds += list(set(re.findall(rb"[A-Za-z0-9+/=]{12,}", data)))[:300]
    seeds += list(set(re.findall(rb"[A-Za-z0-9_-]{8,}", data)))[:300]
    seeds += list(set(re.findall(rb"(?:[0-9a-fA-F]{2}){6,}", data)))[:100]
    hint_lower = ((hint or "") + " " + data[:4000].decode(errors="ignore")).lower()
    flags, findings, best = {}, [], None
    for seed in seeds:
        for path, output in chain_outputs(seed, depth, 500 if deep else 300):
            token = output.strip()
            if not re.fullmatch(rb"[A-Za-z0-9][A-Za-z0-9_-]{2,100}", token):
                continue
            if not any(step in ("hex", "atbash", "reverse", "base64", "base32") for step in path):
                continue
            route_score = (5 if "atbash" in path else 0,
                           3 if "hex" in path and "hex" in hint_lower else 0,
                           -len(path))
            if best is None or route_score > best[0]:
                best = (route_score, path, token)
    if best is not None:
        _, path, token = best
        payload = token.decode(errors="replace")
        flag = f"{prefix}{{{payload}}}"
        route = " -> ".join(path) + " -> isi format flag"
        flags[flag] = (route, "Tinggi")
        findings.append(Finding("PENTING", f"Format flag {prefix}{{PESAN_ASLI}} berhasil diisi",
                                f"Pesan asli: {payload}\nFlag: {flag}\nJalur decode: {route}"))
    return flags, findings, prefix


def xor_single_byte(data, flag_re):
    hits = []
    for key in range(1, 256):
        out = bytes(b ^ key for b in data)
        for m in flag_re.finditer(out):
            hits.append((f"xor key=0x{key:02x}", m.group().decode(errors="ignore")))
    return hits


def hex_xor_analysis(data, flag_re, path):
    """Analisis khusus ciphertext ASCII-hex yang umum pada soal XOR.

    Decode hex terlebih dahulu, lalu coba seluruh key satu-byte pada hasilnya.
    Temuan hanya dinaikkan menjadi flag bila regex flag cocok persis.
    """
    compact = re.sub(rb"\s+", b"", data)
    if len(compact) < 2 or len(compact) % 2 or not re.fullmatch(rb"[0-9a-fA-F]+", compact):
        return [], {}
    try: decoded = binascii.unhexlify(compact)
    except (binascii.Error, ValueError): return [], {}
    findings, flags = [Finding("MENARIK", "Teks berisi ciphertext hex valid",
                                f"{len(compact)} karakter hex -> {len(decoded)} byte. Langkah berikutnya diuji pada byte hasil decode, bukan string hex mentah.")], {}
    for how, flag in xor_single_byte(decoded, flag_re):
        flags.setdefault(flag, (f"hex decode -> {how}", "Tinggi"))
        key = how.split("=")[-1]
        findings.append(Finding("PENTING", f"XOR satu-byte berhasil setelah hex decode (key {key})",
                                f"Flag terdeteksi: {flag}\nReproduksi Linux/WSL: xxd -r -p {path} > decoded.bin && python3 -c \"d=open('decoded.bin','rb').read(); print(bytes(b ^ int('{key}',16) for b in d))\""))
    if not flags:
        findings.append(Finding("INFO", "Hex berhasil didecode, XOR satu-byte belum menemukan flag",
                                "Uji repeating-key XOR dengan xortool pada decoded.bin dan ukur skor plaintext."))
    return findings, flags


def caesar(data, flag_re):
    hits = []
    for shift in range(1, 26):
        out = bytearray(data)
        for i, c in enumerate(data):
            if 97 <= c <= 122: out[i] = 97 + (c - 97 + shift) % 26
            elif 65 <= c <= 90: out[i] = 65 + (c - 65 + shift) % 26
        for m in flag_re.finditer(bytes(out)):
            hits.append((f"caesar shift={shift}", m.group().decode(errors="ignore")))
    return hits


def vigenere_decrypt(cipher, key):
    out = bytearray(); ki = 0; klen = len(key)
    for c in cipher:
        if 65 <= c <= 90:
            out.append(65 + (c - 65 - key[ki % klen]) % 26); ki += 1
        elif 97 <= c <= 122:
            out.append(97 + (c - 97 - key[ki % klen]) % 26); ki += 1
        else:
            out.append(c)
    return bytes(out)


def vigenere_crack(data, flag_re, cribs=(b"FLAG", b"CTF", b"PICOCTF", b"HTB", b"THM"), search_limit=3000):
    """Known-plaintext/crib attack: asumsikan prefix flag (mis. 'FLAG') ada di suatu
    posisi pada hasil dekripsi, lalu turunkan key Vigenere dari posisi itu.
    PENTING: key index di Vigenere maju berdasarkan JUMLAH huruf alfabet sejak awal
    buffer (bukan posisi byte), jadi key yang diturunkan dari jendela crib harus
    digeser (offset) sesuai jumlah huruf alfabet SEBELUM posisi crib tsb -
    tanpa koreksi ini key yang diturunkan salah fase dan tidak pernah match.
    Keterbatasan: hanya menemukan key yang panjangnya habis membagi panjang crib."""
    hits = []
    limit = min(len(data), search_limit)
    prefix = [0] * (limit + 1)
    for idx in range(limit):
        c = data[idx]
        prefix[idx + 1] = prefix[idx] + (1 if (65 <= c <= 90 or 97 <= c <= 122) else 0)
    for crib in cribs:
        crib_u = crib.upper(); L = len(crib_u)
        for s in range(0, max(0, limit - L)):
            seg = data[s:s + L]
            derived = []
            ok = True
            for i in range(L):
                pc = crib_u[i]
                cc = seg[i]
                if not (65 <= cc <= 90 or 97 <= cc <= 122):
                    ok = False; break
                cc_u = cc if cc < 97 else cc - 32
                derived.append((cc_u - pc) % 26)
            if not ok: continue
            off = prefix[s]  # jumlah huruf alfabet sebelum posisi crib
            key_from_zero = [0] * L
            for i in range(L):
                key_from_zero[(off + i) % L] = derived[i]
            divisors = [d for d in range(1, L + 1) if L % d == 0]
            real_key = key_from_zero
            for d in divisors:
                if all(key_from_zero[j] == key_from_zero[j % d] for j in range(L)):
                    real_key = key_from_zero[:d]; break
            decrypted = vigenere_decrypt(data, bytes(real_key))
            for m in flag_re.finditer(decrypted):
                keystr = "".join(chr(65 + k) for k in real_key)
                hits.append((f"vigenere key={keystr}", m.group().decode(errors="ignore")))
    return hits


# ---------------- analisis cipher klasik berbasis skor ----------------
_ENGLISH_FREQ = (0.082, 0.015, 0.028, 0.043, 0.127, 0.022, 0.020,
                 0.061, 0.070, 0.0015, 0.0077, 0.040, 0.024, 0.067,
                 0.075, 0.019, 0.00095, 0.060, 0.063, 0.091, 0.028,
                 0.024, 0.0024, 0.0015, 0.020, 0.00074)
_COMMON_NGRAMS = (b"THE", b"AND", b"ING", b"ION", b"THIS", b"THAT", b"FLAG",
                  b"CTF", b"KEY", b"IS", b"TO", b"OF", b"IN", b"ON", b"FOR")


def _english_score(blob):
    """Nilai kasar keterbacaan bahasa Inggris untuk memilih kandidat cipher."""
    if not blob:
        return -100.0
    upper = bytes(blob).upper()
    letters = [c - 65 for c in upper if 65 <= c <= 90]
    printable_ratio = sum(32 <= c < 127 or c in (9, 10, 13) for c in blob) / len(blob)
    if not letters:
        return printable_ratio * 2.0 - 4.0
    counts = Counter(letters)
    n = len(letters)
    chi = sum(((counts.get(i, 0) - n * _ENGLISH_FREQ[i]) ** 2) /
              max(1.0, n * _ENGLISH_FREQ[i]) for i in range(26))
    ngrams = sum(upper.count(token) * (3.0 if len(token) >= 4 else 1.0)
                 for token in _COMMON_NGRAMS)
    spaces = upper.count(b" ") + upper.count(b"\n")
    return printable_ratio * 3.0 + ngrams + min(spaces, 40) * 0.05 - chi / max(1.0, n) * 0.35


def _flag_hits(blob, flag_re):
    return [m.group().decode(errors="replace") for m in flag_re.finditer(blob)]


def _caesar_decrypt(blob, shift):
    out = bytearray(blob)
    for i, c in enumerate(blob):
        if 65 <= c <= 90:
            out[i] = 65 + (c - 65 - shift) % 26
        elif 97 <= c <= 122:
            out[i] = 97 + (c - 97 - shift) % 26
    return bytes(out)


def _atbash_bytes(blob):
    return _atbash(blob)


def _affine_decrypt(blob, a, b):
    inv = next((x for x in range(26) if (a * x) % 26 == 1), None)
    if inv is None:
        raise ValueError("a tidak memiliki invers modulo 26")
    out = bytearray(blob)
    for i, c in enumerate(blob):
        if 65 <= c <= 90:
            out[i] = 65 + (inv * ((c - 65) - b)) % 26
        elif 97 <= c <= 122:
            out[i] = 97 + (inv * ((c - 97) - b)) % 26
    return bytes(out)


def _substitution_candidate(blob):
    """Tebakan substitusi monoalfabetik lewat pemetaan frekuensi ETAOIN."""
    letters = bytes(c for c in blob.upper() if 65 <= c <= 90)
    if len(letters) < 12:
        return blob, "frekuensi terlalu pendek"
    cipher_order = [c for c, _ in Counter(letters).most_common()]
    plain_order = list(b"ETAOINSHRDLCUMWFGYPBVKJXQZ")
    mapping = dict(zip(cipher_order, plain_order))
    out = bytearray(blob)
    for i, c in enumerate(blob):
        u = c - 32 if 97 <= c <= 122 else c
        if u in mapping:
            p = mapping[u]
            out[i] = p + 32 if 97 <= c <= 122 else p
    key = " ".join(f"{chr(k)}->{chr(v)}" for k, v in mapping.items())
    return bytes(out), key


def _vigenere_frequency_candidate(blob, key_len):
    positions = []
    column_index = 0
    for c in blob:
        if 65 <= c <= 90 or 97 <= c <= 122:
            positions.append((c - 65 if c <= 90 else c - 97, column_index % key_len))
            column_index += 1
    key = []
    for col in range(key_len):
        column = [value for value, col_idx in positions if col_idx == col]
        if not column:
            key.append(0)
            continue
        best_shift, best_chi = 0, float("inf")
        for shift in range(26):
            counts = Counter((x - shift) % 26 for x in column)
            n = len(column)
            chi = sum(((counts.get(i, 0) - n * _ENGLISH_FREQ[i]) ** 2) /
                      max(1.0, n * _ENGLISH_FREQ[i]) for i in range(26))
            if chi < best_chi:
                best_chi, best_shift = chi, shift
        key.append(best_shift)
    return vigenere_decrypt(blob, bytes(key)), "".join(chr(65 + k) for k in key)


def _repeating_xor_candidate(blob):
    """Tebak XOR berulang memakai jarak Hamming lalu skor byte tiap kolom."""
    best_len, best_distance = 1, float("inf")
    for key_len in range(2, min(13, max(3, len(blob) // 4))):
        blocks = [blob[i:i + key_len] for i in range(0, key_len * 4, key_len)]
        if any(len(block) != key_len for block in blocks):
            continue
        distances = []
        for left, right in zip(blocks, blocks[1:]):
            distances.append(sum(bin(x ^ y).count("1") for x, y in zip(left, right)) / key_len)
        distance = sum(distances) / max(1, len(distances))
        if distance < best_distance:
            best_len, best_distance = key_len, distance
    key = bytearray()
    for idx in range(best_len):
        column = blob[idx::best_len]
        best_byte, best_score = 0, -float("inf")
        for candidate in range(256):
            score = _english_score(bytes(c ^ candidate for c in column))
            if score > best_score:
                best_byte, best_score = candidate, score
        key.append(best_byte)
    output = bytes(c ^ key[i % len(key)] for i, c in enumerate(blob))
    return output, key.hex()


def _repeating_xor_crib(blob, flag_re):
    """Turunkan key XOR berulang dari pola awal flag yang umum."""
    cribs = (b"FLAG{", b"CTF{", b"PICOCTF{")
    for key_len in range(2, 13):
        for crib in cribs:
            if len(blob) < len(crib):
                continue
            for start in range(0, len(blob) - len(crib) + 1):
                key = [None] * key_len
                valid = True
                for offset, plain in enumerate(crib):
                    slot = (start + offset) % key_len
                    value = blob[start + offset] ^ plain
                    if key[slot] is not None and key[slot] != value:
                        valid = False
                        break
                    key[slot] = value
                if not valid or any(value is None for value in key):
                    continue
                raw_key = bytes(key)
                output = bytes(c ^ raw_key[i % key_len] for i, c in enumerate(blob))
                hits = _flag_hits(output, flag_re)
                if hits:
                    return output, raw_key.hex(), hits
    return None


def classical_cryptanalysis(data, flag_re, path, deep=False, hint="", only_ciphers=None):
    """Cari kandidat Caesar, Atbash, Vigenère, Affine, substitusi, dan XOR.

    Fungsi hanya mengolah byte di memori. Ia menghasilkan kandidat untuk laporan,
    bukan mengeksekusi isi file atau menjalankan solver eksternal.
    """
    findings, flags, candidates = [], {}, []
    if len(data) > 2_000_000 and not deep:
        return findings, flags, candidates
    runs = re.findall(rb"[ -~\r\n]{24,}", data[:10_000_000 if deep else 2_000_000])
    if printable(data[: min(len(data), 4000)]):
        runs.append(data[: min(len(data), 20_000 if deep else 8_000)])
    unique_runs = []
    seen = set()
    for run in sorted(runs, key=len, reverse=True)[:40 if deep else 16]:
        run = run.strip()
        if len(run) >= 12 and run not in seen:
            seen.add(run); unique_runs.append(run)
    if not unique_runs:
        # Ciphertext XOR berulang sering berupa byte biner sehingga tidak lolos
        # filter teks printable. Uji jalur khusus ini pada input kecil.
        if data and len(data) <= (2_000_000 if deep else 300_000):
            crib_result = _repeating_xor_crib(data, flag_re)
            if crib_result:
                out, key, hits = crib_result
                preview = re.sub(rb"\s+", b" ", out[:220]).decode(errors="replace")
                candidates.append({"cipher": "XOR repeating-key", "key": f"hex:{key}",
                                   "score": round(_english_score(out), 3), "preview": preview,
                                   "plaintext": out[:20_000].decode(errors="replace"), "source": "flag crib"})
                for flag in hits:
                    flags.setdefault(flag, (f"XOR repeating-key key=hex:{key}", "Tinggi"))
                findings.append(Finding("PENTING", f"XOR repeating-key berhasil, key hex:{key}",
                    f"Flag: {', '.join(hits)}\nPreview hasil decode: {preview}"))
                return findings, flags, candidates
            out, key = _repeating_xor_candidate(data)
            score = _english_score(out)
            if score >= 2.0:
                preview = re.sub(rb"\s+", b" ", out[:220]).decode(errors="replace")
                candidates.append({"cipher": "XOR repeating-key", "key": f"hex:{key}",
                                   "score": round(score, 3), "preview": preview,
                                   "plaintext": out[:20_000].decode(errors="replace"), "source": "byte stream"})
                hits = _flag_hits(out, flag_re)
                for flag in hits:
                    flags.setdefault(flag, (f"XOR repeating-key key=hex:{key}", "Tinggi"))
                findings.append(Finding("PENTING" if hits else "MENARIK",
                    f"XOR repeating-key {'berhasil' if hits else 'memiliki kandidat'} key hex:{key}",
                    f"Skor keterbacaan {score:.2f}. Preview hasil decode: {preview}"))
        return findings, flags, candidates
    hint_lower = (hint or "").lower()
    preferred = set()
    if any(word in hint_lower for word in ("atbash", "cermin", "pasangan cermin")):
        preferred.add("Atbash")
    if any(word in hint_lower for word in ("caesar", "shift", "geser", "pergeseran")):
        preferred.add("Caesar")
    if "vigenere" in hint_lower or "vigenère" in hint_lower:
        preferred.add("Vigenere")
    if "affine" in hint_lower:
        preferred.add("Affine")
    if "substitution" in hint_lower or "substitusi" in hint_lower:
        preferred.add("Substitution")
    if "xor" in hint_lower:
        preferred.update(("XOR satu-byte", "XOR repeating-key"))
    for source_index, blob in enumerate(unique_runs[:12]):
        # Cipher klasik beroperasi pada teks, jadi byte dengan NUL/control berat dilewati.
        if sum(c < 9 or (13 < c < 32) for c in blob) > len(blob) * 0.10:
            continue
        pool = []
        for shift in range(26):
            out = _caesar_decrypt(blob, shift)
            pool.append(("Caesar", f"shift={shift}", out, _english_score(out)))
        out = _atbash_bytes(blob)
        pool.append(("Atbash", "tanpa kunci", out, _english_score(out)))
        for a in (1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25):
            for b in range(26):
                out = _affine_decrypt(blob, a, b)
                pool.append(("Affine", f"a={a}, b={b}", out, _english_score(out)))
        out, key = _substitution_candidate(blob)
        pool.append(("Substitution", key, out, _english_score(out)))
        for key_byte in range(256):
            out = bytes(c ^ key_byte for c in blob)
            pool.append(("XOR satu-byte", f"0x{key_byte:02x}", out, _english_score(out)))
        out, key = _repeating_xor_candidate(blob)
        pool.append(("XOR repeating-key", f"hex:{key}", out, _english_score(out)))
        # Vigenère panjang 1..12 dipilih dari skor plaintext. Batas ini cukup untuk
        # soal pemula dan menjaga jumlah kandidat tetap terkendali.
        for key_len in range(1, 13 if deep else 9):
            out, key = _vigenere_frequency_candidate(blob, key_len)
            pool.append(("Vigenere", key, out, _english_score(out)))
        if only_ciphers:
            pool = [item for item in pool if item[0].lower().replace(" satu-byte", "").replace(" repeating-key", "") in only_ciphers]
        pool.sort(key=lambda item: item[3] + (4.0 if item[0] in preferred else 0.0), reverse=True)
        seen_types = set()
        for cipher, key, out, score in pool:
            if cipher in seen_types:
                continue
            seen_types.add(cipher)
            hits = _flag_hits(out, flag_re)
            preview = re.sub(rb"\s+", b" ", out[:220]).decode(errors="replace")
            candidate = {"cipher": cipher, "key": key, "score": round(score, 3),
                         "preview": preview, "plaintext": out[:20_000].decode(errors="replace"),
                         "source": f"teks/runs[{source_index}]"}
            candidates.append(candidate)
            if hits:
                for flag in hits:
                    flags.setdefault(flag, (f"{cipher} key={key}", "Tinggi"))
                findings.append(Finding("PENTING", f"{cipher} berhasil, kandidat key {key}",
                    f"Flag: {', '.join(hits)}\nPreview: {preview}"))
            elif score >= 0.9:
                findings.append(Finding("MENARIK", f"Kandidat {cipher}, tebakan key {key}",
                    f"Skor keterbacaan {score:.2f}. Preview hasil decode: {preview}"))
        # Hindari spam dari banyak run identik. Satu run teratas cukup untuk laporan.
        if candidates:
            break
    return findings, flags, candidates[:12]


def find_flags(data, flag_re, depth, deep=False):
    hits = {}
    for m in flag_re.finditer(data):
        hits[m.group().decode(errors="ignore")] = ("raw", "Tinggi")
    for m in flag_re.finditer(data[::-1]):
        hits.setdefault(m.group().decode(errors="ignore"), ("reversed", "Sedang"))
    seeds = [data] if len(data) <= 100_000 else []
    seeds += list(set(re.findall(rb"[A-Za-z0-9+/=]{12,}", data)))[:300]
    seeds += list(set(re.findall(rb"[A-Za-z0-9_-]{8,}", data)))[:300]
    seeds += list(set(re.findall(rb"(?:[0-9a-fA-F]{2}){6,}", data)))[:100]
    for s in seeds:
        for how, flag in chain(s, flag_re, depth):
            hits.setdefault(flag, (how, "Sedang"))
    if len(data) < 5000 or deep:
        for how, flag in xor_single_byte(data, flag_re):
            hits.setdefault(flag, (how, "Sedang"))
        for how, flag in caesar(data, flag_re):
            hits.setdefault(flag, (how, "Sedang"))
        if printable(data[:500]):
            for how, flag in vigenere_crack(data, flag_re):
                hits.setdefault(flag, (how, "Sedang"))
    return hits


# ================= PARSER LSB PNG MANUAL (bukan zsteg) =================
def png_decode_raw(data):
    """Decoder PNG manual: baca IHDR+IDAT, unfilter scanline. Hanya mendukung
    bit depth 8 dan non-interlaced (keterbatasan yang sengaja disederhanakan)."""
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        raise ValueError("bukan PNG")
    i = 8; width = height = bitdepth = colortype = interlace = None; idat = b""
    while i + 8 <= len(data):
        length = int.from_bytes(data[i:i + 4], "big")
        ctype = data[i + 4:i + 8]
        chunk = data[i + 8:i + 8 + length]
        if ctype == b"IHDR":
            width, height = int.from_bytes(chunk[0:4], "big"), int.from_bytes(chunk[4:8], "big")
            bitdepth, colortype, interlace = chunk[8], chunk[9], chunk[12]
        elif ctype == b"IDAT":
            idat += chunk
        elif ctype == b"IEND":
            break
        i += 8 + length + 4
    if width is None: raise ValueError("IHDR tidak ditemukan")
    if interlace != 0: raise ValueError("PNG interlaced (Adam7) belum didukung")
    if bitdepth != 8: raise ValueError(f"bit depth {bitdepth} belum didukung (hanya 8)")
    channels = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}.get(colortype)
    if channels is None: raise ValueError(f"colortype {colortype} belum didukung")
    raw = zlib.decompress(idat)
    stride, bpp, pos, out, prev = width * channels, channels, 0, bytearray(), bytearray(width * channels)
    for _ in range(height):
        ftype = raw[pos]; pos += 1
        line = bytearray(raw[pos:pos + stride]); pos += stride
        for x in range(stride):
            a = line[x - bpp] if x >= bpp else 0
            b_ = prev[x]
            c = prev[x - bpp] if x >= bpp else 0
            if ftype == 1: line[x] = (line[x] + a) & 0xFF
            elif ftype == 2: line[x] = (line[x] + b_) & 0xFF
            elif ftype == 3: line[x] = (line[x] + (a + b_) // 2) & 0xFF
            elif ftype == 4:
                p = a + b_ - c; pa, pb, pc = abs(p - a), abs(p - b_), abs(p - c)
                pr = a if pa <= pb and pa <= pc else (b_ if pb <= pc else c)
                line[x] = (line[x] + pr) & 0xFF
        out += line; prev = line
    return width, height, channels, bytes(out)


def lsb_pack(raw, channels, bitplane, channel_idx):
    seq = raw if channel_idx is None else raw[channel_idx::channels]
    bits = [(b >> bitplane) & 1 for b in seq]
    out = bytearray()
    for i in range(0, len(bits) - 7, 8):
        byte = 0
        for j in range(8): byte = (byte << 1) | bits[i + j]
        out.append(byte)
    return bytes(out)


def manual_lsb_scan(path, flag_re, max_pixels=4_000_000):
    hits, note = [], None
    try:
        with open(path, "rb") as f: data = f.read()
        w, h, channels, raw = png_decode_raw(data)
        if w * h > max_pixels:
            return hits, f"Gambar {w}x{h} terlalu besar untuk parser LSB manual (batas {max_pixels}px), pakai zsteg."
        for plane in (0, 1, 2):
            for ch in list(range(channels)) + [None]:
                packed = lsb_pack(raw, channels, plane, ch)
                for m in flag_re.finditer(packed):
                    label = f"LSB manual bit{plane} kanal{'semua' if ch is None else ch}"
                    hits.append((label, m.group().decode(errors="ignore")))
    except Exception as e:
        note = str(e)
    return hits, note


# ================= PARSER PCAP RINGAN (tanpa tshark) =================
def parse_pcap_classic(data):
    if len(data) < 24: return None
    if data[0:4] == b"\xd4\xc3\xb2\xa1": endian = "<"
    elif data[0:4] == b"\xa1\xb2\xc3\xd4": endian = ">"
    else: return None
    _, _, _, _, _, _, linktype = struct.unpack(endian + "IHHiIII", data[0:24])
    pos, packets = 24, []
    while pos + 16 <= len(data) and len(packets) < 20000:
        ts_sec, ts_usec, incl_len, orig_len = struct.unpack(endian + "IIII", data[pos:pos + 16])
        pos += 16
        packets.append(data[pos:pos + incl_len]); pos += incl_len
    return {"linktype": linktype, "packets": packets}


def analyze_pcap_light(data, flag_re):
    findings, flags_found = [], {}
    parsed = parse_pcap_classic(data)
    if not parsed:
        return findings, flags_found, "Format pcapng tidak didukung parser ringan ini; pakai tshark/Wireshark."
    streams, proto_count = {}, Counter()
    for pkt in parsed["packets"]:
        if parsed["linktype"] != 1 or len(pkt) < 14: continue
        if int.from_bytes(pkt[12:14], "big") != 0x0800 or len(pkt) < 34: continue
        ip = pkt[14:]; ihl = (ip[0] & 0x0F) * 4; proto = ip[9]
        src = ".".join(str(b) for b in ip[12:16]); dst = ".".join(str(b) for b in ip[16:20])
        body = ip[ihl:]
        if proto == 6 and len(body) >= 20:
            proto_count["TCP"] += 1
            sport, dport = int.from_bytes(body[0:2], "big"), int.from_bytes(body[2:4], "big")
            doff = (body[12] >> 4) * 4
            key = tuple(sorted([(src, sport), (dst, dport)]))
            streams.setdefault(key, bytearray()).extend(body[doff:])
        elif proto == 17 and len(body) >= 8:
            proto_count["UDP"] += 1
            if 53 in (int.from_bytes(body[0:2], "big"), int.from_bytes(body[2:4], "big")):
                proto_count["DNS"] += 1
        elif proto == 1:
            proto_count["ICMP"] += 1
    findings.append(Finding("INFO", "Ringkasan protokol (parser ringan, hanya Ethernet+IPv4)",
                     ", ".join(f"{k}:{v}" for k, v in proto_count.most_common()) or "tidak ada paket IPv4 dikenali"))
    for key, buf in streams.items():
        buf = bytes(buf)
        for m in flag_re.finditer(buf):
            flags_found[m.group().decode(errors="ignore")] = (f"stream TCP {key}", "Tinggi")
        if buf.startswith((b"GET ", b"POST ", b"HTTP/")):
            findings.append(Finding("MENARIK", f"Stream TCP {key} berisi traffic HTTP", buf[:200].decode(errors="replace")))
        if b"USER " in buf and b"PASS " in buf:
            findings.append(Finding("PENTING", f"Kredensial FTP plaintext di stream {key}", buf[:300].decode(errors="replace")))
        m = re.search(rb"Authorization: Basic (\S+)", buf)
        if m:
            try:
                dec = base64.b64decode(m.group(1))
                findings.append(Finding("PENTING", f"HTTP Basic Auth di stream {key}", dec.decode(errors="replace")))
            except Exception: pass
    return findings, flags_found, None


# ================= ANALISIS PCAP JARINGAN LANJUT =================
def _pcap_packet_records(data):
    """Parse classic pcap records while retaining timestamps and packet index."""
    if len(data) < 24: return None
    magic = data[:4]
    endian = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"M\xc3\xb2\xa1") else (">" if magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\xc3M") else None)
    if endian is None: return None
    try:
        _, _, _, _, _, snaplen, linktype = struct.unpack(endian + "IHHiIII", data[:24])
    except struct.error:
        return None
    pos, records, total = 24, [], 0
    while pos + 16 <= len(data) and len(records) < 100_000:
        try: ts_sec, ts_frac, incl_len, orig_len = struct.unpack(endian + "IIII", data[pos:pos + 16])
        except struct.error: break
        pos += 16
        if incl_len > len(data) - pos: break
        frame = data[pos:pos + incl_len]; pos += incl_len
        total += len(frame)
        if total > 120_000_000: break
        records.append({"index": len(records) + 1, "ts": ts_sec + ts_frac / 1_000_000.0, "data": frame, "orig_len": orig_len})
    return {"linktype": linktype, "snaplen": snaplen, "records": records, "endian": endian}


def _pcap_decode_packet(frame, linktype):
    """Decode Ethernet/RAW IPv4/IPv6 TCP and UDP headers without executing data."""
    pos = 0; ethertype = None
    if linktype == 1:
        if len(frame) < 14: return None
        ethertype = int.from_bytes(frame[12:14], "big"); pos = 14
        while ethertype in (0x8100, 0x88A8, 0x9100):
            if len(frame) < pos + 4: return None
            ethertype = int.from_bytes(frame[pos + 2:pos + 4], "big"); pos += 4
    elif linktype in (101, 228):
        ethertype = 0x0800 if (frame and (frame[0] >> 4) == 4) else 0x86DD
    else:
        return None
    if ethertype == 0x0800:
        if len(frame) < pos + 20: return None
        ip = frame[pos:]; version_ihl = ip[0]; ihl = (version_ihl & 0x0F) * 4
        if (version_ihl >> 4) != 4 or ihl < 20 or len(ip) < ihl: return None
        total_len = int.from_bytes(ip[2:4], "big") or len(ip)
        ident = int.from_bytes(ip[4:6], "big"); frag = int.from_bytes(ip[6:8], "big")
        proto = ip[9]; src = ".".join(str(b) for b in ip[12:16]); dst = ".".join(str(b) for b in ip[16:20])
        payload = ip[ihl:min(len(ip), total_len)]
        if frag & 0x1FFF: return None
    elif ethertype == 0x86DD:
        if len(frame) < pos + 40: return None
        ip = frame[pos:]; src = str(ipaddress.IPv6Address(ip[8:24])); dst = str(ipaddress.IPv6Address(ip[24:40]))
        proto = ip[6]; cursor = 40; ext_count = 0
        # Skip common IPv6 extension headers before TCP/UDP.
        while proto in (0, 43, 44, 60) and ext_count < 8 and len(ip) >= cursor + 2:
            if proto == 44:
                if len(ip) < cursor + 8: return None
                proto = ip[cursor]; cursor += 8
            else:
                next_proto = ip[cursor]; hdr_len = (ip[cursor + 1] + 1) * 8
                if len(ip) < cursor + hdr_len: return None
                proto = next_proto; cursor += hdr_len
            ext_count += 1
        payload = ip[cursor:]; ident = 0
    else:
        return None
    if proto == 6 and len(payload) >= 20:
        sport, dport = int.from_bytes(payload[:2], "big"), int.from_bytes(payload[2:4], "big")
        seq = int.from_bytes(payload[4:8], "big"); doff = (payload[12] >> 4) * 4
        if doff < 20 or len(payload) < doff: return None
        return {"proto": "TCP", "src": src, "dst": dst, "sport": sport, "dport": dport,
                "seq": seq, "flags": payload[13], "payload": payload[doff:], "ident": ident}
    if proto == 17 and len(payload) >= 8:
        sport, dport = int.from_bytes(payload[:2], "big"), int.from_bytes(payload[2:4], "big")
        length = int.from_bytes(payload[4:6], "big") or len(payload)
        return {"proto": "UDP", "src": src, "dst": dst, "sport": sport, "dport": dport,
                "seq": None, "flags": 0, "payload": payload[8:min(len(payload), length)], "ident": ident}
    return None


def _pcap_reassemble_tcp(parts):
    """Reassemble one direction and discard retransmitted byte ranges."""
    out, cursor, used = bytearray(), None, []
    for seq, index, payload in sorted(parts, key=lambda x: (x[0], x[1])):
        if not payload: continue
        if cursor is None: cursor = seq
        if seq + len(payload) <= cursor: continue
        trim = max(0, cursor - seq)
        if trim: payload = payload[trim:]; seq = cursor
        out.extend(payload); cursor = seq + len(payload); used.append(index)
    return bytes(out), used


def _pcap_dns_names(payload):
    """Extract DNS qnames and TXT/RDATA strings conservatively."""
    if len(payload) < 12: return []
    qd, an, ns, ar = struct.unpack("!HHHH", payload[4:12]); offset = 12; values = []
    def name_at(start):
        labels, p, jumped, seen = [], start, False, set()
        while p < len(payload) and len(labels) < 80:
            if p in seen: break
            seen.add(p); ln = payload[p]
            if ln == 0: p += 1; break
            if ln & 0xC0 == 0xC0:
                if p + 1 >= len(payload): break
                ptr = ((ln & 0x3F) << 8) | payload[p + 1]
                if not jumped: p += 2; jumped = True
                sub, _ = name_at(ptr); labels.extend(sub.split(".") if sub else []); break
            if ln > 63 or p + 1 + ln > len(payload): break
            raw_label = payload[p + 1:p + 1 + ln]
            try: labels.append(raw_label.decode("idna"))
            except Exception: labels.append(raw_label.decode("ascii", errors="replace"))
            p += 1 + ln
        return ".".join(labels), p
    def skip_name(p): return name_at(p)[1]
    for _ in range(min(qd, 100)):
        qname, offset = name_at(offset); values.append(("query", qname))
        if offset + 4 > len(payload): return values
        offset += 4
    for _ in range(min(an + ns + ar, 200)):
        offset = skip_name(offset)
        if offset + 10 > len(payload): break
        typ, cls, ttl, rdlen = struct.unpack("!HHIH", payload[offset:offset + 10]); offset += 10
        rdata = payload[offset:offset + rdlen]; offset += rdlen
        if typ == 16:
            p, chunks = 0, []
            while p < len(rdata):
                ln = rdata[p]; p += 1; chunks.append(rdata[p:p + ln]); p += ln
            values.append(("TXT", b"".join(chunks).decode(errors="replace")))
        elif typ in (5, 12):
            values.append(("name", name_at(offset - rdlen)[0]))
        elif typ == 1 and len(rdata) == 4:
            values.append(("A", ".".join(str(b) for b in rdata)))
        elif typ == 28 and len(rdata) == 16:
            values.append(("AAAA", str(ipaddress.IPv6Address(rdata))))
    return values


def _pcap_email_parts(blob):
    """Return MIME parts from an SMTP DATA block, including decoded payloads."""
    marker = re.search(rb"(?im)^DATA\r?\n", blob)
    if not marker: return []
    message = blob[marker.end():].split(b"\r\n.\r\n", 1)[0]
    message = message.replace(b"\r\n..", b"\r\n.")
    try: msg = _BytesParser(policy=_email_policy.default).parsebytes(message)
    except Exception: return []
    parts = []
    nodes = list(msg.walk()) if msg.is_multipart() else [msg]
    for idx, part in enumerate(nodes):
        if part.is_multipart(): continue
        try: payload = part.get_payload(decode=True)
        except Exception: payload = None
        if payload is None:
            raw = part.get_payload(decode=False)
            payload = raw.encode(errors="replace") if isinstance(raw, str) else (raw or b"")
        parts.append({"index": idx, "filename": part.get_filename() or f"part_{idx}.bin",
                      "content_type": part.get_content_type(), "encoding": part.get("Content-Transfer-Encoding", ""),
                      "payload": payload})
    return parts


def _pcap_payload_candidates(blob):
    """Yield common application-layer decodings with a named provenance step."""
    out = [("raw", blob)]
    try:
        qp = quopri.decodestring(blob)
        if qp and qp != blob: out.append(("quoted-printable", qp))
    except Exception: pass
    compact = re.sub(rb"\s+", b"", blob)
    if len(compact) >= 8 and len(compact) % 2 == 0 and re.fullmatch(rb"[0-9a-fA-F]+", compact):
        try: out.append(("hex", binascii.unhexlify(compact)))
        except Exception: pass
    # Challenge mail often prefixes the encoded value with payload= or data=.
    for m in re.finditer(rb"(?i)(?:payload|data|value|hex|encoded)\s*[:=]\s*([0-9a-fA-F]{8,})", blob):
        try: out.append(("labelled hex", binascii.unhexlify(m.group(1))))
        except Exception: pass
    for m in re.finditer(rb"(?<![A-Za-z0-9+/])(?:[A-Za-z0-9+/]{20,}={0,2})(?![A-Za-z0-9+/])", blob):
        try:
            dec = base64.b64decode(m.group(0), validate=True)
            if dec: out.append(("embedded base64", dec))
        except Exception: pass
    seen = set()
    for label, candidate in out:
        if candidate in seen: continue
        seen.add(candidate); yield label, candidate


def analyze_pcap_deep(data, flag_re, outdir):
    """Analyze network protocols and decoded application content from classic pcap."""
    findings, flags, evidence = [], {}, []
    parsed = _pcap_packet_records(data)
    meta = {"format": "pcap classic", "packets": 0, "linktype": None, "protocols": {}, "streams": [], "dns": [], "operations": []}
    if not parsed:
        findings.append(Finding("PENTING", "PCAP tidak dapat diparse internal", "Gunakan tshark -r FILE -q -z io,phs atau buka file dengan Wireshark. Parser internal mendukung pcap klasik, bukan pcapng."))
        return findings, flags, evidence, meta
    meta["packets"] = len(parsed["records"]); meta["linktype"] = parsed["linktype"]
    tcp, udp, protocols = {}, {}, Counter()
    for rec in parsed["records"]:
        item = _pcap_decode_packet(rec["data"], parsed["linktype"])
        if not item: continue
        item["index"] = rec["index"]; item["ts"] = rec["ts"]
        protocols[item["proto"]] += 1
        key = (item["src"], item["sport"], item["dst"], item["dport"])
        if item["proto"] == "TCP": tcp.setdefault(key, []).append((item["seq"], rec["index"], item["payload"]))
        else: udp.setdefault(key, []).append(item)
    meta["protocols"] = dict(protocols)
    findings.append(Finding("INFO", "Analisis jaringan internal selesai", f"{meta['packets']} packet, linktype {parsed['linktype']}, " + ", ".join(f"{k}:{v}" for k, v in protocols.most_common()) or "tidak ada TCP/UDP"))

    def add_blob(blob, source, operation, fragments=None, allow_chain=True):
        if not blob: return
        for base_transform, candidate in _pcap_payload_candidates(blob):
            for match in flag_re.finditer(candidate):
                flag = match.group().decode(errors="replace")
                flags.setdefault(flag, (source, "Tinggi"))
                evidence.append({"flag": flag, "source": source, "transform": base_transform, "query": operation, "fragments": fragments or [], "executed": True})
            if allow_chain and len(candidate) <= 100_000 and (printable(candidate) or b"=" in candidate or b"hex" in candidate.lower()):
                for transform, flag in chain(candidate, flag_re, 5, cap=160):
                    full_transform = base_transform if transform == "" else base_transform + " -> " + transform
                    flags.setdefault(flag, (source, "Tinggi"))
                    evidence.append({"flag": flag, "source": source, "transform": full_transform, "query": operation, "fragments": fragments or [], "executed": True})

    os.makedirs(os.path.join(outdir, "pcap_streams"), exist_ok=True)
    os.makedirs(os.path.join(outdir, "pcap_objects"), exist_ok=True)
    stream_no = 0
    for key, parts in tcp.items():
        blob, packet_indexes = _pcap_reassemble_tcp(parts)
        if not blob: continue
        stream_no += 1
        src, sport, dst, dport = key
        service = {25: "SMTP", 587: "SMTP", 80: "HTTP", 8080: "HTTP", 21: "FTP", 110: "POP3", 143: "IMAP", 23: "TELNET"}.get(dport) or {25: "SMTP", 587: "SMTP", 80: "HTTP", 8080: "HTTP", 21: "FTP", 110: "POP3", 143: "IMAP", 23: "TELNET"}.get(sport, "TCP")
        label = f"{service} {src}:{sport} -> {dst}:{dport}"
        safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", f"{stream_no:04d}_{src}_{sport}_{dst}_{dport}")
        stream_path = os.path.join(outdir, "pcap_streams", safe + ".bin")
        with open(stream_path, "wb") as fh: fh.write(blob[:5_000_000])
        meta["streams"].append({"label": label, "bytes": len(blob), "packets": packet_indexes[:500], "artifact": os.path.relpath(stream_path, outdir)})
        operation = f"TCP reassembly by sequence, packets {packet_indexes[:20]}{'...' if len(packet_indexes)>20 else ''}"
        add_blob(blob, f"{label} reassembled stream", operation, [{"packet": i} for i in packet_indexes[:100]], allow_chain=True)
        low = blob.lower()
        if dport in (25, 587) or sport in (25, 587) or b"ehlo " in low or b"mail from:" in low:
            for part in _pcap_email_parts(blob):
                filename = re.sub(r"[^A-Za-z0-9_.-]+", "_", part["filename"])[:120] or f"part_{part['index']}.bin"
                obj_path = os.path.join(outdir, "pcap_objects", f"smtp_{stream_no:04d}_{filename}")
                with open(obj_path, "wb") as fh: fh.write(part["payload"][:10_000_000])
                src_name = f"{label} MIME attachment {part['filename']}"
                op = f"SMTP DATA -> MIME decode ({part['encoding'] or 'raw'}), content-type {part['content_type']}"
                add_blob(part["payload"], src_name, op, [{"filename": part["filename"], "content_type": part["content_type"], "encoding": part["encoding"], "artifact": os.path.relpath(obj_path, outdir)}], allow_chain=True)
                findings.append(Finding("MENARIK", f"Lampiran SMTP diekstrak: {part['filename']}", f"{part['content_type']}, transfer {part['encoding'] or 'raw'}, {len(part['payload']):,} byte -> {obj_path}"))
        if b"http/" in low or re.search(rb"(?im)^(GET|POST|PUT|HEAD|HTTP/) ", blob):
            uri_hits = re.findall(rb"(?im)^(?:GET|POST|PUT|HEAD|OPTIONS)\s+(\S+)", blob)
            for uri in uri_hits[:200]: add_blob(uri, f"{label} HTTP URI", "HTTP request URI extracted from reassembled stream", [{"uri": uri.decode(errors="replace")}], allow_chain=True)
            findings.append(Finding("MENARIK", f"Stream HTTP terdeteksi: {label}", f"URI {len(uri_hits)} ditemukan; body/header sudah dipindai dan stream disimpan sebagai {stream_path}"))
        if re.search(rb"(?i)\bUSER\s+\S+|\bPASS\s+\S+", blob):
            findings.append(Finding("PENTING", f"Kredensial/protokol login di {label}", blob[:500].decode(errors="replace")))
    for key, packets in udp.items():
        src, sport, dst, dport = key; payload = b"".join(p["payload"] for p in packets)
        label = f"UDP {src}:{sport} -> {dst}:{dport}"
        if sport == 53 or dport == 53:
            for typ, value in _pcap_dns_names(packets[0]["payload"]):
                if not value: continue
                meta["dns"].append({"direction": label, "type": typ, "value": value})
                add_blob(value.encode(errors="replace"), f"{label} DNS {typ}", "DNS qname/TXT/RDATA extraction", [{"type": typ, "value": value}], allow_chain=True)
            findings.append(Finding("INFO", f"DNS stream dianalisis: {label}", f"{len(packets)} datagram, qname/TXT/record diperiksa"))
        add_blob(payload, label, "UDP payload concatenation by direction", [{"packets": [p["index"] for p in packets[:100]]}], allow_chain=False)
    meta["operations"] = ["classic pcap packet decode", "TCP sequence reassembly", "SMTP MIME/base64/quoted-printable extraction", "HTTP URI/body scan", "DNS qname/TXT extraction", "recursive base64/hex/compression decode"]
    try:
        with open(os.path.join(outdir, "pcap_analysis.json"), "w", encoding="utf-8") as fh:
            json.dump(meta, fh, ensure_ascii=False, indent=2, default=str)
    except OSError: pass
    return findings, flags, evidence, meta


# ================= LOG WEB SERVER (Apache/Nginx combined) =================
LOG_LINE_RE = re.compile(
    rb'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>\S+) (?P<path>\S+) (?P<proto>[^"]*)" '
    rb'(?P<status>\d{3}) (?P<size>\S+) "(?P<ref>[^"]*)" "(?P<ua>[^"]*)"', re.MULTILINE)
SUSPICIOUS_PATH_KW = (b"admin", b"backup", b"config", b".env", b".git", b".sql", b".bak",
                       b"wp-login", b"phpmyadmin", b"shell", b"upload", b"debug", b"console",
                       b"passwd", b"shadow", b"..%2f", b"../")


def looks_like_log(data, ext):
    """Sniff ringan: apakah file ini kemungkinan log server (Apache/Nginx combined / syslog)?
    Dipakai HANYA untuk klasifikasi tambahan di analyze() ketika identify() tidak mengenali
    file lewat magic bytes (kind=None) - tidak mengubah identify() itu sendiri."""
    if ext == "log": return True
    sample = data[:20000].decode("utf-8", errors="ignore")
    lines = [l for l in sample.splitlines() if l.strip()][:30]
    if not lines: return False
    combined_re = re.compile(r'^\S+ \S+ \S+ \[[^\]]+\] "\S+ \S+ [^"]*" \d{3} \S+')
    syslog_re = re.compile(r'^[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}\s+\S+')
    hits = sum(1 for l in lines if combined_re.match(l) or syslog_re.match(l))
    return hits >= max(3, len(lines) // 2)


def analyze_log_light(data, flag_re):
    """Parse log Apache/Nginx combined: rekap IP/endpoint/status, tandai endpoint langka &
    status mencurigakan, dan decode otomatis User-Agent/Referer yang terlihat seperti base64
    (trik CTF umum: flag diselipkan di header HTTP, bukan di body)."""
    findings, flags_found = [], {}
    rows = list(LOG_LINE_RE.finditer(data))
    if len(rows) < 3:
        return findings, flags_found, "Baris log tidak cocok pola Apache/Nginx combined; dianalisis sebagai teks biasa."

    ip_count, path_count, status_count = Counter(), Counter(), Counter()
    suspicious_rows, seen_sus, ua_seen = [], set(), set()
    for m in rows:
        ip = m.group("ip").decode(errors="replace")
        path = m.group("path").decode(errors="replace")
        status = m.group("status").decode()
        ua, ref = m.group("ua"), m.group("ref")
        ip_count[ip] += 1; path_count[path] += 1; status_count[status] += 1

        is_sus = status in ("401", "403", "500", "502", "503") or any(kw in path.lower().encode() for kw in SUSPICIOUS_PATH_KW)
        if is_sus:
            key = (ip, path, status)
            if key not in seen_sus:
                seen_sus.add(key)
                suspicious_rows.append((ip, path, status, ua.decode(errors="replace")))

        for field_name, field in (("User-Agent", ua), ("Referer", ref)):
            if field and field not in ua_seen and re.fullmatch(rb"[A-Za-z0-9+/]{16,}={0,2}", field):
                ua_seen.add(field)
                try:
                    dec = base64.b64decode(field + b"=" * (-len(field) % 4))
                except Exception:
                    continue
                if printable(dec):
                    findings.append(Finding("PENTING", f"{field_name} mencurigakan (base64) dari IP {ip} di {path}",
                        f"Nilai asli: {field.decode(errors='replace')}\nHasil decode base64: {dec.decode(errors='replace')}"))
                    for fl, v in find_flags(dec, flag_re, 2).items():
                        flags_found.setdefault(fl, (f"log: {field_name} IP {ip} ({path})", "Tinggi"))

    total = sum(path_count.values())
    rare_paths = sorted([(p, c) for p, c in path_count.items() if c <= max(2, total // 2000)], key=lambda x: x[1])
    if rare_paths:
        findings.append(Finding("MENARIK", f"{len(rare_paths)} endpoint langka terdeteksi (jarang diakses dibanding yang lain)",
            "\n".join(f"{p}  ({c}x)" for p, c in rare_paths[:10])))

    if suspicious_rows:
        findings.append(Finding("PENTING", f"{len(suspicious_rows)} baris request mencurigakan (path/status anomali)",
            "\n".join(f"{ip} -> {path} (status {status}, UA: {ua[:60]})" for ip, path, status, ua in suspicious_rows[:15])))

    findings.append(Finding("INFO", "Ringkasan (IP teraktif & distribusi status code)",
        "Top IP: " + ", ".join(f"{ip}={c}" for ip, c in ip_count.most_common(5)) +
        "\nStatus code: " + ", ".join(f"{s}={c}" for s, c in status_count.most_common())))
    return findings, flags_found, None


# ================= PDF RINGAN (tanpa poppler) =================
def analyze_pdf_light(data, flag_re):
    findings, flags_found = [], {}
    texts = []
    for m in re.finditer(rb"stream\r?\n(.*?)endstream", data, re.S):
        try: texts.append(zlib.decompress(m.group(1)))
        except Exception: continue
    combined = b"\n".join(texts)
    for m in flag_re.finditer(combined):
        flags_found[m.group().decode(errors="ignore")] = ("pdf stream FlateDecode", "Tinggi")
    if b"/JavaScript" in data or b"/JS" in data:
        findings.append(Finding("PENTING", "PDF berisi JavaScript", "Cari /JS dengan pdf-parser.py untuk lihat kodenya"))
    if b"/EmbeddedFile" in data:
        findings.append(Finding("PENTING", "PDF memiliki file terlampir", "Ekstrak dengan pdf-parser.py --extract atau qpdf"))
    if b"/OpenAction" in data:
        findings.append(Finding("MENARIK", "PDF memiliki OpenAction (aksi otomatis saat dibuka)", "Periksa sebelum dibuka di viewer biasa"))
    return findings, flags_found


# ================= OFFICE RINGAN (docx/xlsx/pptx via zipfile) =================
def analyze_office_light(path, flag_re):
    findings, flags_found = [], {}
    try:
        z = zipfile.ZipFile(path)
    except Exception:
        return findings, flags_found
    for n in z.namelist():
        if "vbaProject.bin" in n:
            findings.append(Finding("PENTING", "Office berisi macro VBA (vbaProject.bin)",
                             "Analisis dengan olevba, bisa berisi flag atau logic tersembunyi"))
        if n.endswith((".xml", ".rels")):
            try: content = z.read(n)
            except Exception: continue
            for m in flag_re.finditer(content):
                flags_found[m.group().decode(errors="ignore")] = (f"office xml {n}", "Tinggi")
            if b'state="hidden"' in content or b'state="veryHidden"' in content:
                findings.append(Finding("MENARIK", f"Sheet/elemen tersembunyi terdeteksi di {n}",
                                 "Buka di Excel/LibreOffice lalu unhide, atau baca XML-nya langsung"))
    return findings, flags_found


# ================= XML RINGAN =================
def _xml_decode_candidates(value):
    """Return raw, hex, and Base64 interpretations of one XML value."""
    raw = value if isinstance(value, bytes) else str(value).encode("utf-8", errors="replace")
    out = [("raw", raw)]
    compact = re.sub(rb"\s+", b"", raw)
    if len(compact) >= 8 and len(compact) % 2 == 0 and re.fullmatch(rb"[0-9a-fA-F]+", compact):
        try: out.append(("hex", binascii.unhexlify(compact)))
        except (binascii.Error, ValueError): pass
    if len(compact) >= 12 and re.fullmatch(rb"[A-Za-z0-9+/]+={0,2}", compact):
        try:
            decoded = base64.b64decode(compact, validate=True)
            if decoded: out.append(("base64", decoded))
        except (binascii.Error, ValueError): pass
    return out


def analyze_xml_light(data, flag_re):
    """Parse XML safely and retain element/attribute/encoding provenance."""
    findings, flags, evidence = [], {}, []
    meta = {"valid": False, "root": None, "elements": 0, "attributes": 0,
            "comments": 0, "cdata": 0, "hidden": 0, "namespaces": [], "error": None}

    def record(value, source, operation, transform_hint=None):
        if value is None: return
        for transform, candidate in _xml_decode_candidates(value):
            if transform_hint and transform == "raw": transform = transform_hint
            for match in flag_re.finditer(candidate):
                flag = match.group().decode(errors="replace")
                flags.setdefault(flag, (source, "Tinggi"))
                evidence.append({"flag": flag, "source": source, "transform": transform,
                                 "query": operation, "fragments": [], "executed": True})

    # Raw comments and CDATA are inspected before parsing so their boundaries
    # remain visible in the provenance report.
    comments = list(re.finditer(rb"<!--(.*?)-->", data, re.S))
    cdata = list(re.finditer(rb"<!\[CDATA\[(.*?)\]\]>", data, re.S))
    meta["comments"] = len(comments); meta["cdata"] = len(cdata)
    for i, match in enumerate(comments, 1):
        record(match.group(1), f"XML comment #{i}", "raw XML comment")
    for i, match in enumerate(cdata, 1):
        record(match.group(1), f"XML CDATA #{i}", "raw XML CDATA")
    if comments: findings.append(Finding("MENARIK", f"{len(comments)} komentar XML ditemukan", "Komentar sering menyimpan flag atau petunjuk yang tidak terlihat pada tampilan normal."))
    if cdata: findings.append(Finding("MENARIK", f"{len(cdata)} blok CDATA ditemukan", "CDATA diproses sebagai teks literal dan sudah diperiksa sebagai sumber terpisah."))
    if re.search(rb"<!DOCTYPE|<!ENTITY", data, re.I):
        findings.append(Finding("PENTING", "XML memiliki DOCTYPE/entity", "Periksa deklarasi entity secara manual. Parser CTFScout tidak mengaktifkan pemuatan entity eksternal."))

    try:
        parser = ET.XMLParser(target=ET.TreeBuilder(insert_comments=True, insert_pis=True))
        root = ET.fromstring(data, parser=parser)
        meta["valid"] = True
        meta["root"] = str(root.tag)
        namespaces = set()
        hidden = []
        for idx, elem in enumerate(root.iter(), 1):
            meta["elements"] += 1
            tag = str(elem.tag)
            if tag.startswith("{") and "}" in tag:
                namespaces.add(tag[1:].split("}", 1)[0])
            if not isinstance(elem.tag, str):
                continue
            path_hint = f"XML element <{tag}>"
            if elem.text and elem.text.strip():
                record(elem.text, path_hint + " text", "ElementTree element text")
            if elem.tail and elem.tail.strip():
                record(elem.tail, path_hint + " tail", "ElementTree tail text")
            for key, value in elem.attrib.items():
                meta["attributes"] += 1
                source = f"{path_hint} @{key}"
                record(value, source, "ElementTree attribute value")
                low = f"{key}={value}".lower()
                if any(word in low for word in ("hidden", "display:none", "visibility:hidden", "opacity:0", "secret", "flag")):
                    hidden.append(source)
        meta["namespaces"] = sorted(namespaces)
        meta["hidden"] = len(hidden)
        if hidden:
            findings.append(Finding("PENTING", f"{len(hidden)} elemen/atribut XML tampak tersembunyi", "Sumber: " + ", ".join(hidden[:12])))
    except ET.ParseError as exc:
        meta["error"] = str(exc)
        findings.append(Finding("PENTING", "XML tidak valid secara sintaks", f"{exc}. Tetap dilakukan scan komentar, CDATA, dan string mentah."))
    except Exception as exc:
        meta["error"] = f"{type(exc).__name__}: {exc}"
        findings.append(Finding("INFO", "Parser XML tidak selesai", meta["error"]))
    if meta["valid"]:
        findings.insert(0, Finding("INFO", "XML berhasil diparse", f"Root {meta['root']}, {meta['elements']} elemen, {meta['attributes']} atribut."))
    return findings, flags, evidence, meta


def _sqlite_decode_candidates(value):
    """Return labelled, conservative raw/hex/base64 candidates from a value."""
    if value is None: return []
    raw = value if isinstance(value, bytes) else str(value).encode("utf-8", errors="replace")
    out = [("raw", raw)]
    compact = re.sub(rb"\s+", b"", raw)
    if len(compact) >= 2 and len(compact) % 2 == 0 and re.fullmatch(rb"[0-9a-fA-F]+", compact):
        try: out.append(("hex", binascii.unhexlify(compact)))
        except Exception: pass
    if len(compact) >= 8 and re.fullmatch(rb"[A-Za-z0-9+/=_-]+", compact):
        try: out.append(("base64", base64.b64decode(compact + b"=" * (-len(compact) % 4), validate=False)))
        except Exception: pass
    return out


def _sqlite_ident(name):
    return '"' + str(name).replace('"', '""') + '"'


def _sqlite_key_literal(spec):
    """Render a user-supplied key for SQLCipher without putting it in reports."""
    text = str(spec)
    if text.lower().startswith("hex:"):
        h = re.sub(r"\s+", "", text[4:])
        if re.fullmatch(r"[0-9a-fA-F]+", h) and len(h) % 2 == 0:
            return "x'" + h + "'"
    return "'" + text.replace("'", "''") + "'"


def _sqlite_key_specs(a):
    keys = list(getattr(a, "db_key", []) or [])
    key_file = getattr(a, "db_key_file", None)
    if key_file:
        try:
            with open(key_file, "r", encoding="utf-8", errors="replace") as fh:
                keys.extend(line.strip() for line in fh if line.strip() and not line.lstrip().startswith("#"))
        except OSError:
            pass
    env_name = getattr(a, "db_key_env", None)
    if env_name and os.environ.get(env_name): keys.append(os.environ[env_name])
    # Empty key is useful for a few SQLCipher challenge databases and costs no
    # guessing. Never report the key material itself.
    if getattr(a, "db_try_empty_key", False): keys.append("")
    return list(dict.fromkeys(keys))


def _sqlite_find_flags(blob, flag_re):
    return [m.group().decode(errors="replace") for m in flag_re.finditer(blob)]


def _sqlite_connection_inspect(con, path, data, flag_re, outdir, label="sqlite"):
    """Inspect a plaintext or SQLCipher connection and retain query provenance."""
    findings, flags, evidence, queries = [], {}, [], []
    schema_lines, table_names = [], []

    def query(sql, params=(), purpose=""):
        rows = con.execute(sql, params).fetchall()
        queries.append({"sql": sql, "params": list(params) if params else [], "purpose": purpose, "row_count": len(rows)})
        return rows

    query("PRAGMA query_only=ON", purpose="Pastikan koneksi tidak mengubah database")
    objects = query("SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name", purpose="Enumerasi tabel, view, trigger, dan index")
    temp_objects = query("SELECT type,name,tbl_name,sql FROM sqlite_temp_master ORDER BY type,name", purpose="Cek objek sementara yang tidak muncul di sqlite_master")
    all_objects = list(objects) + list(temp_objects)
    internal = [o for o in all_objects if str(o[1]).startswith("sqlite_")]
    user_objects = [o for o in all_objects if not str(o[1]).startswith("sqlite_")]
    findings.append(Finding("INFO", "SQLite database dibuka read-only", f"{len(user_objects)} object user, {len(internal)} object internal/tersembunyi, file {len(data):,} byte. File asli tidak diubah."))
    if internal:
        findings.append(Finding("MENARIK", "Objek internal/tersembunyi SQLite terdeteksi", ", ".join(str(o[1]) for o in internal[:80])))
    for typ, name, tbl, sql in all_objects:
        sql_text = sql or "(tanpa SQL)"
        schema_lines.append(f"{typ} {name} (tbl={tbl}): {sql_text}")
        for flag in _sqlite_find_flags(str(sql_text).encode("utf-8", errors="replace"), flag_re):
            flags.setdefault(flag, (f"sqlite_master {typ} {name}.sql", "Tinggi"))
            evidence.append({"flag": flag, "source": f"sqlite_master {typ} {name}.sql", "transform": "raw SQL text", "query": "SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name", "fragments": [], "executed": True})
        if typ == "trigger":
            findings.append(Finding("MENARIK", f"Trigger tersembunyi/otomatis: {name}", f"Trigger pada {tbl or '-'} tidak dieksekusi. SQL disimpan di sqlite_schema.txt untuk audit."))
        elif typ == "view":
            findings.append(Finding("MENARIK", f"View dianalisis: {name}", "Isi view dibaca read-only, termasuk kolom yang tidak tampak dari tabel sumber."))
        if typ != "table": continue
        table_names.append(name)
        safe = _sqlite_ident(name)
        try:
            cols = query(f"PRAGMA table_xinfo({safe})", purpose=f"Kolom biasa dan hidden/generated pada tabel {name}")
            count_rows = query(f"SELECT COUNT(*) FROM {safe}", purpose=f"Hitung row tabel {name}")
            count = count_rows[0][0] if count_rows else 0
        except Exception as exc:
            findings.append(Finding("INFO", f"Tabel {name} tidak dapat dibaca", str(exc)))
            continue
        hidden_cols = [c[1] for c in cols if len(c) >= 7 and c[6]]
        colnames = [c[1] for c in cols]
        detail = f"{count} row, kolom: {', '.join(colnames)}"
        if hidden_cols: detail += f"; hidden/generated: {', '.join(hidden_cols)}"
        findings.append(Finding("MENARIK", f"Tabel {name} dianalisis", detail))
        if hidden_cols: findings.append(Finding("PENTING", f"Kolom tersembunyi pada {name}", ", ".join(hidden_cols)))
        if count > 100_000: continue
        select_sql = f"SELECT * FROM {safe} LIMIT 100000"
        rows = query(select_sql, purpose=f"Scan semua scalar pada tabel {name}")
        for row_index, row in enumerate(rows):
            for colname, value in zip(colnames, row):
                for transform, candidate in _sqlite_decode_candidates(value):
                    for flag in _sqlite_find_flags(candidate, flag_re):
                        source = f"sqlite {name}.{colname} row {row_index}"
                        flags.setdefault(flag, (source, "Tinggi"))
                        evidence.append({"flag": flag, "source": source, "transform": transform, "query": select_sql, "fragments": [{"row": row_index, "column": colname, "value": str(value)[:500]}], "executed": True})

    # Views are queryable objects. Reading them is safe and catches flags that
    # are assembled only when the view is materialized.
    for typ, name, tbl, sql in all_objects:
        if typ != "view": continue
        qview = f"SELECT * FROM {_sqlite_ident(name)} LIMIT 100000"
        try:
            rows = query(qview, purpose=f"Materialisasi view {name} read-only")
            for row_index, row in enumerate(rows):
                for col_index, value in enumerate(row):
                    for transform, candidate in _sqlite_decode_candidates(value):
                        for flag in _sqlite_find_flags(candidate, flag_re):
                            source = f"sqlite view {name} row {row_index} col {col_index}"
                            flags.setdefault(flag, (source, "Tinggi"))
                            evidence.append({"flag": flag, "source": source, "transform": transform, "query": qview, "fragments": [{"row": row_index, "column": col_index, "value": str(value)[:500]}], "executed": True})
        except Exception as exc:
            findings.append(Finding("INFO", f"View {name} tidak dapat dimaterialisasi", str(exc)))

    # Generic fragment reconstruction for audit/event tables. We retain the
    # exact SELECT and ordered fragments so the writeup is reproducible.
    for name in table_names:
        safe = _sqlite_ident(name)
        cols = query(f"PRAGMA table_xinfo({safe})", purpose=f"Cari kolom sequence/payload pada {name}")
        names = [c[1] for c in cols]; low = {str(n).lower(): n for n in names}
        case_col = next((low[n] for n in ("case_id", "challenge", "group_id", "id") if n in low), None)
        seq_col = next((low[n] for n in ("seq", "sequence", "part", "order", "chunk", "position") if n in low), None)
        payload_col = next((low[n] for n in ("payload", "data", "value", "fragment", "content", "body") if n in low), None)
        if not (seq_col and payload_col): continue
        qfrag = f"SELECT * FROM {safe} WHERE {_sqlite_ident(seq_col)} IS NOT NULL ORDER BY {_sqlite_ident(seq_col)}"
        try: rows = query(qfrag, purpose=f"Ambil fragmen {name} berurutan berdasarkan {seq_col}")
        except Exception: continue
        groups = {}
        kind_col = next((low[n] for n in ("kind", "type", "event_type") if n in low), None)
        for row in rows:
            rec = dict(zip(names, row)); kind_value = str(rec.get(kind_col) or "").upper() if kind_col else ""
            if kind_value in ("HEARTBEAT", "INFO", "PREVIEW", "DEBUG", "NOISE"): continue
            group = rec.get(case_col) if case_col else "all"
            groups.setdefault(str(group), []).append(rec)
        for group, records in groups.items():
            unique = {(str(r.get(seq_col)), str(r.get(payload_col) or "")): r for r in records}
            records = sorted(unique.values(), key=lambda r: (int(r.get(seq_col) or 0), str(r.get(payload_col) or "")))
            fragments = [{"seq": r.get(seq_col), "payload": str(r.get(payload_col) or "")[:1000]} for r in records]
            joined = "".join(str(r.get(payload_col) or "") for r in records)
            candidates = _sqlite_decode_candidates(joined)
            # Also support fragments that are individually encoded.
            raw_parts = [str(r.get(payload_col) or "").encode("utf-8", errors="replace") for r in records]
            for mode in ("hex", "base64"):
                decoded_parts = []
                ok = True
                for part in raw_parts:
                    found = dict(_sqlite_decode_candidates(part)).get(mode)
                    if found is None: ok = False; break
                    decoded_parts.append(found)
                if ok and decoded_parts: candidates.append((f"per-fragment {mode}", b"".join(decoded_parts)))
            for transform, candidate in candidates:
                for flag in _sqlite_find_flags(candidate, flag_re):
                    source = f"sqlite {name}.{payload_col} fragments group={group} ordered by {seq_col}"
                    flags.setdefault(flag, (source, "Tinggi"))
                    evidence.append({"flag": flag, "source": source, "transform": transform, "query": qfrag, "fragments": fragments, "executed": True})
                    findings.append(Finding("PENTING", "Fragmen SQLite digabung menjadi flag", f"Tabel {name}, grup {group}, {len(records)} fragment, urutan {seq_col}, transformasi {transform}."))
            if len(records) <= 10000 and any(re.match(r"(?i)^[0-9a-f]{2,}$", str(r.get(payload_col) or "")) for r in records):
                findings.append(Finding("INFO", f"Kolom {name}.{payload_col} memiliki kandidat fragmen encoded", f"Grup {group}: {len(records)} row diurutkan berdasarkan {seq_col}."))

    # SQLite pages can retain deleted/unallocated text. This is read-only and
    # provides an offset even when no live table references the bytes.
    for match in flag_re.finditer(data):
        flag = match.group().decode(errors="replace")
        source = f"raw SQLite bytes offset {match.start()}"
        flags.setdefault(flag, (source, "Sedang"))
        evidence.append({"flag": flag, "source": source, "transform": "raw bytes", "query": "raw byte scan (no SQL)", "fragments": [{"offset": match.start()}], "executed": True})

    if schema_lines:
        with open(os.path.join(outdir, "sqlite_schema.txt"), "w", encoding="utf-8") as fh: fh.write("\n".join(schema_lines) + "\n")
    meta = {"encrypted": False, "connection": label, "queries": queries, "objects": [{"type": o[0], "name": o[1], "table": o[2], "sql": o[3]} for o in all_objects], "evidence": evidence}
    return findings, flags, evidence, meta


def _analyze_sqlcipher(path, data, flag_re, outdir, key_specs):
    """Try installed SQLCipher Python bindings/CLI with supplied keys only."""
    findings, flags, evidence = [], {}, []
    meta = {"encrypted": True, "connection": None, "keys_tried": len(key_specs), "queries": [], "evidence": evidence}
    if not key_specs:
        findings.append(Finding("PENTING", "Database tampak terenkripsi", "Header SQLite tidak ditemukan. Berikan --db-key KEY, --db-key-file FILE, atau --db-key-env VAR. Tidak ada brute force otomatis."))
        return findings, flags, evidence, meta
    bindings = []
    for modname in ("pysqlcipher3.dbapi2", "sqlcipher3.dbapi2"):
        try:
            module = __import__(modname, fromlist=["connect"]); bindings.append((modname, module))
        except Exception: pass
    for spec in key_specs:
        for modname, module in bindings:
            con = None
            try:
                con = module.connect(path, timeout=3)
                con.execute("PRAGMA key = " + _sqlite_key_literal(spec))
                con.execute("PRAGMA cipher_compatibility = 4")
                con.execute("PRAGMA query_only=ON")
                con.execute("SELECT count(*) FROM sqlite_master").fetchone()
                findings.append(Finding("PENTING", "Database SQLCipher berhasil dibuka", f"Binding {modname} menerima salah satu key yang diberikan. Nilai key tidak ditulis ke laporan."))
                sf, sflags, sev, smeta = _sqlite_connection_inspect(con, path, data, flag_re, outdir, label=modname)
                findings += sf; flags.update(sflags); evidence += sev
                meta.update(smeta); meta["encrypted"] = True; meta["connection"] = modname
                try: con.close()
                except Exception: pass
                return findings, flags, evidence, meta
            except Exception:
                if con is not None:
                    try: con.close()
                    except Exception: pass
    cli = shutil.which("sqlcipher")
    if cli:
        for spec in key_specs:
            script = "PRAGMA key = " + _sqlite_key_literal(spec) + ";\nPRAGMA cipher_compatibility = 4;\n.dump\n"
            try:
                cp = subprocess.run([cli, path], input=script, text=True, capture_output=True, timeout=20)
                output = (cp.stdout or "") + (cp.stderr or "")
                if cp.returncode == 0 and "file is encrypted" not in output.lower() and "error:" not in output.lower():
                    dump_path = os.path.join(outdir, "sqlcipher_dump.sql")
                    with open(dump_path, "w", encoding="utf-8", errors="replace") as fh: fh.write(output)
                    for flag in _sqlite_find_flags(output.encode("utf-8", errors="replace"), flag_re):
                        source = "sqlcipher .dump output"
                        flags.setdefault(flag, (source, "Tinggi"))
                        evidence.append({"flag": flag, "source": source, "transform": "SQLCipher dump", "query": "PRAGMA key; PRAGMA cipher_compatibility=4; .dump", "fragments": [], "executed": True})
                    findings.append(Finding("PENTING", "SQLCipher CLI berhasil membuka database", "Dump disimpan sebagai sqlcipher_dump.sql. Key tidak disalin ke artefak."))
                    meta["connection"] = "sqlcipher CLI"; meta["queries"] = ["PRAGMA key; PRAGMA cipher_compatibility=4; .dump"]
                    return findings, flags, evidence, meta
            except Exception as exc:
                findings.append(Finding("INFO", "SQLCipher CLI gagal dijalankan", str(exc)))
    findings.append(Finding("PENTING", "Key database belum cocok atau SQLCipher tidak tersedia", "Pasang pysqlcipher3/sqlcipher3 atau sqlcipher, lalu ulangi dengan key yang diizinkan. Tool tidak melakukan brute force."))
    return findings, flags, evidence, meta


def analyze_sqlite_light(path, data, flag_re, outdir, key_specs=None):
    """Read SQLite/SQLCipher in read-only mode and retain schema/query provenance."""
    findings, flags, evidence, meta = [], {}, [], {}
    db_uri = "file:" + os.path.abspath(path).replace("\\", "/") + "?mode=ro"
    con = None
    try:
        con = sqlite3.connect(db_uri, uri=True, timeout=3)
        con.execute("SELECT count(*) FROM sqlite_master").fetchone()
        findings, flags, evidence, meta = _sqlite_connection_inspect(con, path, data, flag_re, outdir)
    except Exception as exc:
        if con is not None:
            try: con.close()
            except Exception: pass
        findings, flags, evidence, meta = _analyze_sqlcipher(path, data, flag_re, outdir, key_specs or [])
        findings.insert(0, Finding("INFO", "SQLite plaintext parser gagal", f"{type(exc).__name__}: {exc}"))
    finally:
        if con is not None:
            try: con.close()
            except Exception: pass
    try:
        with open(os.path.join(outdir, "sqlite_analysis.json"), "w", encoding="utf-8") as fh:
            json.dump(meta, fh, ensure_ascii=False, indent=2, default=str)
    except OSError: pass
    return findings, flags, evidence, meta


# ================= WALKER ARSIP/KOMPRESI BERSARANG =================
def _nested_kind(blob):
    if blob.startswith(b"BZh"): return "bz2"
    if blob.startswith(b"\x1f\x8b"): return "gzip"
    if blob.startswith(b"\xfd7zXZ"): return "xz"
    if blob.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")): return "zip"
    if len(blob) > 262 and blob[257:262] == b"ustar": return "tar"
    return None


def _nested_safe_name(name, fallback="payload"):
    name = os.path.basename(str(name).replace("\\", "/"))
    name = re.sub(r"[^A-Za-z0-9_.-]+", "_", name).strip(".")
    return (name[:120] or fallback)


def analyze_nested_layers(data, path, outdir, flag_re, max_depth=256,
                         max_layer_size=80_000_000, total_cap=250_000_000):
    """Safely walk many BZip2/gzip/XZ/ZIP/TAR layers and record provenance."""
    findings, flags, evidence = [], {}, []
    meta = {"max_depth": max_depth, "max_layer_size": max_layer_size,
            "total_cap": total_cap, "layers": [], "branches": 0, "stopped": None}
    nested_dir = os.path.join(outdir, "nested"); os.makedirs(nested_dir, exist_ok=True)
    queue, seen, total_written = [(0, "input", data)], set(), 0

    def record_hits(blob, source, transform, artifact):
        # Setiap lapisan sudah diketahui sebagai hasil kompresi/ekstraksi.
        # Untuk provenance nested, hanya raw/encoding chain yang relevan.
        # Uji Vigenere/XOR heuristik di sini akan menghasilkan flag palsu dari
        # byte acak pada layer terakhir.
        nested_hits = find_flags(blob, flag_re, 5, False)
        for flag, (method, confidence) in nested_hits.items():
            if any(word in method.lower() for word in ("xor", "vigenere", "caesar")):
                continue
            flags.setdefault(flag, (f"{source}: {method}", confidence))
            evidence.append({"flag": flag, "source": source,
                             "transform": transform + ((" -> " + method) if method else ""),
                             "query": f"nested layer artifact {artifact}",
                             "fragments": [{"artifact": artifact}], "executed": True})

    while queue:
        depth, label, blob = queue.pop(0)
        kind = _nested_kind(blob)
        if not kind: continue
        if depth >= max_depth:
            meta["stopped"] = f"max_depth={max_depth}"; continue
        digest = hashlib.sha256(blob).hexdigest()
        if digest in seen: continue
        seen.add(digest); meta["branches"] += 1
        outputs = []
        try:
            if kind == "bz2": outputs = [("bz2", "decompress", bz2.decompress(blob))]
            elif kind == "gzip": outputs = [("gzip", "decompress", gzip.decompress(blob))]
            elif kind == "xz": outputs = [("xz", "decompress", lzma.decompress(blob))]
            elif kind == "zip":
                with zipfile.ZipFile(io.BytesIO(blob)) as zf:
                    members = [m for m in zf.infolist() if not m.is_dir() and not m.filename.startswith("/") and ".." not in m.filename.replace("\\", "/").split("/")]
                    for m in members[:200]: outputs.append(("zip:" + _nested_safe_name(m.filename), "extract", zf.read(m)))
            elif kind == "tar":
                with tarfile.open(fileobj=io.BytesIO(blob), mode="r:*") as tf:
                    members = [m for m in tf.getmembers() if m.isfile() and not m.name.startswith("/") and ".." not in m.name.replace("\\", "/").split("/")]
                    for m in members[:200]:
                        fh = tf.extractfile(m)
                        if fh is not None: outputs.append(("tar:" + _nested_safe_name(m.name), "extract", fh.read(max_layer_size + 1)))
        except Exception as exc:
            findings.append(Finding("INFO", f"Lapisan {depth + 1} {kind} gagal dibuka", f"{type(exc).__name__}: {exc}")); continue
        for branch, operation, decoded in outputs:
            if len(decoded) > max_layer_size:
                findings.append(Finding("PENTING", f"Lapisan {depth + 1} {kind} melewati batas ukuran", f"{len(decoded):,} byte > {max_layer_size:,} byte, dilewati.")); continue
            if total_written + len(decoded) > total_cap:
                meta["stopped"] = f"total_cap={total_cap}"; break
            total_written += len(decoded)
            artifact_name = f"level_{depth + 1:04d}_{kind}_{_nested_safe_name(branch)}.bin"
            artifact = os.path.join(nested_dir, artifact_name)
            with open(artifact, "wb") as fh: fh.write(decoded)
            rel = os.path.relpath(artifact, outdir)
            meta["layers"].append({"depth": depth + 1, "input": label, "kind": kind,
                "operation": operation, "branch": branch, "input_size": len(blob),
                "output_size": len(decoded), "artifact": rel})
            findings.append(Finding("INFO", f"Lapisan bersarang {depth + 1}: {kind} -> {branch}", f"{len(blob):,} -> {len(decoded):,} byte, artefak {artifact}"))
            record_hits(decoded, f"nested[{depth + 1}] {kind} {branch}", operation, rel)
            queue.append((depth + 1, rel, decoded))
        if meta.get("stopped"): break
    meta["total_written"] = total_written; meta["layers_found"] = len(meta["layers"])
    if meta["layers"]:
        findings.append(Finding("PENTING" if flags else "MENARIK", "Walker nested selesai", f"{len(meta['layers'])} layer ditulis ke {nested_dir}; kedalaman maksimum {max((x['depth'] for x in meta['layers']), default=0)}."))
    try:
        with open(os.path.join(outdir, "nested_layers.json"), "w", encoding="utf-8") as fh: json.dump(meta, fh, ensure_ascii=False, indent=2)
    except OSError: pass
    return findings, flags, evidence, meta


# ================= EKSTRAKSI REKURSIF =================
def recursive_scan(root, flag_re, depth=0, max_depth=3, seen=None, file_cap=300):
    if seen is None: seen = set()
    flags_found, extra_findings, count = {}, [], 0
    for dp, _, fs in os.walk(root):
        for fn in fs:
            if count > file_cap: return flags_found, extra_findings
            p = os.path.join(dp, fn)
            try:
                with open(p, "rb") as fh: blob = fh.read(5_000_000)
            except Exception: continue
            h = hashlib.sha256(blob).hexdigest()
            if h in seen: continue
            seen.add(h); count += 1
            rel = os.path.relpath(p, root)
            for f, v in find_flags(blob, flag_re, 3).items():
                flags_found.setdefault(f, (f"rekursi[{depth}] {rel}: {v[0]}", v[1]))
            kind2 = next((k for sig, k in MAGIC if blob.startswith(sig)), None)
            if kind2 == "zip" and depth < max_depth:
                try:
                    with zipfile.ZipFile(p) as zf:
                        safe = [m for m in zf.namelist() if not m.startswith("/") and ".." not in m]
                        total = sum(zf.getinfo(m).file_size for m in safe)
                        if total < 100_000_000 and len(safe) < 2000:
                            sub = p + "_extracted"
                            zf.extractall(sub, members=safe)
                            f2, e2 = recursive_scan(sub, flag_re, depth + 1, max_depth, seen, file_cap - count)
                            flags_found.update(f2); extra_findings += e2
                            extra_findings.append(Finding("INFO", f"Ekstraksi rekursif zip: {rel}", f"{len(safe)} file diekstrak ke {sub}"))
                except Exception: pass
            elif kind2 == "gz" and depth < max_depth:
                try:
                    dec = gzip.decompress(blob)
                    if len(dec) < 50_000_000:
                        np_ = p + ".dec"
                        with open(np_, "wb") as fo: fo.write(dec)
                        f2, e2 = recursive_scan(os.path.dirname(np_), flag_re, depth + 1, max_depth, seen, file_cap - count)
                        flags_found.update(f2); extra_findings += e2
                except Exception: pass
    return flags_found, extra_findings


def deep_carve(data, path, outdir, flag_re, max_hits=24, total_cap=120_000_000):
    """Carve embedded signatures from a disk/image blob and scan the artefacts.

    This is deliberately bounded because random data can contain many magic-byte
    lookalikes. Each candidate is written with its offset in the filename, then
    scanned for flags and nested archives. The original input is never modified.
    """
    hits = []
    for sig, kind in MAGIC:
        start = 1
        while len(hits) < max_hits:
            pos = data.find(sig, start)
            if pos < 0: break
            hits.append((pos, kind, len(sig))); start = pos + 1
        if len(hits) >= max_hits: break
    hits = sorted(set(hits))[:max_hits]
    if not hits: return {}, []
    carve_dir = os.path.join(outdir, "carved")
    os.makedirs(carve_dir, exist_ok=True)
    flags, findings, written = {}, [], 0
    for i, (pos, kind, _) in enumerate(hits):
        if written >= total_cap: break
        blob = data[pos: min(len(data), pos + min(50_000_000, total_cap - written))]
        if len(blob) < 16: continue
        name = f"offset_{pos:010d}_{kind}.bin"
        dest = os.path.join(carve_dir, name)
        try:
            with open(dest, "wb") as fh: fh.write(blob)
        except OSError: continue
        written += len(blob)
        findings.append(Finding("MENARIK", f"Artefak {kind} di-carve pada offset {pos}",
                                f"Disimpan sebagai {dest}. Kandidat dibatasi dan dipindai tanpa dieksekusi."))
        for fl, val in find_flags(blob, flag_re, 4, True).items():
            flags.setdefault(fl, (f"carved {kind} offset {pos}: {val[0]}", val[1]))
    rf, rextra = recursive_scan(carve_dir, flag_re, max_depth=3, file_cap=max_hits * 4)
    flags.update({k: v for k, v in rf.items() if k not in flags}); findings += rextra
    findings.append(Finding("INFO", "Carving internal selesai", f"{len(hits)} signature kandidat, {written:,} byte artefak ditulis ke {carve_dir}."))
    return flags, findings


# ================= tool eksternal =================
def run(cmd, timeout=60):
    if not shutil.which(cmd[0]): return None
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=timeout)
        return (r.stdout + r.stderr).decode(errors="replace").strip()
    except Exception as e:
        return f"(gagal: {e})"


def run_tools(kind, ext, path, outdir, flag_re, depth):
    plan = [("exiftool", ["exiftool", path]), ("binwalk", ["binwalk", "-e", "-C", os.path.join(outdir, "binwalk"), path])]
    if kind == "png": plan += [("zsteg", ["zsteg", "-a", path]), ("pngcheck", ["pngcheck", "-v", path])]
    if kind in ("jpg", "bmp", "wav"):
        plan.append(("steghide", ["steghide", "extract", "-sf", path, "-p", "", "-f", "-xf", os.path.join(outdir, "steghide.out")]))
    if kind in ("pcap", "pcapng"):
        # Semua perintah ini bersifat offline/read-only. Export HTTP hanya
        # menulis artefak ke folder laporan dan tidak mengirim trafik.
        objdir = os.path.join(outdir, "tshark_objects")
        os.makedirs(objdir, exist_ok=True)
        plan += [
            ("tshark-protokol", ["tshark", "-r", path, "-q", "-z", "io,phs"]),
            ("tshark-konversasi", ["tshark", "-r", path, "-q", "-z", "conv,tcp", "-z", "conv,udp"]),
            ("tshark-http-fields", ["tshark", "-r", path, "-Y", "http", "-T", "fields", "-E", "separator=|", "-e", "frame.number", "-e", "ip.src", "-e", "ip.dst", "-e", "http.request.method", "-e", "http.request.uri", "-e", "http.response.code"]),
            ("tshark-export-http", ["tshark", "-r", path, "--export-objects", "http," + objdir]),
        ]
    if kind == "pdf": plan += [("pdfinfo", ["pdfinfo", path]), ("pdftotext", ["pdftotext", path, "-"])]
    if kind == "xml": plan += [("xmllint-format", ["xmllint", "--format", path]),
                                ("xmlstarlet-values", ["xml", "sel", "-t", "-v", "//text()", "-n", path])]
    if kind == "elf": plan += [("checksec", ["checksec", "--file=" + path]), ("readelf-header", ["readelf", "-h", path])]
    if kind == "zip": plan.append(("unzip-list", ["unzip", "-l", path]))
    done, flags = {}, {}
    for name, cmd in plan:
        res = run(cmd)
        if res is None: continue
        done[name] = res
        for f, v in find_flags(res.encode(), flag_re, depth).items():
            flags.setdefault(f, (f"output {name}: {v[0]}", v[1]))
    return done, flags


# ================= kategori =================
def guess_category_raw(kind, hint, data, findings):
    """Skor mentah (belum dinormalisasi) per kategori. Dipakai oleh guess_category()
    untuk satu file, dan oleh mode gabungan untuk menjumlahkan skor lintas file+target."""
    score = Counter()
    if kind in CATEGORY: score[CATEGORY[kind]] += 55
    elif kind in ("elf", "exe"): score["pwn"] += 25; score["reverse"] += 35
    elif printable(data[:2000]): score["crypto"] += 30; score["misc"] += 15
    else: score["misc"] += 10
    for cat, words in HINT_WORDS.items():
        score[cat] += 18 * sum(w in (hint or "").lower() for w in words)
    for f in findings:
        if "tersembunyi" in f.title.lower(): score["stego"] += 10
        if "RSA" in f.title or "hash" in f.title.lower(): score["crypto"] += 15
    return score


def guess_category(kind, hint, data, findings):
    score = guess_category_raw(kind, hint, data, findings)
    if not score: score["misc"] = 1
    tot = sum(score.values())
    return [(c, round(100 * v / tot)) for c, v in score.most_common(6) if v > 0]


def target_category_raw(svc):
    """Skor mentah kategori berdasar jenis service target remote (dipakai mode gabungan)."""
    score = Counter()
    if svc == "pwn_menu": score["pwn"] += 50; score["reverse"] += 20
    elif svc == "ssh": score["misc"] += 20
    elif svc == "ftp": score["forensik"] += 20
    elif svc == "binary_unknown": score["reverse"] += 25; score["pwn"] += 15
    elif svc == "http": score["misc"] += 10
    return score


REPAIR_TOOLS = {"png": ["pngcheck", "ImageMagick (convert)"], "jpg": ["jpegtran", "ffmpeg"],
                 "gif": ["ImageMagick (convert)"], "zip": ["zip (repair)", "7z"], "pdf": ["qpdf", "mutool"],
                 "wav": ["ffmpeg"], "avi": ["ffmpeg"], "webp": ["ffmpeg"], "elf": ["hexedit"]}


# ================= ALUR LANGKAH DINAMIS =================
def build_steps(kind, ext, path, data, findings, trailing_cmd, trailing_subkind, embed_hits, ent, rep=None):
    S = []
    def add(jd, why, cmd, tools, ok): S.append((jd, why, cmd, tools, ok))

    add("Konfirmasi tipe file sebenarnya",
        f"`file` membaca magic bytes; " + ("ekstensi file TIDAK cocok dengan isinya." if any("cocok" in f.title.lower() for f in findings)
        else "memastikan tool berikutnya tepat."),
        f"file {path}; xxd {path} | head -n 4", ["file", "xxd"], "Tipe sesuai ekspektasi kategori soal")

    for f in findings:
        if f.title.startswith("Key '") and "KETEMU FLAG" in f.title:
            add("Pakai key yang SUDAH KETEMU di file ini & SUDAH membuka flag", f.title,
                f.detail.splitlines()[-1], ["ctfscout-internal"], "Flag sudah ada di bagian KANDIDAT FLAG di atas")
        elif f.title.startswith("Key '"):
            cmd = next((l for l in f.detail.splitlines() if l.startswith("python3")), "")
            add(f"Coba pakai key yang ditemukan di file ini: lihat '{f.title.split(chr(39))[1]}'", f.title,
                cmd, ["ctfscout-internal"], "Output jadi teks/flag bermakna (cek dulu cuplikannya di TEMUAN PENTING)")

    nested_layers = [f for f in findings if f.title.startswith("Lapisan bersarang")]
    if nested_layers:
        add("Buka semua lapisan arsip/kompresi secara berurutan", "File memiliki wrapper bersarang. CTFScout sudah mendecode BZip2, gzip, XZ, ZIP, dan TAR dengan batas kedalaman serta ukuran aman.",
            f"python3 ctfscout.py --max-nested-depth 256 --deep --json {path}", ["ctfscout-internal"], "Folder nested berisi setiap level dan flag memiliki sumber level yang jelas")
        add("Periksa artefak layer terakhir", "Jika belum ada flag, layer terakhir dapat berupa teks, encoding, atau format baru yang perlu dikenali manual.",
            f"find ctfscout_{os.path.basename(path)}/nested -type f -maxdepth 1 -print; file ctfscout_{os.path.basename(path)}/nested/*; strings -a -n 4 ctfscout_{os.path.basename(path)}/nested/*", ["file", "strings"], "Layer terakhir menunjukkan teks, encoding, atau signature berikutnya")

    fixed = rep.get("path") if rep else None
    if fixed and rep["status"] != "gagal":
        add("Perbaiki file yang corrupt: sudah otomatis, tinggal buka hasilnya", "File corrupt sudah diperbaiki; langkah berikutnya memakai file ini.",
            f"xdg-open {fixed}", ["ctfscout-internal"], "Gambar tampil normal (cek juga apakah ada teks/flag di gambarnya)")
    elif any(f.level == "PENTING" and "corrupt" in f.title.lower() for f in findings):
        add("Perbaiki file yang corrupt SEBELUM lanjut analisis lain",
            "Struktur file terdeteksi rusak/sengaja dirusak - lihat TEMUAN PENTING untuk diagnosis persis & "
            "perintah perbaikan yang sudah disesuaikan ke file ini. Tool lain (zsteg, binwalk, dll.) sering "
            "gagal/salah baca selama file masih corrupt.",
            "lihat perintah spesifik di bagian TEMUAN PENTING di atas",
            REPAIR_TOOLS.get(kind, ["hexedit"]), "File bisa dibuka normal oleh tool/viewer standar setelah diperbaiki")

    if trailing_cmd:
        add("Ekstrak data tersembunyi di ekor file",
            f"Ditemukan data tambahan setelah struktur {kind} sah" + (f", berupa file {trailing_subkind}." if trailing_subkind else "."),
            trailing_cmd, ["xxd", "dd"], f"File {trailing_subkind or 'baru'} berhasil dipisah")

    if any("Carving internal selesai" in f.title for f in findings):
        add("Scan artefak hasil carving secara rekursif",
            "Image besar memiliki signature internal atau data setelah EOF. Artefak sudah ditulis ke folder carved dan dipindai ulang untuk flag/arsip bersarang.",
            f"lihat {os.path.join(os.path.dirname(path) if os.path.dirname(path) else '.', 'carved')} atau folder output laporan",
            ["ctfscout-internal", "binwalk", "foremost"], "Artefak valid atau flag ditemukan dengan sumber offset")

    for pos, k in embed_hits[:3]:
        add(f"Ekstrak signature {k} di tengah file (offset {pos})",
            "File lain disisipkan di tengah, bukan hanya di ekor.",
            f"dd if={path} bs=1 skip={pos} of=carved_{k}.bin", ["dd", "binwalk"], f"carved_{k}.bin valid sebagai file {k}")

    if fixed: path = fixed  # perintah tool gambar di bawah memakai file yang sudah benar
    if kind == "png":
        add("Validasi struktur & CRC PNG", "CRC salah sering menandakan dimensi gambar sengaja diubah.",
            f"pngcheck -v {path}", ["pngcheck"], "Jika ada error CRC, catat chunk mana")
        add("Scan semua kombinasi LSB (zsteg)", "zsteg mencoba tiap kanal & bit otomatis.",
            f"zsteg -a {path}", ["zsteg"], "Muncul teks/file bermakna")
        add("Scan LSB manual (bawaan ctfscout, cadangan jika zsteg tidak ada)",
            "Parser PNG sendiri (bit depth 8, non-interlace) cek tiap bit-plane & kanal.",
            f"python3 ctfscout.py {path}   # otomatis dijalankan, lihat bagian KANDIDAT FLAG",
            ["ctfscout-internal"], "Flag muncul di salah satu kombinasi bit/kanal")
        add("Cek visual tiap bit-plane", "Pola visual (gambar) tidak terdeteksi tool teks seperti zsteg.",
            "StegSolve atau aperisolve.com", ["stegsolve", "Aperisolve"], "Pola terlihat saat ganti plane")
    elif kind == "jpg":
        add("Coba ekstraksi steghide (password kosong)", "Tool paling umum untuk JPEG di CTF.",
            f"steghide extract -sf {path} -p ''", ["steghide"], "File tersembunyi terekstrak")
        add("Brute-force password steghide", "Jika password kosong gagal.",
            f"stegseek {path} /usr/share/wordlists/rockyou.txt", ["stegseek"], "Password + file ditemukan")
    elif kind == "wav":
        add("Lihat spektrogram", "Pesan sering disembunyikan sebagai pola visual frekuensi.",
            "Sonic Visualiser / Audacity > Spectrogram", ["sonic-visualiser", "audacity"], "Pola gambar/teks/morse terlihat")
    elif kind == "zip" or ext in OFFICE_EXT:
        enc = "terenkripsi" if ent and ent > 6 else "kemungkinan tanpa enkripsi"
        add("Lihat isi arsip & cek password", f"Entropi {ent:.2f} -> arsip {enc}.",
            f"unzip -l {path}", ["unzip"], "Daftar file terlihat / tanda password required")
        if ext in OFFICE_EXT:
            add("Cek macro VBA & sheet/slide tersembunyi", "Office adalah ZIP XML; macro atau elemen hidden sering menyimpan flag.",
                f"olevba {path}", ["oletools (olevba)"], "Macro/flag terlihat di output")
        add("Crack password ZIP jika diperlukan", "zip2john+john cocok untuk ZipCrypto/AES; fcrackzip untuk brute-force cepat.",
            f"zip2john {path} > hash.txt && john hash.txt", ["zip2john", "john", "fcrackzip"], "Password ditemukan")
        add("Ekstraksi & analisis ulang rekursif", "File di dalam arsip otomatis dianalisis ulang oleh ctfscout (lihat REKURSI EKSTRAKSI).",
            "-", ["ctfscout-internal"], "Flag tersembunyi di file bersarang ditemukan")
    elif kind == "pdf":
        add("Ekstrak teks & cek elemen tersembunyi", "Flag bisa berupa teks putih, komentar, atau lampiran.",
            f"pdftotext {path} - | less; pdfinfo {path}", ["pdftotext", "pdfinfo"], "Teks tersembunyi/attachment terlihat")
        add("Analisis stream terkompresi (bawaan ctfscout)", "Stream FlateDecode otomatis didekompresi & dicari flag/JS/attachment.",
            f"python3 ctfscout.py {path}", ["ctfscout-internal", "pdf-parser.py"], "Flag/objek JS/EmbeddedFile terdeteksi")
    elif kind in ("pcap", "pcapng"):
        add("Inventaris protokol dan percakapan", "PCAP perlu dipetakan dulu agar filter berikutnya mengikuti protokol yang benar.",
            f"tshark -r {path} -q -z io,phs -z conv,tcp -z conv,udp", ["tshark", "ctfscout-internal"], "Jumlah packet, protokol, endpoint, dan stream tercatat")
        add("Reassemble TCP lalu scan payload", "Stream TCP bisa terpecah, out-of-order, atau memiliki retransmisi. CTFScout menyusun ulang berdasarkan sequence dan menyimpan pcap_streams/.",
            f"python3 ctfscout.py --deep --json {path}", ["ctfscout-internal"], "Flag atau transformasi payload muncul dengan stream dan nomor packet")
        add("Analisis email SMTP dan lampiran MIME", "Port 25/587, SMTP DATA, Base64, quoted-printable, dan attachment diperiksa. Ini dipilih otomatis bila traffic mail ditemukan.",
            f"tshark -r {path} -Y 'smtp' -T fields -e frame.number -e smtp.req.parameter -e smtp.data.fragment; tshark -r {path} --export-objects imf,pcap_objects", ["tshark", "wireshark"], "Lampiran tersimpan dan dapat didecode menjadi flag")
        add("Ekstrak objek HTTP dan periksa DNS", "HTTP body/URI dan DNS qname/TXT sering membawa Base64 atau fragmen flag.",
            f"tshark -r {path} -Y 'http || dns' -T fields -e frame.number -e ip.src -e ip.dst -e http.request.uri -e dns.qry.name -e dns.txt; tshark -r {path} --export-objects http,pcap_objects", ["tshark"], "URI, TXT, atau objek HTTP menghasilkan teks/flag")
        add("Buka stream tertentu di Wireshark", "Gunakan nomor stream yang ditulis laporan setelah filter internal menemukan endpoint mencurigakan.",
            "Wireshark -> Statistics -> Conversations -> Follow TCP Stream; File -> Export Objects -> HTTP/IMF", ["wireshark"], "Percakapan lengkap atau attachment terlihat")
    elif kind == "elf":
        add("Cek proteksi biner", "Menentukan apakah ini soal reverse (cari logic) atau pwn (bypass proteksi).",
            f"checksec --file={path}", ["checksec"], "Status NX/PIE/Canary/RELRO diketahui")
        add("Lihat string & fungsi mencurigakan", "Nama fungsi seperti check_flag/win/system sering jadi petunjuk langsung.",
            f"strings -n 8 {path} | grep -iE 'flag|win|system|check'", ["strings"], "Fungsi relevan ditemukan")
        add("Decompile untuk baca logika program", "Memahami alur program = cara paling pasti temukan syarat flag.",
            f"ghidra  # atau: r2 -A {path}", ["Ghidra", "radare2", "Cutter"], "Fungsi main/validasi flag terbaca")
    elif kind == "log":
        add("Rekap cepat IP/endpoint/status code teratas", "Melihat pola umum dulu sebelum cari anomali spesifik.",
            f"awk -F'\"' '{{print $2}}' {path} | awk '{{print $2}}' | sort | uniq -c | sort -rn | head -20",
            ["grep/awk/sed"], "Terlihat endpoint mana yang wajar vs janggal")
        add("Analisis interaktif dengan goaccess/lnav", "Lebih cepat & visual dibanding awk manual untuk log besar.",
            f"goaccess {path} --log-format=COMBINED; atau: lnav {path}", ["goaccess", "lnav"],
            "Dashboard/TUI menampilkan top IP, endpoint, status code, user-agent")
        add("Cek endpoint langka & request mencurigakan (bawaan ctfscout)",
            "Sudah otomatis dicari: endpoint yang cuma diakses sedikit kali, status 401/403/5xx, "
            "dan path dengan kata kunci sensitif (admin/backup/config/.git/dsb). Lihat bagian TEMUAN PENTING.",
            "lihat bagian TEMUAN PENTING & KANDIDAT FLAG di atas", ["ctfscout-internal"],
            "Baris anomali (IP + endpoint + status) teridentifikasi jelas")
        add("Decode manual User-Agent/Referer yang mencurigakan", "Flag di soal log CTF sering diselipkan di "
            "header HTTP (User-Agent/Referer/Cookie), bukan di body - ctfscout sudah coba base64 otomatis.",
            "echo '<nilai User-Agent/Referer mencurigakan>' | base64 -d   # atau coba CyberChef Magic",
            ["ctfscout-internal", "CyberChef"], "Header ter-decode jadi teks/flag bermakna")
    elif kind == "xml":
        add("Validasi dan format XML", "Memastikan struktur XML valid sebelum membaca elemen, atribut, komentar, dan CDATA.",
            f"xmllint --format {path} > formatted.xml", ["xmllint"], "formatted.xml terbentuk tanpa error parser")
        add("Tampilkan semua teks XML dengan XPath", "Node text dan atribut perlu diperiksa karena flag dapat berada di elemen tersembunyi atau namespace.",
            f"xml sel -t -v '//text()' -n {path}", ["xmlstarlet"], "Teks semua elemen tampil")
        add("Cari komentar, CDATA, atribut hidden, hex, dan Base64", "Parser XML mencatat sumber flag beserta elemen atau atributnya.",
            f"grep -nEi '<!--|CDATA|hidden|secret|flag|[0-9A-F]{{16,}}|[A-Za-z0-9+/]{{16,}}={{0,2}}' {path}", ["grep"], "Lokasi kandidat yang tercatat di laporan terlihat")
    elif kind == "sqlite":
        add("Baca schema SQLite secara read-only", "Database CTF sering menyembunyikan flag di tabel, view, trigger, metadata, atau kolom yang tidak terlihat dari aplikasi.",
            f"python3 ctfscout.py --deep --json {path}", ["sqlite3/Python sqlite3", "ctfscout-internal"], "sqlite_schema.txt dan ringkasan tabel tersimpan")
        add("Audit objek tersembunyi, trigger, view, dan kolom hidden", "sqlite_master/sqlite_temp_master, table_xinfo, trigger SQL, dan materialisasi view diperiksa tanpa mengeksekusi trigger.",
            f"sqlite3 {path} 'SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name;'", ["sqlite3/Python sqlite3"], "Objek internal, trigger, view, dan hidden/generated column tercatat")
        add("Cari flag di setiap scalar dan hasil decode", "Setiap nilai TEXT/BLOB diuji sebagai raw, hex, dan Base64 dengan provenance tabel/kolom.",
            f"sqlite3 {path} 'SELECT type,name,sql FROM sqlite_master;'; strings -a -t x {path}", ["sqlite3/Python sqlite3", "strings"], "Flag muncul dengan tabel dan kolom sumber")
        add("Rekonstruksi fragmen berdasarkan case dan sequence", "Kolom seperti case_id, seq, payload sering menyimpan flag terpotong dan teracak.",
            "lihat temuan 'Fragmen SQLite digabung menjadi flag' dan sqlite_schema.txt", ["ctfscout-internal"], "Flag hasil gabungan dapat diulang dari row dan urutan yang sama")
        add("Buka database terenkripsi dengan key yang diberikan", "Header SQLite yang hilang dan entropi tinggi mengarah ke SQLCipher. Tool mencoba key eksplisit saja, tanpa brute force.",
            f"python3 ctfscout.py --deep --json --db-key 'KEY' {path}", ["sqlite3/Python sqlite3", "sqlcipher"], "SQLCipher menerima key dan query/schema dapat dibaca")
    elif kind is None and printable(data[:2000]):
        directed = directed_crypto_decode(data)
        direct_command = directed_manual_command(data) if directed else ""
        if directed and direct_command:
            route = directed[1]
            add("Ikuti instruksi eksplisit dari soal",
                f"Soal memberi jalur decode yang spesifik, yaitu {route}. Jalur ini diprioritaskan daripada tebakan statistik.",
                direct_command, ["Python standard library"], "Pesan asli dan flag tercetak sesuai format soal")
        else:
            if any("ciphertext hex valid" in f.title for f in findings):
                add("Decode hex sebelum menguji cipher", "Seluruh isi terdiri dari pasangan hex, jadi byte harus dipulihkan lebih dulu.",
                    f"xxd -r -p {path} > decoded.bin; python3 ctfscout.py --deep decoded.bin", ["xxd", "ctfscout-internal"], "Hasil decode memiliki struktur atau flag")
                add("Coba XOR satu-byte lalu repeating-key", "Jika key satu-byte belum diketahui, gunakan xortool pada decoded.bin dan catat key/panjang key.",
                    f"xortool decoded.bin -l 1", ["xortool", "CyberChef"], "Key dan plaintext konsisten pada seluruh data")
            add("Coba deteksi otomatis cipher/encoding", "Teks tanpa struktur file biasanya hasil encoding/cipher classic.",
                "CyberChef > Magic, atau: ciphey -t 'isi file'", ["CyberChef", "Ciphey"], "Output jadi teks bermakna")
            add("Coba cipher klasik dan periksa tebakan key (bawaan ctfscout)", "Caesar, Atbash, Vigenère, Affine, substitution, dan XOR satu-byte sudah dicoba otomatis. Tabel laporan memuat key dengan skor plaintext terbaik.",
                "lihat bagian TEMUAN PENTING dan tabel Tebakan cipher dan key di writeup", ["ctfscout-internal", "xortool"], "Salah satu hasil menjadi plaintext bermakna atau menghasilkan flag")

    add("Jika masih buntu: ekstraksi generik + baca ulang soal", "Langkah penyapu terakhir.",
        f"binwalk -e {path}", ["binwalk"], "Folder baru berisi file untuk dianalisis ulang")
    return S


# ================= MODE TARGET REMOTE + URL =================
def parse_targets(tokens):
    """Pisahkan token argumen jadi: target (host,port) jika ada, url jika ada,
    dan sisanya sebagai kandidat path file. Mendukung:
      nc host port [file ...] | host:port [file ...] | host port [file ...] | https://... | file saja"""
    target, url, rest = None, None, []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok.lower() == "nc" and i + 2 < len(tokens) and re.match(r"^[\w\.\-]+$", tokens[i + 1]) and tokens[i + 1].replace(".", "").isalnum() and tokens[i + 2].isdigit():
            target = (tokens[i + 1], int(tokens[i + 2])); i += 3; continue
        m = re.match(r"^([\w\.\-]+):(\d+)$", tok)
        if m and target is None:
            target = (m.group(1), int(m.group(2))); i += 1; continue
        if (tok.startswith("http://") or tok.startswith("https://")) and url is None:
            url = tok; i += 1; continue
        if (target is None and i + 1 < len(tokens) and re.match(r"^[\w\.\-]+$", tok)
                and tokens[i + 1].isdigit() and not os.path.isfile(tok)):
            target = (tok, int(tokens[i + 1])); i += 2; continue
        rest.append(tok); i += 1
    files = [t for t in rest if os.path.isfile(t)]
    unknown = [t for t in rest if t not in files]
    return target, url, files, unknown


def recon_target(host, port, timeout=6):
    info = {"host": host, "port": port, "banner": b"", "error": None}
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            try: data = s.recv(4096)
            except socket.timeout: data = b""
            if not data:
                try: s.sendall(b"\r\n"); data = s.recv(4096)
                except Exception: data = b""
            info["banner"] = data
    except Exception as e:
        info["error"] = str(e)
    return info


def classify_banner(banner):
    if banner.startswith(b"SSH-"): return "ssh"
    if b"HTTP/" in banner[:20]: return "http"
    if banner[:3].isdigit() and (b"FTP" in banner or banner[:3] in (b"220", b"230")): return "ftp"
    if banner and printable(banner): return "pwn_menu"
    if banner: return "binary_unknown"
    return "no_banner"


def target_steps(host, port, info, svc, has_files):
    banner_txt = info["banner"][:300].decode(errors="replace")
    S = []
    def add(jd, why, cmd, tools, ok): S.append((jd, why, cmd, tools, ok))

    add("Koneksi manual ke service", "Melihat langsung apa yang ditawarkan service sebelum menulis exploit.",
        f"nc {host} {port}", ["nc/ncat"], "Muncul banner/menu/prompt dari service")

    if svc == "ssh":
        add("Service adalah SSH", "Soal biasanya menyediakan kredensial di deskripsi, bukan untuk dibrute-force sembarangan.",
            f"ssh user@{host} -p {port}", ["ssh"], "Berhasil login dengan kredensial dari deskripsi soal")
    elif svc == "ftp":
        add("Service adalah FTP", "Coba login anonymous dulu.", f"ftp {host} {port}  # user: anonymous", ["ftp"], "Berhasil login, lihat daftar file")
    elif svc == "http":
        add("Service berbasis HTTP", "Kategori web exploitation, di luar cakupan tool ini.", f"curl -i http://{host}:{port}/", ["curl"], "-")
    elif svc == "pwn_menu":
        hint_fn = [kw.decode() for kw in (b"gets", b"printf", b"scanf", b"strcpy", b"name", b"password") if kw in info["banner"].lower()]
        why = "Banner berisi teks menu/prompt interaktif, ciri khas soal pwn."
        if hint_fn: why += f" Kata kunci di banner: {', '.join(hint_fn)}."
        add("Identifikasi ini sebagai soal PWN", why, f"nc {host} {port}   # catat tiap opsi menu & input", ["nc/ncat"], "Alur menu terpetakan lengkap")
        if has_files:
            add("Gunakan file binary yang kamu sertakan", "File yang kamu berikan di argumen kemungkinan adalah binary soal ini - laporan filenya ada di bagian terpisah.",
                "lihat laporan analisis file di atas/bawah (checksec, strings, dll.)", ["checksec", "Ghidra"], "Proteksi & logika binary diketahui")
        else:
            add("Minta/unduh binary soal (biasanya disediakan terpisah)", "checksec & decompile butuh file binary, bukan cuma koneksi.",
                "cek halaman soal untuk link download binary (dan libc jika ada), atau sertakan sebagai argumen tambahan ke ctfscout", ["-"], "File binary berhasil diunduh")
        add("Scripting interaksi dengan pwntools", "Jauh lebih cepat & presisi dibanding mengetik manual lewat nc.",
            f"python3 -c \"from pwn import *; r=remote('{host}',{port}); print(r.recvuntil(b':'))\"", ["pwntools"], "Script bisa baca & kirim data otomatis")
    elif svc == "binary_unknown":
        add("Banner tidak terbaca (biner)", "Kemungkinan protokol custom, perlu dibedah byte per byte.",
            f"nc {host} {port} | xxd | head", ["nc/ncat", "xxd"], "Pola byte awal memberi petunjuk protokol")
    else:
        add("Tidak ada banner awal", "Beberapa service menunggu input duluan.",
            f"nc {host} {port}", ["nc/ncat"], "Service membalas setelah dikirimi data")

    add("Jika semua gagal: cek deskripsi soal ulang", "Nama/kategori soal biasanya sudah menyatakan jenis tantangan.", "-", ["-"], "-")
    return S, banner_txt


# ================= URL (fingerprint / unduh file) =================
def _headers_ci(raw_pairs):
    """Header HTTP case-insensitive (mis. server kirim 'Content-type', bukan 'Content-Type')."""
    return {k.lower(): v for k, v in raw_pairs}


def fetch_url_info(url, probe=65536, timeout=10):
    req = urllib.request.Request(url, headers={"User-Agent": "ctfscout/2.0", "Range": f"bytes=0-{probe-1}"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return {"status": r.status, "headers": _headers_ci(r.getheaders()), "chunk": r.read(probe), "error": None}
    except urllib.error.HTTPError:
        try:
            with urllib.request.urlopen(url, timeout=timeout) as r:
                return {"status": r.status, "headers": _headers_ci(r.getheaders()), "chunk": r.read(probe), "error": None}
        except Exception as e2:
            return {"error": str(e2)}
    except Exception as e:
        return {"error": str(e)}


def classify_url(info):
    ctype = (info.get("headers", {}).get("content-type") or "").lower()
    chunk = info.get("chunk", b"")
    kind = next((k for sig, k in MAGIC if chunk.startswith(sig)), None)
    if kind: return "file", kind
    low = chunk[:1000].lower()
    if "html" in ctype or b"<html" in low or b"<!doctype html" in low: return "html", None
    if ctype.startswith(("application/", "image/", "audio/", "video/")) or not ctype: return "file", kind
    return "unknown", kind


def download_full(url, outdir, cap=50_000_000, timeout=30):
    name = os.path.basename(urllib.parse.urlparse(url).path) or "downloaded.bin"
    path = os.path.join(outdir, name)
    req = urllib.request.Request(url, headers={"User-Agent": "ctfscout/2.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r, open(path, "wb") as f:
        total = 0
        while True:
            chunk = r.read(65536)
            if not chunk: break
            total += len(chunk)
            if total > cap: raise ValueError("file > 50MB, unduh manual")
            f.write(chunk)
    return path


def handle_url(url, a, use_color):
    print(f"[+] Fetch header dari {url} ...")
    info = fetch_url_info(url)
    if info.get("error"):
        print(f"[!] Gagal mengakses URL: {info['error']}"); return
    kind_cls, kind_guess = classify_url(info)
    hdr = info["headers"]
    print(f"  Status       : {info['status']}")
    print(f"  Server       : {hdr.get('server', '-')}")
    print(f"  Content-Type : {hdr.get('content-type', '-')}")
    print(f"  Content-Len  : {hdr.get('content-length', hdr.get('content-range', '-'))}")
    if kind_cls == "html":
        m = re.search(rb"<title[^>]*>(.*?)</title>", info["chunk"], re.I | re.S)
        if m: print(f"  Title        : {m.group(1).decode(errors='replace').strip()[:150]}")
        print("  [!] Ini halaman web (HTML) -> kategori web exploitation, DI LUAR CAKUPAN tool ini.")
        print("      Jika memang soal web, pakai Burp Suite/browser devtools, bukan ctfscout.")
        return
    print(f"  Kemungkinan tipe file: {kind_guess or '(belum dikenali dari magic bytes)'}")
    print("  [+] Bukan halaman HTML -> mengunduh & menganalisis sebagai file...")
    outdir = a.out or "ctfscout_url"
    os.makedirs(outdir, exist_ok=True)
    try:
        path = download_full(url, outdir)
    except Exception as e:
        print(f"  [!] Gagal unduh penuh: {e}"); return
    print(f"  [+] Tersimpan: {path}")
    if not a.out:
        a.out = outdir  # satukan folder unduhan dengan folder laporan, jangan sampai beda
    res, od = analyze(path, a)
    print(render(res, use_color))
    with open(os.path.join(od, "laporan.txt"), "w", encoding="utf-8") as fh:
        fh.write(re.sub(r"\033\[[0-9;]*m", "", render(res, False)))
    if a.json: write_json(res, od)


# ================= laporan (satu file / satu target) =================
def to_jsonable(res):
    return {
        "summary": res["summary"],
        "flags": [{"flag": f, "source": how, "confidence": conf} for f, (how, conf) in res["flags"].items()],
        "evidence": res.get("evidence", []),
        "crypto": res.get("crypto", {}),
        "sqlite": res.get("sqlite", {}),
        "xml": res.get("xml", {}),
        "network": res.get("network", {}),
        "nested": res.get("nested", {}),
        "findings": [{"level": f.level, "title": f.title, "detail": f.detail} for f in res["findings"]],
        "categories": [{"category": c, "percent": p} for c, p in res["cats"]],
        "steps": [{"step": jd, "why": why, "command": cmd, "tools": tools, "success": ok} for jd, why, cmd, tools, ok in res["steps"]],
    }


def write_json(res, outdir):
    with open(os.path.join(outdir, "laporan.json"), "w", encoding="utf-8") as fh:
        json.dump(to_jsonable(res), fh, ensure_ascii=False, indent=2)


def manual_reproduction_steps(res, path):
    """Build commands that a learner can type without invoking CTFScout."""
    source_name = os.path.basename(path)
    source = source_name.replace("'", "''")
    quoted = "'" + source + "'"
    def shell_quote(value):
        return "'" + str(value).replace("'", "'\"'\"'") + "'"
    all_text = " ".join(str(x) for x in res.get("flags", {}).values())
    all_text += " " + " ".join(getattr(f, "title", "") + " " + getattr(f, "detail", "") for f in res.get("findings", []))
    steps = []
    input_data = b""
    try:
        with open(path, "rb") as fh:
            input_data = fh.read(2_000_000)
    except OSError:
        pass
    direct_command = directed_manual_command(input_data) if input_data else ""
    if direct_command:
        route = (res.get("flags") or {})
        source_route = next(iter(route.values()))[0] if route else "instruksi eksplisit"
        steps.append({"title": "Jalankan jalur decode eksplisit dari soal",
                      "why": f"Soal memberi instruksi spesifik. CTFScout mengikuti jalur `{source_route}` sebelum heuristik.",
                      "command": direct_command, "tools": "Python standard library",
                      "success": "Pesan asli dan flag sesuai format soal"})

    # Exact route for ASCII-hex followed by one-byte XOR.
    key_match = re.search(r"(?i)xor\s+key\s*=\s*0x([0-9a-f]{1,2})", all_text)
    is_hex = "ciphertext hex valid" in all_text.lower() or "hex decode" in all_text.lower()
    if key_match and is_hex:
        key = int(key_match.group(1), 16); key_hex = f"0x{key:02x}"
        steps += [
            {"title": "Pastikan file berupa teks hex", "why": "Semua isi terdiri dari pasangan hex, sehingga byte harus dipulihkan lebih dulu.",
             "command": f"file {quoted}\nxxd -g 1 -l 64 {quoted}", "tools": "file, xxd", "success": "Terlihat hanya karakter 0-9 dan a-f"},
            {"title": "Decode hex secara manual", "why": "Mengubah 70 karakter hex menjadi 35 byte ciphertext.",
             "command": f"xxd -r -p {quoted} decoded.bin\nxxd -g 1 decoded.bin", "tools": "xxd", "success": "decoded.bin terbentuk"},
            {"title": f"XOR setiap byte dengan {key_hex}", "why": "Key satu-byte ini adalah key yang menghasilkan plaintext konsisten.",
             "command": ("python3 -c \"from pathlib import Path; d=Path('decoded.bin').read_bytes(); "
                         f"Path('plain.bin').write_bytes(bytes(b ^ {key_hex} for b in d))\"\n"
                         "cat plain.bin\n\n"
                         "# PowerShell\n"
                         "$d=[IO.File]::ReadAllBytes('decoded.bin'); $o=for($i=0;$i -lt $d.Length;$i++){[byte]($d[$i] -bxor " + str(key) + ")}; "
                         "[IO.File]::WriteAllBytes('plain.bin',[byte[]]$o); [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes('plain.bin'))"),
             "tools": "Python standar atau PowerShell", "success": "plain.bin menampilkan flag"},
        ]

    nested = res.get("nested") or {}
    if nested.get("layers"):
        count = len(nested["layers"]); max_depth = nested.get("max_depth", count)
        flag = next(iter(res.get("flags", {})), "FLAG")
        script = ("from pathlib import Path\nimport bz2, gzip, io, lzma, tarfile, zipfile\n"
                  f"needle = {flag.encode()!r}\n"
                  f"queue = [(0, 'input', Path({source_name!r}).read_bytes())]\n"
                  "seen = set()\n"
                  "while queue:\n"
                  "    depth, label, data = queue.pop(0)\n"
                  "    digest = hash(data)\n"
                  f"    if digest in seen or depth > {max(count, max_depth)}: continue\n"
                  "    seen.add(digest)\n"
                  "    if needle in data: print(f'[+] {label}: {needle.decode()}')\n"
                  "    try:\n"
                  "        if data.startswith(b'BZh'): queue.append((depth+1, label+' -> bz2', bz2.decompress(data)))\n"
                  "        elif data.startswith(b'\\x1f\\x8b'): queue.append((depth+1, label+' -> gzip', gzip.decompress(data)))\n"
                  "        elif data.startswith(b'\\xfd7zXZ'): queue.append((depth+1, label+' -> xz', lzma.decompress(data)))\n"
                  "        elif zipfile.is_zipfile(io.BytesIO(data)):\n"
                  "            with zipfile.ZipFile(io.BytesIO(data)) as z:\n"
                  "                for name in z.namelist():\n"
                  "                    if not name.endswith('/') and '..' not in name.replace('\\\\','/').split('/'):\n"
                  "                        queue.append((depth+1, label+' -> zip:'+name, z.read(name)))\n"
                  "        else:\n"
                  "            try:\n"
                  "                with tarfile.open(fileobj=io.BytesIO(data), mode='r:*') as t:\n"
                  "                    for member in t.getmembers():\n"
                  "                        if member.isfile() and '..' not in member.name.replace('\\\\','/').split('/'):\n"
                  "                            fh = t.extractfile(member)\n"
                  "                            if fh: queue.append((depth+1, label+' -> tar:'+member.name, fh.read()))\n"
                  "            except (tarfile.TarError, OSError): pass\n"
                  "    except (OSError, ValueError, EOFError, lzma.LZMAError, gzip.BadGzipFile): pass\n")
        steps.append({"title": f"Buka {count} lapisan kompresi/arsip secara manual", "why": "Setiap layer dibuka berdasarkan signature-nya, termasuk cabang ZIP/TAR, tanpa memakai CTFScout.",
                      "command": f"python3 - <<'PY'\n{script}PY", "tools": "Python standard library", "success": "Label rantai layer dan flag tampil"})

    network = res.get("network") or {}
    if network:
        steps.append({"title": "Inventaris PCAP dengan tshark", "why": "Menentukan percakapan dan protokol sebelum mengikuti stream.",
                      "command": f"tshark -r {quoted} -q -z io,phs -z conv,tcp -z conv,udp", "tools": "tshark", "success": "Endpoint dan conversation terlihat"})
        mime_found = False
        for item in res.get("evidence", []):
            src = str(item.get("source", "")); frags = item.get("fragments") or []
            if "MIME attachment" in src:
                mime_found = True
                filename = next((str(f.get("filename")) for f in frags if isinstance(f, dict) and f.get("filename")), "attachment.bin")
                steps.append({"title": "Ekstrak attachment SMTP secara manual", "why": "Flag berada di lampiran MIME pada stream SMTP.",
                              "command": f"mkdir -p manual_objects\ntshark -r {quoted} --export-objects imf,manual_objects\nls -l manual_objects/{filename}", "tools": "tshark", "success": "Lampiran SMTP tersimpan"})
                if "hex" in str(item.get("transform", "")).lower():
                    obj = f"manual_objects/{filename}"
                    command = ("python3 - <<'PY'\nfrom pathlib import Path\nimport base64, binascii, re\n"
                               f"raw = Path({obj!r}).read_bytes()\n"
                               "if b'payload=' not in raw and b'data=' not in raw:\n"
                               "    try: raw = base64.b64decode(raw, validate=True)\n"
                               "    except Exception: pass\n"
                               "match = re.search(rb'(?:payload|data)\\s*=\\s*([0-9A-Fa-f]{8,})', raw)\n"
                               "if not match: match = re.search(rb'[0-9A-Fa-f]{8,}', raw)\n"
                               "print(binascii.unhexlify(match.group(1)).decode(errors='replace'))\nPY")
                    steps.append({"title": "Decode attachment sampai flag", "why": "Attachment berisi payload hex setelah transfer encoding MIME.",
                                  "command": command, "tools": "Python standard library", "success": "Plaintext flag tercetak"})
                break
        if not mime_found:
            flag = next(iter(res.get("flags", {})), "FLAG")
            steps.append({"title": "Cari flag pada payload stream", "why": "Tidak ada MIME attachment pada provenance, jadi payload frame dicari langsung dengan filter tshark.",
                          "command": f"tshark -r {quoted} -Y 'tcp contains \"{flag}\" || udp contains \"{flag}\"' -T fields -e frame.number -e tcp.stream -e data.text", "tools": "tshark", "success": "Nomor frame dan stream yang memuat flag tampil"})

    sqlite = res.get("sqlite") or {}
    if sqlite:
        encrypted_db = bool(sqlite.get("encrypted"))
        db_cli = "sqlcipher" if encrypted_db else "sqlite3"
        if encrypted_db:
            steps.append({"title": "Buka SQLCipher dengan key yang diberikan", "why": "Provenance menyatakan database terenkripsi dan key sudah diterima saat analisis.",
                          "command": f"sqlcipher {quoted} <<'SQL'\nPRAGMA key='KEY_DARI_SOAL';\nPRAGMA cipher_compatibility=4;\nSELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name;\nSQL", "tools": "sqlcipher", "success": "Schema terbaca setelah KEY_DARI_SOAL diganti dengan key soal"})
        else:
            steps.append({"title": "Baca schema SQLite secara manual", "why": "Memeriksa tabel, view, trigger, dan metadata tanpa parser CTFScout.",
                          "command": f"sqlite3 {quoted} \"SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name;\"", "tools": "sqlite3", "success": "Schema dan objek database tampil"})
        for item in res.get("evidence", []):
            if str(item.get("source", "")).startswith("sqlite ") and item.get("query") and item.get("query") != "raw byte scan (no SQL)":
                if encrypted_db:
                    query_command = (f"sqlcipher {quoted} <<'SQL'\nPRAGMA key='KEY_DARI_SOAL';\nPRAGMA cipher_compatibility=4;\n{item.get('query')};\nSQL")
                else:
                    query_command = f"sqlite3 -header -column {quoted} {shell_quote(item.get('query'))}"
                steps.append({"title": "Jalankan query sumber fragmen", "why": "Query ini sama dengan query yang menghasilkan flag.",
                              "command": query_command, "tools": db_cli, "success": "Row/fragmen tampil dalam urutan yang sama"})
                transform = str(item.get("transform", "")).lower()
                source_info = str(item.get("source", ""))
                match = re.match(r"sqlite\s+([^.] +)\.([^ ]+)\s+fragments", source_info)
                if not match:
                    match = re.match(r"sqlite\s+([^.]*)\.([^ ]+)\s+fragments", source_info)
                seq_match = re.search(r"ordered by\s+([^\s]+)$", source_info, re.I)
                seq_name = seq_match.group(1).strip() if seq_match else "seq"
                if not encrypted_db and match and any(x in transform for x in ("hex", "base64")):
                    table_name, payload_name = match.group(1).strip(), match.group(2).strip()
                    decode_mode = "base64" if "base64" in transform else "hex"
                    command = ("python3 - <<'PY'\nimport base64, sqlite3\n"
                               f"db = sqlite3.connect({source_name!r})\n"
                               f"sql = {str(item.get('query'))!r}\n"
                               f"payload_name = {payload_name!r}\n"
                               "rows = db.execute(sql).fetchall()\n"
                               f"cols = [d[0] for d in db.execute('SELECT * FROM {table_name} LIMIT 0').description]\n"
                               "parts = [str(row[cols.index(payload_name)] or '') for row in rows]\n"
                               f"data = b''.join(base64.b64decode(p + '=' * (-len(p) % 4)) for p in parts) if {decode_mode!r} == 'base64' else b''.join(bytes.fromhex(p) for p in parts)\n"
                               "print(data.decode(errors='replace'))\nPY")
                    steps.append({"title": "Gabungkan dan decode fragmen sesuai urutan query", "why": f"Kolom {payload_name} digabung sesuai ORDER BY query lalu didekode sebagai {decode_mode}.",
                                  "command": command, "tools": "Python sqlite3, base64/hex", "success": "Flag tercetak dari hasil gabungan fragmen"})
                elif encrypted_db and match and "hex" in transform:
                    table_name, payload_name = match.group(1).strip(), match.group(2).strip()
                    encrypted_command = (f"sqlcipher {quoted} <<'SQL' > fragments.txt\nPRAGMA key='KEY_DARI_SOAL';\nPRAGMA cipher_compatibility=4;\n.mode list\nSELECT group_concat(\"{payload_name}\",'') FROM (SELECT \"{payload_name}\" FROM \"{table_name}\" WHERE \"{seq_name}\" IS NOT NULL ORDER BY \"{seq_name}\");\nSQL\ntr -d '\\r\\n' < fragments.txt | xxd -r -p")
                    steps.append({"title": "Gabungkan fragmen SQLCipher lalu decode hex", "why": f"Kolom {payload_name} diurutkan dengan seq di SQLCipher, kemudian hasil hex dipulihkan.",
                                  "command": encrypted_command, "tools": "sqlcipher, xxd", "success": "Plaintext flag tercetak setelah KEY_DARI_SOAL diganti"})
                break

    # If no specialized route exists, create a source-specific manual check.
    # Kandidat cipher dicatat agar key yang ditebak tetap tersedia di writeup,
    # termasuk saat belum ada flag yang terverifikasi.
    crypto_candidates = (res.get("crypto") or {}).get("candidates") or []
    if crypto_candidates and not direct_command and not (res.get("xml") or res.get("sqlite") or res.get("network") or res.get("nested")):
        candidate = crypto_candidates[0]
        cipher = str(candidate.get("cipher", "")); key = str(candidate.get("key", ""))
        if cipher == "XOR satu-byte" and re.fullmatch(r"0x[0-9a-fA-F]{2}", key):
            command = (f"python3 -c \"from pathlib import Path; d=Path({source_name!r}).read_bytes(); "
                       f"Path('plain.bin').write_bytes(bytes(b ^ int('{key}',16) for b in d))\"\ncat plain.bin")
        elif cipher == "Caesar" and key.startswith("shift="):
            shift = int(key.split("=", 1)[1])
            command = (f"python3 - <<'PY'\nfrom pathlib import Path\nd=Path({source_name!r}).read_bytes(); s={shift}\n"
                       "o=bytes((65+(c-65-s)%26 if 65<=c<=90 else 97+(c-97-s)%26 if 97<=c<=122 else c) for c in d)\n"
                       "print(o.decode(errors='replace'))\nPY")
        elif cipher == "Atbash":
            command = (f"python3 - <<'PY'\nfrom pathlib import Path\nd=Path({source_name!r}).read_bytes()\n"
                       "o=bytes((90-(c-65) if 65<=c<=90 else 122-(c-97) if 97<=c<=122 else c) for c in d)\n"
                       "print(o.decode(errors='replace'))\nPY")
        elif cipher == "Vigenere" and re.fullmatch(r"[A-Z]+", key):
            command = (f"python3 - <<'PY'\nfrom pathlib import Path\nd=Path({source_name!r}).read_bytes(); k={key!r}; i=0; o=[]\n"
                       "for c in d:\n  if 65<=c<=90: o.append(65+(c-65-(ord(k[i%len(k)])-65))%26); i+=1\n  elif 97<=c<=122: o.append(97+(c-97-(ord(k[i%len(k)])-65))%26); i+=1\n  else: o.append(c)\nprint(bytes(o).decode(errors='replace'))\nPY")
        else:
            command = "CyberChef > Magic, lalu uji key yang tercantum pada tabel kandidat"
        steps.append({"title": f"Uji kandidat {cipher} dengan key {key}",
                      "why": "Key ini adalah kandidat dengan skor plaintext tertinggi dari analisis internal.",
                      "command": command, "tools": "Python standard library / CyberChef",
                      "success": "Output menjadi plaintext yang konsisten atau memuat flag"})
    if not steps:
        flag = next(iter(res.get("flags", {})), "FLAG")
        evidence = next((e for e in res.get("evidence", []) if e.get("flag") == flag), {})
        ev_source = str(evidence.get("source", "")); ev_transform = str(evidence.get("transform", "raw"))
        low_source = ev_source.lower(); low_transform = ev_transform.lower()
        kind_hint = str(res.get("summary", {}).get("Tipe", "")).lower()
        ext_hint = str(res.get("summary", {}).get("Ekstensi", "")).lower().lstrip(".")
        if "pcap" in str(res.get("summary", {}).get("Tipe", "")).lower() or "stream tcp" in low_source or "udp" in low_source:
            command = (f"tshark -r {quoted} -Y 'tcp contains \"{flag}\" || udp contains \"{flag}\"' "
                       "-T fields -e frame.number -e tcp.stream -e data.text")
            steps.append({"title": "Cari flag pada payload jaringan", "why": "Sumber bukti berada pada payload stream PCAP.", "command": command, "tools": "tshark", "success": "Frame dan stream yang memuat flag tampil"})
        elif "pdf" in low_source or str(res.get("summary", {}).get("Tipe", "")).lower() == "pdf":
            steps.append({"title": "Ekstrak teks PDF secara manual", "why": "Flag ditemukan pada teks atau stream PDF.", "command": f"pdftotext {quoted} - | grep -a -F -- '{flag}'", "tools": "pdftotext, grep", "success": "Baris flag tampil"})
        elif "office xml" in low_source or str(res.get("summary", {}).get("Ekstensi", "")).lower() in ("docx", "xlsx", "pptx"):
            steps.append({"title": "Baca XML Office secara manual", "why": "Flag ditemukan pada salah satu anggota ZIP Office.", "command": f"mkdir -p office_unpacked\nunzip -q -o {quoted} -d office_unpacked\ngrep -R -a -n -F -- '{flag}' office_unpacked", "tools": "unzip, grep", "success": "File XML dan baris flag tampil"})
        elif kind_hint == "xml" or "xml" in low_source:
            command = (f"xmllint --format {quoted} > formatted.xml\n"
                       "python3 - <<'PY'\nfrom pathlib import Path\nimport base64, binascii, re, xml.etree.ElementTree as ET\n"
                       f"needle = {flag.encode()!r}\nraw = Path({source_name!r}).read_bytes()\n"
                       "def check(label, value):\n"
                       "    if value is None: return\n"
                       "    data = value if isinstance(value, bytes) else str(value).encode()\n"
                       "    if needle in data: print(f'[+] {label}: {needle.decode()}')\n"
                       "    compact = re.sub(rb'\\s+', b'', data)\n"
                       "    if len(compact) >= 8 and len(compact) % 2 == 0 and re.fullmatch(rb'[0-9A-Fa-f]+', compact):\n"
                       "        try:\n"
                       "            decoded = binascii.unhexlify(compact)\n"
                       "            if needle in decoded: print(f'[+] {label} -> hex: {needle.decode()}')\n"
                       "        except Exception: pass\n"
                       "    if len(compact) >= 12 and re.fullmatch(rb'[A-Za-z0-9+/]+={0,2}', compact):\n"
                       "        try:\n"
                       "            decoded = base64.b64decode(compact + b'=' * (-len(compact) % 4))\n"
                       "            if needle in decoded: print(f'[+] {label} -> base64: {needle.decode()}')\n"
                       "        except Exception: pass\n"
                       "for i, match in enumerate(re.finditer(rb'<!--(.*?)-->', raw, re.S), 1): check(f'comment #{i}', match.group(1))\n"
                       "for i, match in enumerate(re.finditer(rb'<!\\[CDATA\\[(.*?)\\]\\]>', raw, re.S), 1): check(f'CDATA #{i}', match.group(1))\n"
                       "try:\n"
                       "    root = ET.fromstring(raw)\n"
                       "    for elem in root.iter():\n"
                       "        check(f'element <{elem.tag}> text', elem.text)\n"
                       "        for key, value in elem.attrib.items(): check(f'element <{elem.tag}> @{key}', value)\n"
                       "except ET.ParseError as exc: print(f'[!] XML parser: {exc}')\nPY")
            steps.append({"title": "Periksa elemen, atribut, komentar, CDATA, hex, dan Base64 XML", "why": "Provenance menunjukkan flag berasal dari XML. Script ini mengulang pemeriksaan pada sumber yang sama tanpa CTFScout.", "command": command, "tools": "xmllint, Python standard library", "success": "Label sumber dan flag tampil"})
        elif "log:" in low_source or str(res.get("summary", {}).get("Tipe", "")).lower() == "log":
            if "base64" in low_source or "base64" in low_transform:
                command = (f"python3 - <<'PY'\nimport base64, re\nneedle = {flag.encode()!r}\n"
                           f"for line in open({source_name!r}, errors='replace'):\n"
                           "    for token in re.findall(r'[A-Za-z0-9+/]{16,}={0,2}', line):\n"
                           "        try:\n"
                           "            data = base64.b64decode(token + '=' * (-len(token) % 4))\n"
                           "            if needle in data: print(data.decode(errors='replace'))\n"
                           "        except Exception: pass\nPY")
                steps.append({"title": "Decode field Base64 pada log", "why": "Provenance mencatat flag setelah field User-Agent/Referer didekode Base64.", "command": command, "tools": "Python standard library", "success": "Baris hasil decode yang memuat flag tampil"})
            else:
                steps.append({"title": "Cari baris sumber pada log", "why": "Flag berasal dari baris log yang tercatat di provenance.", "command": f"grep -a -n -F -- '{flag}' {quoted}", "tools": "grep", "success": "Baris log yang memuat flag tampil"})
        elif "carved" in low_source:
            offset_match = re.search(r"offset\s+(\d+)", ev_source, re.I); offset = offset_match.group(1) if offset_match else "OFFSET"
            steps.append({"title": "Carve artefak dari offset sumber", "why": "Flag ditemukan pada artefak yang dimulai di offset tercatat.", "command": f"dd if={quoted} bs=1 skip={offset} of=carved.bin\ngrep -a -n -F -- '{flag}' carved.bin", "tools": "dd, grep", "success": "Artefak dan flag tampil"})
        elif re.search(r"(?i)xor\s+key\s*=\s*0x([0-9a-f]{1,2})", ev_source + " " + all_text):
            key_match = re.search(r"(?i)xor\s+key\s*=\s*0x([0-9a-f]{1,2})", ev_source + " " + all_text)
            key = int(key_match.group(1), 16)
            steps.append({"title": f"XOR byte dengan key 0x{key:02x}", "why": "Provenance mencatat key XOR yang menghasilkan flag.",
                          "command": f"python3 -c \"from pathlib import Path; d=Path({source_name!r}).read_bytes(); Path('plain.bin').write_bytes(bytes(b ^ {key} for b in d))\n\"\ncat plain.bin",
                          "tools": "Python standard library", "success": "plain.bin menampilkan flag"})
        elif re.search(r"(?i)caesar\s+shift\s*=\s*(\d+)", ev_source + " " + all_text):
            shift = int(re.search(r"(?i)caesar\s+shift\s*=\s*(\d+)", ev_source + " " + all_text).group(1))
            command = (f"python3 -c \"from pathlib import Path; s=Path({source_name!r}).read_text(errors='replace'); "
                       f"o=''.join(chr((ord(c)-65-{shift})%26+65) if 'A'<=c<='Z' else chr((ord(c)-97-{shift})%26+97) if 'a'<=c<='z' else c for c in s); print(o)\"")
            steps.append({"title": f"Caesar dengan shift {shift}", "why": "Provenance mencatat jumlah shift yang menghasilkan flag.", "command": command, "tools": "Python standard library", "success": "Plaintext flag tercetak"})
        elif re.search(r"(?i)vigenere\s+key\s*=\s*([A-Za-z]+)", ev_source + " " + all_text):
            key = re.search(r"(?i)vigenere\s+key\s*=\s*([A-Za-z]+)", ev_source + " " + all_text).group(1).upper()
            command = (f"python3 -c \"from pathlib import Path; s=Path({source!r}).read_text(errors='replace'); k={key!r}; i=0; o=[]\n"
                       "for c in s:\n"
                       "    if c.isalpha():\n"
                       "        b=65 if c.isupper() else 97; o.append(chr((ord(c)-b-(ord(k[i%len(k)])-65))%26+b)); i+=1\n"
                       "    else: o.append(c)\n"
                       "print(''.join(o))\"")
            steps.append({"title": f"Vigenere dengan key {key}", "why": "Provenance mencatat key Vigenere yang menghasilkan flag.", "command": command, "tools": "Python standard library", "success": "Plaintext flag tercetak"})
        elif "base64" in low_source or "base64" in low_transform:
            steps.append({"title": "Decode Base64 dari sumber", "why": "Provenance mencatat transformasi Base64.",
                          "command": f"grep -Eo '[A-Za-z0-9+/]{{12,}}={{0,2}}' {quoted} | head -n 1 | base64 -d > decoded.bin\ncat decoded.bin", "tools": "grep, base64", "success": "decoded.bin menampilkan flag"})
        elif "hex" in low_source or "hex" in low_transform:
            steps.append({"title": "Decode hex dari sumber", "why": "Provenance mencatat transformasi hex.",
                          "command": f"tr -cd '0-9A-Fa-f' < {quoted} | xxd -r -p > decoded.bin\ncat decoded.bin", "tools": "tr, xxd", "success": "decoded.bin menampilkan flag"})
        elif kind_hint in ("png", "bmp") and ("lsb" in low_source or "zsteg" in low_source or "bit" in low_source):
            steps.append({"title": "Ekstrak LSB dari gambar", "why": "Provenance mencatat flag pada bit-plane LSB gambar.",
                          "command": f"zsteg -a {quoted} | tee zsteg.txt\ngrep -i -F -- '{flag}' zsteg.txt", "tools": "zsteg", "success": "Baris zsteg yang memuat flag tampil"})
        elif kind_hint in ("jpg", "bmp", "wav") and ("steghide" in low_source or "steg" in low_source):
            steps.append({"title": "Ekstrak payload steghide", "why": "Provenance mencatat payload steghide dari file ini.",
                          "command": f"steghide extract -sf {quoted} -p '' -f -xf extracted.bin\nstrings -a extracted.bin | grep -F -- '{flag}'", "tools": "steghide, strings", "success": "Payload dan flag tampil"})
        elif kind_hint in ("elf", "exe", "class") and ("string" in low_source or "raw" in low_source or "detector" in low_transform):
            steps.append({"title": "Cari flag pada string binary", "why": "Provenance menunjukkan flag berada sebagai string pada binary.",
                          "command": f"strings -a -n 4 {quoted} | grep -F -- '{flag}'", "tools": "strings, grep", "success": "Baris string flag tampil"})
        elif ext_hint in OFFICE_EXT or kind_hint == "zip":
            steps.append({"title": "Ekstrak arsip dan cari flag", "why": "Provenance menunjukkan flag berada pada anggota ZIP/Office.",
                          "command": f"mkdir -p manual_unpack\nunzip -q -o {quoted} -d manual_unpack\ngrep -R -a -n -F -- '{flag}' manual_unpack", "tools": "unzip, grep", "success": "Nama anggota dan baris flag tampil"})
        else:
            steps.append({"title": "Verifikasi flag pada sumber bukti", "why": f"Provenance mencatat sumber `{ev_source or 'file input'}` dengan transformasi `{ev_transform}`.", "command": f"grep -a -n -F -- '{flag}' {quoted}\nstrings -a -n 4 {quoted} | grep -F -- '{flag}'", "tools": "grep, strings", "success": "Flag tampil pada sumber yang tercatat"})
    if not steps:
        steps.append({"title": "Inspeksi file secara manual", "why": "Mulai dari signature dan string yang terlihat.",
                      "command": f"file {quoted}\nxxd -g 1 -l 128 {quoted}\nstrings -a -n 4 {quoted}", "tools": "file, xxd, strings", "success": "Signature atau plaintext mencurigakan ditemukan"})
    return steps


def writeup_from_result(res, path, outdir):
    """Write a reproducible learning note once a flag has evidence."""
    if not res.get("flags") and not (res.get("crypto") or {}).get("candidates"):
        return None
    lines = ["# CTFScout writeup otomatis", "", "Catatan ini dibuat dari bukti parser internal dan kandidat cipher yang dapat ditelusuri.",
             "Langkah yang benar-benar dijalankan dipisahkan dari langkah lanjutan yang direkomendasikan.", "",
             "## 1. Input dan ringkasan", "", f"- File: `{path}`"]
    for key, value in res.get("summary", {}).items():
        if key == "File":
            continue
        lines.append(f"- {key}: `{value}`")
    lines += ["", "## 2. Flag yang ditemukan", "", "| Flag | Sumber bukti | Confidence |", "|---|---|---|"]
    for flag, (source, confidence) in res["flags"].items():
        lines.append(f"| `{flag}` | {source} | {confidence} |")
    crypto = res.get("crypto") or {}
    if crypto.get("candidates"):
        lines += ["", "## 3. Tebakan cipher dan key", "",
                  "Kandidat di bawah diurutkan berdasarkan skor keterbacaan. Key adalah tebakan statistik dan perlu diverifikasi pada teks soal.",
                  "", "| Cipher | Tebakan key | Skor | Preview |", "|---|---|---:|---|"]
        for item in crypto.get("candidates", [])[:20]:
            preview = str(item.get("preview", "")).replace("|", "\\|").replace("\n", " ")
            lines.append(f"| {item.get('cipher', '-')} | `{item.get('key', '-')}` | {item.get('score', '-')} | `{preview[:220]}` |")
        lines += ["", "Key di atas disimpan bersama writeup agar dapat diuji ulang dengan perintah manual pada langkah berikutnya."]
        if crypto.get("artifact"):
            lines.append(f"Plaintext kandidat lengkap tersimpan di `{os.path.basename(crypto['artifact'])}`.")
    if crypto.get("flag_format"):
        lines += [f"Format flag dari soal: `{crypto['flag_format']}`. Placeholder `PESAN_ASLI` diisi dari hasil decode."]
    lines += ["", "## 3.5 Rantai penyelesaian yang dapat diulang", ""]
    evidence = res.get("evidence", [])
    if evidence:
        for i, item in enumerate(evidence, 1):
            lines += [f"### Bukti {i} - `{item.get('flag', '-')}`", "",
                      f"- Sumber: `{item.get('source', '-')}`",
                      f"- Transformasi: `{item.get('transform', 'raw')}`",
                      f"- Query/operasi yang dijalankan: `{item.get('query', '-')}`"]
            fragments = item.get("fragments") or []
            if fragments:
                lines += ["- Fragmen/row yang dipakai:"]
                for frag in fragments[:200]: lines.append(f"  - `{json.dumps(frag, ensure_ascii=False)}`")
            lines += [f"- Hasil: `{item.get('flag', '-')}`", ""]
    else:
        lines.append("Tidak ada record provenance terstruktur dari parser ini.")
    lines += ["### Temuan pendukung", ""]
    for i, finding in enumerate(res.get("findings", []), 1):
        title = getattr(finding, "title", str(finding)); detail = getattr(finding, "detail", "")
        low = (title + " " + detail).lower()
        if any(word in low for word in ("flag", "fragmen", "sqlite", "trigger", "view", "hidden", "tersembunyi", "encrypted", "cipher", "xor", "decode", "brainfuck", "carve")):
            lines += [f"- **{title}** - {detail or '(tanpa detail)'}"]
    lines += ["## 4. Langkah yang dijalankan tool", ""]
    executed = res.get("tool_outputs", {})
    if executed:
        for name, output in executed.items():
            lines += [f"### `{name}`", "", "```text", output[:6000], "```", ""]
    else:
        lines.append("Tidak ada tool eksternal yang dijalankan. Bukti berasal dari parser/interpreter internal atau mode `--no-run`.")
    sqlite_meta = res.get("sqlite") or {}
    if sqlite_meta.get("queries"):
        lines += ["", "## Query SQLite yang dijalankan", ""]
        for i, q in enumerate(sqlite_meta["queries"], 1):
            lines.append(f"{i}. `{q.get('sql')}` — {q.get('purpose', '')} (row: {q.get('row_count', '-')})")
    network_meta = res.get("network") or {}
    if network_meta:
        lines += ["", "## Analisis jaringan yang dijalankan", "",
                  f"- Format: `{network_meta.get('format', '-')}`",
                  f"- Packet: `{network_meta.get('packets', '-')}`",
                  f"- Linktype: `{network_meta.get('linktype', '-')}`",
                  f"- Protokol: `{network_meta.get('protocols', {})}`"]
        for operation in network_meta.get("operations", []): lines.append(f"- Operasi internal: `{operation}`")
        for stream in network_meta.get("streams", [])[:100]:
            lines.append(f"- Stream: `{stream.get('label')}` — {stream.get('bytes')} byte, artefak `{stream.get('artifact')}`")
    nested_meta = res.get("nested") or {}
    if nested_meta.get("layers"):
        lines += ["", "## Analisis lapisan bersarang", "",
                  f"- Layer ditemukan: `{len(nested_meta.get('layers', []))}`",
                  f"- Total artefak ditulis: `{nested_meta.get('total_written', 0):,} byte`",
                  f"- Batas kedalaman: `{nested_meta.get('max_depth')}`"]
        if nested_meta.get("stopped"): lines.append(f"- Batas berhenti: `{nested_meta['stopped']}`")
        for layer in nested_meta.get("layers", [])[:300]:
            lines.append(f"- Level {layer.get('depth')}: `{layer.get('kind')}` {layer.get('input_size')} -> {layer.get('output_size')} byte, artefak `{layer.get('artifact')}`")
    lines += ["", "## 5. Reproduksi manual tanpa CTFScout", "",
              "Semua perintah di bagian ini dapat diketik langsung pada terminal. Tidak ada perintah yang memanggil `ctfscout.py`.", ""]
    manual_steps = manual_reproduction_steps(res, path)
    for i, step in enumerate(manual_steps, 1):
        lines += [f"{i}. **{step['title']}**", f"   - Alasan: {step['why']}",
                  f"   - Tool: {step['tools']}", "", "   ```bash", "   " + step["command"].replace("\n", "\n   "), "   ```",
                  f"   - Indikator berhasil: {step['success']}", ""]
    lines += ["## 6. Artefak output", ""]
    try:
        artifacts = []
        for root, _, files in os.walk(outdir):
            for filename in files:
                full = os.path.join(root, filename)
                if os.path.abspath(full) == os.path.abspath(os.path.join(outdir, "writeup.md")): continue
                artifacts.append(os.path.relpath(full, outdir))
        lines += [f"- `{item}`" for item in sorted(artifacts)] or ["- Tidak ada artefak tambahan."]
    except OSError:
        lines.append("- Folder output tidak dapat dibaca.")
    lines += ["", "## 7. Validasi dan batasan", "",
              "Flag dianggap valid hanya jika muncul pada evidence yang tercatat, termasuk query/operasi dan fragmen atau offset sumbernya. Temuan ber-confidence rendah tetap perlu diverifikasi manual.",
              "File input tidak dieksekusi. Bagian reproduksi manual adalah instruksi yang dapat dijalankan terpisah dari CTFScout. Perintah pada bagian tool audit hanya menunjukkan tindakan yang benar-benar tercatat saat analisis.", ""]
    dest = os.path.join(outdir, "writeup.md")
    with open(dest, "w", encoding="utf-8") as fh: fh.write("\n".join(lines))
    return dest


def render(res, use_color=True):
    c = (lambda s, col: f"{col}{s}{END}") if use_color else (lambda s, col: s)
    L = ["=" * 64, "1. RINGKASAN", "=" * 64]
    for k, v in res["summary"].items(): L.append(f"  {k:<12}: {v}")
    L += ["", "2. KANDIDAT FLAG"]
    if res["flags"]:
        for f, (how, conf) in res["flags"].items():
            L.append(c(f"  [{conf}] {f}", GREEN) + c(f"   <- {how}", DIM))
    else: L.append("  belum ada flag langsung")
    crypto_candidates = (res.get("crypto") or {}).get("candidates") or []
    if crypto_candidates:
        L += ["", "KANDIDAT CIPHER / KEY (skor tertinggi)"]
        for item in crypto_candidates[:12]:
            preview = str(item.get("preview", "")).replace("\n", " ")[:120]
            L.append(f"  {item.get('cipher', '-'):16} key={item.get('key', '-')} skor={item.get('score', '-')} | {preview}")
        if (res.get("crypto") or {}).get("artifact"):
            L.append(f"  Plaintext lengkap: {(res.get('crypto') or {}).get('artifact')}")
    if (res.get("crypto") or {}).get("flag_format"):
        L.append(f"  Format flag: {(res.get('crypto') or {}).get('flag_format')}")
    L += ["", "3. TEMUAN PENTING"]
    col = {"PENTING": RED, "MENARIK": YEL, "INFO": DIM}
    for f in res["findings"]:
        L.append(c(f"  [{f.level}] {f.title}", col[f.level]))
        if f.detail: L += ["      " + d for d in f.detail.splitlines()]
    if not res["findings"]: L.append("  tidak ada anomali jelas")
    L += ["", "4. PERKIRAAN KATEGORI"]
    for cat, pct in res["cats"]: L.append(f"  {cat:<10} {pct}%")
    L += ["", "5. ALUR LANGKAH MANUAL (urut, SPESIFIK untuk file ini)"]
    for i, (jd, why, cmd, tools, ok) in enumerate(res["steps"], 1):
        mark = ""
        if tools and tools[0] not in ("-", "ctfscout-internal"):
            installed = [t for t in tools if any(td.name == t and have(td.check) for td in TOOLS_DB)]
            mark = c(f" [{installed[0]} terpasang]", GREEN) if installed else c(f" [{tools[0]} BELUM terpasang]", RED)
        elif tools and tools[0] == "ctfscout-internal":
            mark = c(" [sudah dijalankan otomatis]", GREEN)
        L += [f"  {i}. {jd}{mark}", f"     Kenapa : {why}"]
        if cmd and cmd != "-": L.append(f"     Perintah: {cmd}")
        if ok and ok != "-": L.append(f"     Berhasil jika: {ok}")
    L += ["", "6. TOOL RELEVAN UNTUK KATEGORI INI"]
    top_cats = [c for c, _ in res["cats"][:2]] or ["umum"]
    relevant = find_tools(categories=top_cats + ["umum"], filetype=res["summary"].get("Tipe"))
    seen = set()
    for t in relevant:
        if t.name in seen: continue
        seen.add(t.name)
        status = c("OK ", GREEN) if (t.check != "-" and have(t.check)) else c("-- ", RED)
        extra = "" if (t.check != "-" and have(t.check)) else f" | instal: {t.install}"
        L.append(f"  {status}{t.name:<26} {t.when}{extra}")
    L.append("  (tool lengkap lain: --list-tools --category <nama>)")
    L += ["", "7. JIKA BUNTU",
          "  - Baca ulang deskripsi/judul soal, cari kata kunci tersembunyi",
          "  - Coba nama file/judul soal sebagai password",
          "  - Cek ulang header byte (xxd), mungkin sengaja dirusak",
          "  - Cari write-up soal serupa di ctftime.org atau GitHub"]
    return "\n".join(L)


def render_target(host, port, info, svc, steps, banner_txt, use_color=True):
    L = ["=" * 64, f"TARGET: {host}:{port}", "=" * 64,
         f"  Status koneksi : {'gagal - ' + info['error'] if info['error'] else 'berhasil'}",
         f"  Jenis service  : {svc}", "  Banner (300 byte pertama):", "    " + (banner_txt or "(kosong)")]
    L += ["", "ALUR LANGKAH MANUAL UNTUK TARGET INI"]
    for i, (jd, why, cmd, tools, ok) in enumerate(steps, 1):
        L += [f"  {i}. {jd}", f"     Kenapa : {why}"]
        if cmd and cmd != "-": L.append(f"     Perintah: {cmd}")
        if ok and ok != "-": L.append(f"     Berhasil jika: {ok}")
    L += ["", "TOOL RELEVAN"]
    cat = "pwn" if svc == "pwn_menu" else ("forensik" if svc == "ftp" else "umum")
    for t in find_tools(categories=[cat, "pwn"]):
        status = "OK " if (t.check != "-" and have(t.check)) else "-- "
        L.append(f"  {status}{t.name:<26} {t.when}")
    return "\n".join(L)


def a_no_repair(a):
    return getattr(a, "no_repair", False)


VALID_MODES = {"auto", "triage", "crypto", "stego", "forensik", "reverse", "pwn", "misc",
               "crypto.caesar", "crypto.atbash", "crypto.vigenere", "crypto.affine",
               "crypto.substitution", "crypto.xor", "crypto.encoding", "crypto.rsa", "crypto.hash",
               "stego.png", "stego.jpg", "stego.bmp", "stego.wav", "stego.lsb", "stego.qr",
               "forensik.zip", "forensik.pdf", "forensik.pcap", "forensik.log", "forensik.sqlite",
               "forensik.memory", "forensik.disk", "reverse.elf", "reverse.pe", "reverse.pyc",
               "reverse.java", "reverse.apk", "pwn.checksec", "pwn.rop", "pwn.fmtstr", "pwn.heap",
               "misc.unicode", "misc.esolang", "misc.whitespace", "misc.osint"}
SUBCATEGORY_ALIASES = {
    "caesar": "crypto.caesar", "atbash": "crypto.atbash", "vigenere": "crypto.vigenere",
    "affine": "crypto.affine", "substitution": "crypto.substitution", "substitusi": "crypto.substitution",
    "xor": "crypto.xor", "encoding": "crypto.encoding", "rsa": "crypto.rsa", "hash": "crypto.hash",
    "png": "stego.png", "jpg": "stego.jpg", "bmp": "stego.bmp", "wav": "stego.wav", "lsb": "stego.lsb",
    "qr": "stego.qr", "zip": "forensik.zip", "pdf": "forensik.pdf", "pcap": "forensik.pcap",
    "log": "forensik.log", "sqlite": "forensik.sqlite", "memory": "forensik.memory", "disk": "forensik.disk",
    "elf": "reverse.elf", "pe": "reverse.pe", "pyc": "reverse.pyc", "java": "reverse.java", "apk": "reverse.apk",
    "checksec": "pwn.checksec", "rop": "pwn.rop", "fmtstr": "pwn.fmtstr", "heap": "pwn.heap",
    "unicode": "misc.unicode", "esolang": "misc.esolang", "whitespace": "misc.whitespace", "osint": "misc.osint",
}


def selected_modes(a):
    raw = getattr(a, "mode", None)
    if not raw:
        return ("auto",)
    if isinstance(raw, str):
        raw = [raw]
    modes = []
    for item in raw:
        for part in str(item).replace("+", ",").split(","):
            value = part.strip().lower().replace(":", ".")
            if value in SUBCATEGORY_ALIASES:
                value = SUBCATEGORY_ALIASES[value]
            if value:
                modes.append(value)
    modes = tuple(dict.fromkeys(modes))
    invalid = [mode for mode in modes if mode not in VALID_MODES]
    if invalid:
        raise ValueError(f"mode tidak dikenal: {', '.join(invalid)}")
    return modes or ("auto",)


def mode_categories(modes):
    return {mode.split(".", 1)[0] for mode in modes}


def mode_subcategories(modes, category):
    return {mode.split(".", 1)[1] for mode in modes if mode.startswith(category + ".")}


def focus_steps(steps, modes):
    if "auto" in modes:
        return steps
    if "triage" in modes:
        return steps[:1] + [("Pilih mode fokus berdasarkan kategori",
                             "Mode triage hanya mengidentifikasi tipe, ekstensi, entropi, dan kategori awal supaya modul lain tidak menambah noise.",
                             "gunakan --mode crypto,stego atau --mode forensik sesuai PERKIRAAN KATEGORI",
                             ["ctfscout-internal"], "Kategori fokus dipilih sebelum analisis lanjutan")]
    keywords = {
        "crypto": ("cipher", "decode", "key", "hex", "flag", "tipe file", "buntu", "instruksi eksplisit"),
        "stego": ("png", "jpg", "lsb", "spektrogram", "steg", "barcode", "gambar", "tipe file", "buntu"),
        "forensik": ("arsip", "zip", "pdf", "pcap", "log", "sqlite", "ekstrak", "tipe file", "buntu"),
        "reverse": ("biner", "string", "decompile", "proteksi", "fungsi", "tipe file", "buntu"),
        "pwn": ("proteksi", "binary", "pwntools", "gadget", "target", "tipe file", "buntu"),
        "misc": ("decode", "teks", "unicode", "akrostik", "tipe file", "buntu"),
    }
    selected = mode_categories(modes)
    keywords = tuple(word for mode, words in keywords.items() if mode in selected for word in words)
    chosen = [step for step in steps if any(word in step[0].lower() for word in keywords)]
    return chosen or steps[:1]


def make_flag_re(a):
    """Regex flag dari argumen CLI; dipakai analyze() dan mode gabungan (scan banner).
    Logika/pola regex SAMA PERSIS seperti sebelumnya di dalam analyze(), hanya dipindah
    ke fungsi sendiri supaya bisa dipakai ulang tanpa duplikasi kode."""
    return (re.compile(rb"(?i)" + re.escape(a.flag.encode()) + rb"\{[^}\n]{1,200}\}") if a.flag
            else re.compile(rb"(?i)(?:flag|ctf|picoctf|redlimit|htb|thm)\{[^}\n]{3,200}\}"))


def analyze(path, a):
    data = open(path, "rb").read()
    modes = selected_modes(a)
    categories = mode_categories(modes)
    crypto_submodes = mode_subcategories(modes, "crypto")
    stego_submodes = mode_subcategories(modes, "stego")
    forensic_submodes = mode_subcategories(modes, "forensik")
    auto_mode = "auto" in modes
    triage_mode = "triage" in modes and not auto_mode
    crypto_mode = auto_mode or "crypto" in categories
    stego_mode = auto_mode or "stego" in categories
    forensic_mode = auto_mode or "forensik" in categories
    mode_label = "+".join(modes)
    flag_re = make_flag_re(a)
    outdir = a.out or ("ctfscout_" + os.path.basename(path))
    os.makedirs(outdir, exist_ok=True)
    kind, ext, ent, findings = identify(data, path)
    if kind is None and looks_like_log(data, ext):
        kind = "log"  # klasifikasi tambahan, TIDAK mengubah identify() itu sendiri
    rep, rep_findings = (None, []) if a_no_repair(a) or not (auto_mode or stego_mode or forensic_mode) else apply_repair(data, path, ext, outdir)
    if rep and kind in (None, "log"): kind = rep["kind"]  # magic rusak, tapi strukturnya gambar
    tf, extra, tcmd, tsub = trailing(data, kind, path)
    ef, embed_hits = embedded(data, kind)
    # untuk log, interesting_strings() nyaris selalu "kena" di tiap baris karena kata "http"
    # muncul di "HTTP/1.1" - noise murni, jadi dilewati dan diganti analyze_log_light() yang jauh lebih presisi.
    findings += tf + ef + (rep_findings if rep else check_corruption(data, kind, ext, path)) + (interesting_strings(data) if kind != "log" else [])
    flags = {} if triage_mode else find_flags(data, flag_re, a.depth, a.deep)
    evidence = []
    formatted_flags, formatted_findings, flag_format = (find_formatted_flags(data, a.depth, a.deep, a.hint, crypto_submodes or None)
                                                         if crypto_mode and not triage_mode else ({}, [], None))
    findings += formatted_findings
    if flag_format:
        flags.pop(f"{flag_format}{{PESAN_ASLI}}", None)
    flags.update({k: v for k, v in formatted_flags.items() if k not in flags})
    sqlite_meta = {}
    xml_meta = {}
    network_meta = {}
    nested_meta = {}
    hex_findings, hex_flags = (hex_xor_analysis(data, flag_re, path)
                               if not crypto_submodes or "xor" in crypto_submodes else ([], {}))
    findings += hex_findings
    flags.update({k: v for k, v in hex_flags.items() if k not in flags})
    if crypto_mode and not triage_mode and not formatted_flags:
        crypto_findings, crypto_flags, crypto_candidates = classical_cryptanalysis(
            data, flag_re, path, a.deep, a.hint, crypto_submodes or None)
        findings += crypto_findings
        flags.update({k: v for k, v in crypto_flags.items() if k not in flags})
        sec_findings, sec_flags = exploit_discovered_secrets(data, path, flag_re)
        findings += sec_findings
        for f, v in sec_flags.items(): flags.setdefault(f, v)
    else:
        crypto_candidates = []
    if extra:
        for f, v in find_flags(extra, flag_re, a.depth, a.deep).items():
            flags.setdefault(f, ("trailing: " + v[0], v[1]))
    # Disk images and large corrupt containers often hide several files after
    # the first valid structure. Carve and scan those candidates internally so
    # the report advances beyond a list of offsets.
    if (auto_mode or stego_mode or forensic_mode) and len(data) >= 1_000_000 and (extra or embed_hits or kind in ("png", "riff", "raw")):
        cf, cfindings = deep_carve(data, path, outdir, flag_re)
        flags.update({k: v for k, v in cf.items() if k not in flags})
        findings += cfindings

    if (auto_mode or crypto_mode or forensic_mode) and (not forensic_submodes or "zip" in forensic_submodes) and (kind in ("bz2", "gz", "xz", "zip", "7z", "rar") or _nested_kind(data) or any(sig in data[:5_000_000] for sig in (b"BZh", b"\x1f\x8b", b"\xfd7zXZ", b"PK\x03\x04"))):
        nf, nflags, nevidence, nested_meta = analyze_nested_layers(
            data, path, outdir, flag_re, max_depth=getattr(a, "max_nested_depth", 256))
        findings += nf; flags.update({k: v for k, v in nflags.items() if k not in flags}); evidence += nevidence

    # kalau berhasil direpair, analisis gambar lanjutan memakai file hasil repair
    img_path = rep["path"] if rep and rep["path"] else path
    if img_path != path:
        with open(img_path, "rb") as fh: fixed = fh.read()
        for f, v in find_flags(fixed, flag_re, a.depth, a.deep).items():
            flags.setdefault(f, ("file repair: " + v[0], v[1]))
    if kind == "png" and stego_mode and (not stego_submodes or "png" in stego_submodes or "lsb" in stego_submodes):
        lsb_hits, lsb_note = manual_lsb_scan(img_path, flag_re)
        for how, fl in lsb_hits: flags.setdefault(fl, (how, "Sedang"))
        if lsb_note: findings.append(Finding("INFO", "Parser LSB manual tidak jalan", lsb_note))
    if kind in ("pcap", "pcapng") and forensic_mode and (not forensic_submodes or "pcap" in forensic_submodes):
        pf, pflags, pnote = analyze_pcap_light(data, flag_re)
        findings += pf; flags.update({k: v for k, v in pflags.items() if k not in flags})
        if pnote: findings.append(Finding("INFO", "Parser pcap ringan", pnote))
        nf, nflags, nevidence, network_meta = analyze_pcap_deep(data, flag_re, outdir)
        findings += nf; flags.update({k: v for k, v in nflags.items() if k not in flags}); evidence += nevidence
    if kind == "log" and forensic_mode and (not forensic_submodes or "log" in forensic_submodes):
        lf, lflags, lnote = analyze_log_light(data, flag_re)
        findings += lf; flags.update({k: v for k, v in lflags.items() if k not in flags})
        if lnote: findings.append(Finding("INFO", "Parser log ringan", lnote))
    if kind == "pdf" and forensic_mode and (not forensic_submodes or "pdf" in forensic_submodes):
        pf, pflags = analyze_pdf_light(data, flag_re)
        findings += pf; flags.update({k: v for k, v in pflags.items() if k not in flags})
    if ext in OFFICE_EXT and forensic_mode and (not forensic_submodes or "zip" in forensic_submodes):
        of, oflags = analyze_office_light(path, flag_re)
        findings += of; flags.update({k: v for k, v in oflags.items() if k not in flags})
    if kind == "xml" and forensic_mode and (not forensic_submodes or "zip" in forensic_submodes):
        xf, xflags, xevidence, xml_meta = analyze_xml_light(data, flag_re)
        findings += xf; flags.update({k: v for k, v in xflags.items() if k not in flags}); evidence += xevidence
    if kind == "sqlite" and forensic_mode and (not forensic_submodes or "sqlite" in forensic_submodes):
        sf, sflags, sevidence, sqlite_meta = analyze_sqlite_light(path, data, flag_re, outdir, _sqlite_key_specs(a))
        findings += sf; flags.update({k: v for k, v in sflags.items() if k not in flags}); evidence += sevidence

    done = {}
    if not a.no_run and auto_mode:
        done, f2 = run_tools(kind, ext, img_path, outdir, flag_re, a.depth)
        flags.update({k: v for k, v in f2.items() if k not in flags})
        rf, rextra = recursive_scan(outdir, flag_re)
        flags.update({k: v for k, v in rf.items() if k not in flags})
        findings += rextra

    # Placeholder pada baris Format bukan flag aktual. Hapus jika terdeteksi,
    # termasuk temuan cipher mentah yang hanya membaca deskripsi soal.
    if flag_format:
        template_flag = f"{flag_format}{{PESAN_ASLI}}"
        flags.pop(template_flag, None)
        expected_prefix = flag_format.lower() + "{"
        flags = {key: value for key, value in flags.items()
                 if key.lower().startswith(expected_prefix)}
        findings = [item for item in findings
                    if not (template_flag in getattr(item, "detail", "")
                            and "Format flag" not in getattr(item, "title", ""))]

    summary = {"File": path, "Mode Analisis": mode_label, "Tipe": kind or "tidak dikenal", "Ekstensi": ext or "-",
               "Ukuran": f"{len(data)} byte", "MD5": hashlib.md5(data).hexdigest(),
               "SHA256": hashlib.sha256(data).hexdigest()[:32] + "...", "Entropi": f"{ent:.2f}"}
    if rep:
        summary["Integritas"] = {"valid": "OK (tidak corrupt)", "diperbaiki": "CORRUPT -> sudah diperbaiki",
                                 "sebagian": "CORRUPT -> diperbaiki sebagian", "gagal": "CORRUPT -> gagal diperbaiki"}[rep["status"]]
        if rep["path"]: summary["File repair"] = rep["path"]
    cats = guess_category(kind, a.hint, data, findings)
    if triage_mode:
        findings.append(Finding("INFO", "Mode triage aktif",
                                "Analisis lanjutan sengaja dilewati. Pilih --mode " + ",".join(cat for cat, _ in cats[:2]) + " untuk melanjutkan secara terarah."))
    steps = focus_steps(build_steps(kind, ext, path, data, findings, tcmd, tsub, embed_hits, ent, rep), modes)
    if crypto_candidates and not directed_crypto_decode(data):
        steps.append(("Uji cipher klasik dan kandidat key yang terdeteksi",
                      "Teks memiliki kandidat plaintext dengan skor statistik tinggi. CTFScout sudah mencoba Caesar, Atbash, Vigenère, Affine, substitution, dan XOR satu-byte lalu mencatat key terbaik.",
                      f"python3 -c \"print(open('{path}','rb').read())\"  # bandingkan dengan tabel kandidat key di laporan",
                      ["ctfscout-internal", "CyberChef", "xortool"],
                      "Preview menjadi kalimat bermakna atau flag terverifikasi"))
    crypto_report = {"candidates": crypto_candidates, "modes": list(modes)}
    if flag_format:
        crypto_report["flag_format"] = f"{flag_format}{{PESAN_ASLI}}"
    if crypto_candidates:
        plaintext_path = os.path.join(outdir, "plaintext_candidates.txt")
        try:
            with open(plaintext_path, "w", encoding="utf-8", errors="replace") as fh:
                for index, candidate in enumerate(crypto_candidates, 1):
                    fh.write(f"=== Kandidat {index}: {candidate.get('cipher')} | key={candidate.get('key')} | skor={candidate.get('score')} ===\n")
                    fh.write(candidate.get("plaintext", candidate.get("preview", "")))
                    fh.write("\n\n")
            crypto_report["artifact"] = plaintext_path
        except OSError as exc:
            findings.append(Finding("INFO", "Artefak plaintext kandidat gagal ditulis", str(exc)))
    # Every reported flag must have a provenance record. Specialized parsers
    # add exact queries/fragments. Generic detectors still get an explicit
    # source record so the writeup never lists a flag without its route.
    for flag, (source, confidence) in flags.items():
        if not any(e.get("flag") == flag for e in evidence):
            evidence.append({"flag": flag, "source": source, "transform": "detector output", "query": "internal detector; lihat sumber di atas", "fragments": [], "executed": True})
    # Satu route flag cukup untuk writeup. Parser boleh menemukan route
    # alternatif, tetapi duplikasi dengan source yang sama hanya membuat
    # urutan belajar terlihat seolah-olah dijalankan dua kali.
    unique_evidence, seen_evidence = [], set()
    for item in evidence:
        key = (item.get("flag"), item.get("source"))
        if key in seen_evidence: continue
        seen_evidence.add(key); unique_evidence.append(item)
    evidence = unique_evidence
    # "tool_outputs" ditambahkan sekadar supaya bisa dipakai ulang oleh mode gabungan
    # (korelasi file<->target, mis. menampilkan hasil checksec yang sudah dijalankan di atas).
    # TIDAK mengubah satu pun logika analisis di atas, hanya mengekspos hasil run_tools().
    res = {"summary": summary, "flags": flags, "evidence": evidence, "crypto": crypto_report, "sqlite": sqlite_meta, "xml": xml_meta,
           "network": network_meta, "nested": nested_meta,
           "findings": findings, "cats": cats, "steps": steps, "tool_outputs": done}
    if a.json: write_json(res, outdir)
    if flags or crypto_candidates:
        writeup_from_result(res, path, outdir)
    return res, outdir


# ================= MODE GABUNGAN (target/url + file) =================
def correlate(target, svc, file_entries):
    """Hubungkan temuan tiap file dengan target remote, kalau relevan. Mengembalikan
    (daftar Finding korelasi, entry file yang dianggap binary service, daftar entry script)."""
    notes = []
    binary_entry = None
    script_entries = []
    for fe in file_entries:
        summ = fe["res"]["summary"]
        kind = None if summ["Tipe"] == "tidak dikenal" else summ["Tipe"]
        ext = None if summ["Ekstensi"] == "-" else summ["Ekstensi"]
        if kind in ("elf", "exe") and binary_entry is None:
            binary_entry = fe
        elif kind is None and ext in ("py", "sh", "pl", "rb"):
            script_entries.append(fe)

    if svc == "pwn_menu" and binary_entry is not None:
        chk = binary_entry["res"].get("tool_outputs", {}).get("checksec")
        detail = f"File {os.path.basename(binary_entry['path'])} adalah ELF/exe dan muncul bersamaan dengan target bertipe pwn_menu."
        if chk:
            detail += "\nchecksec:\n" + chk
        else:
            detail += ("\n(checksec tidak tersedia/tidak terpasang pada analisis file di atas - jalankan manual: "
                        "checksec --file=" + binary_entry["path"] + ")")
        notes.append(Finding("PENTING",
            f"{os.path.basename(binary_entry['path'])} kemungkinan adalah binary service di atas",
            detail))

    if svc == "pwn_menu" and script_entries:
        for se in script_entries:
            path = se["path"]
            try:
                content = open(path, "r", errors="replace").read()
            except Exception:
                content = ""
            if content and len(content) <= 1500:
                body = "Isi script (ditampilkan penuh karena pendek):\n" + content
            elif content:
                body = (f"Script panjang ({len(content)} karakter) - baca manual sebelum exploit. "
                        f"Cuplikan 800 karakter awal:\n" + content[:800])
            else:
                body = "Gagal membaca isi script sebagai teks."
            notes.append(Finding("PENTING",
                f"{os.path.basename(path)} kemungkinan logika enkripsi/skema soal",
                "Baca script ini DULU sebelum mencoba exploit pada binary. " + body))

    return notes, binary_entry, script_entries


def build_combined_steps(target, svc, tsteps, file_entries, binary_entry, script_entries):
    """Gabungkan target_steps() + build_steps() tiap file jadi SATU urutan logis,
    tanpa mengulang analisis: langkah per file dipakai apa adanya dari res["steps"]."""
    merged = []
    pwntools_step = None
    for st in tsteps:
        jd, why, cmd, tools, ok = st
        if tools and "pwntools" in tools:
            pwntools_step = st
            continue
        if binary_entry is not None and jd.startswith("Gunakan file binary"):
            jd = f"Gunakan file binary yang disertakan: {os.path.basename(binary_entry['path'])}"
            why = (f"File {os.path.basename(binary_entry['path'])} terdeteksi ELF/exe bersamaan dengan "
                   f"target pwn_menu -> kemungkinan besar ini binary service di atas (lihat KORELASI).")
        merged.append((jd, why, cmd, tools, ok))

    if binary_entry is not None:
        for st in binary_entry["res"]["steps"]:
            if st[0].startswith("Konfirmasi tipe file"):
                continue  # sudah dibahas lewat korelasi, hindari duplikasi
            merged.append(st)

    for se in script_entries:
        path = se["path"]
        merged.append((
            f"Baca isi script {os.path.basename(path)} sebelum exploit",
            "Script kemungkinan berisi logika enkripsi/skema soal yang harus dipahami dulu agar exploit biner tepat sasaran.",
            f"cat {path}   # atau: less {path}",
            ["ctfscout-internal"],
            "Logika/skema soal dipahami, siap dipakai saat menulis exploit"))

    if pwntools_step is not None:
        jd, why, cmd, tools, ok = pwntools_step
        if binary_entry is not None and target is not None:
            bpath = binary_entry["path"]
            cmd = (f"python3 -c \"from pwn import *; elf=ELF('{bpath}'); "
                   f"r=remote('{target[0]}',{target[1]}); print(r.recvuntil(b':'))\"")
            why += f" Binary soal ini sudah diketahui: {os.path.basename(bpath)}."
            if script_entries:
                why += (" Logika dari script "
                        + ", ".join(os.path.basename(se["path"]) for se in script_entries)
                        + " dipakai untuk menyusun payload/decode respons.")
        merged.append((jd, why, cmd, tools, ok))

    for fe in file_entries:
        if fe is binary_entry or fe in script_entries:
            continue
        merged += fe["res"]["steps"]

    return merged


def build_combined(target, info, svc, tsteps, banner_txt, url_info, file_entries, a):
    """Satukan hasil recon_target() (jika ada) + analyze() tiap file jadi SATU dict
    laporan gabungan (CombinedResult). Tidak mengubah logika analyze()/recon_target()/
    classify_banner(), hanya memakai ulang hasilnya."""
    flag_re = make_flag_re(a)
    correlation, binary_entry, script_entries = correlate(target, svc, file_entries)

    flags = {}
    for fe in file_entries:
        base = os.path.basename(fe["path"])
        for f, (how, conf) in fe["res"]["flags"].items():
            flags.setdefault(f, (f"file {base}: {how}", conf))
    if target is not None and info is not None and info.get("banner"):
        for f, (how, conf) in find_flags(info["banner"], flag_re, a.depth, a.deep).items():
            flags.setdefault(f, (f"banner target {target[0]}:{target[1]}: {how}", conf))

    raw = Counter()
    for fe in file_entries:
        summ = fe["res"]["summary"]
        kind = None if summ["Tipe"] == "tidak dikenal" else summ["Tipe"]
        try:
            fdata = open(fe["path"], "rb").read()
        except Exception:
            fdata = b""
        raw.update(guess_category_raw(kind, a.hint, fdata, fe["res"]["findings"]))
    if target is not None:
        raw.update(target_category_raw(svc))
    if not raw: raw["misc"] = 1
    tot = sum(raw.values())
    cats = [(cc, round(100 * v / tot)) for cc, v in raw.most_common(6) if v > 0]

    steps = build_combined_steps(target, svc, tsteps, file_entries, binary_entry, script_entries)

    top_cats = [cc for cc, _ in cats[:3]] or ["umum"]
    tools, seen_t = [], set()
    for t in find_tools(categories=top_cats + ["umum"]):
        if t.name not in seen_t: seen_t.add(t.name); tools.append(t)
    for fe in file_entries:
        ftype = fe["res"]["summary"].get("Tipe")
        fcats = [cc for cc, _ in fe["res"]["cats"][:2]] or ["umum"]
        for t in find_tools(categories=fcats, filetype=None if ftype == "tidak dikenal" else ftype):
            if t.name not in seen_t: seen_t.add(t.name); tools.append(t)
    if target is not None:
        tcat = "pwn" if svc == "pwn_menu" else ("forensik" if svc == "ftp" else "umum")
        for t in find_tools(categories=[tcat, "pwn"]):
            if t.name not in seen_t: seen_t.add(t.name); tools.append(t)

    target_dict = None
    if target is not None:
        target_dict = {"host": target[0], "port": target[1], "svc": svc, "banner_txt": banner_txt,
                        "error": info.get("error") if info else None}

    return {"target": target_dict, "url": url_info, "files": file_entries, "correlation": correlation,
            "flags": flags, "cats": cats, "steps": steps, "tools": tools}


def render_combined(combined, use_color=True):
    c = (lambda s, col: f"{col}{s}{END}") if use_color else (lambda s, col: s)
    L = ["=" * 64, "RINGKASAN GABUNGAN", "=" * 64]
    t = combined.get("target")
    if t:
        status = f"gagal - {t['error']}" if t.get("error") else "berhasil"
        L.append(f"  [TARGET] {t['host']}:{t['port']}  status={status}  service={t['svc']}")
        L.append(f"           banner: {t['banner_txt'][:80]!r}")
    if combined.get("url"):
        L.append(f"  [URL]    {combined['url']}")
    for fe in combined["files"]:
        s = fe["res"]["summary"]
        L.append(f"  [FILE]   {s['File']}  tipe={s['Tipe']}  ukuran={s['Ukuran']}  entropi={s['Entropi']}")

    L += ["", "KORELASI"]
    if combined["correlation"]:
        for f in combined["correlation"]:
            col = RED if f.level == "PENTING" else YEL
            L.append(c(f"  [{f.level}] {f.title}", col))
            if f.detail: L += ["      " + d for d in f.detail.splitlines()]
    else:
        L.append("  tidak ada korelasi langsung terdeteksi antara file dan target/url")

    L += ["", "KANDIDAT FLAG (GABUNGAN)"]
    if combined["flags"]:
        for f, (how, conf) in combined["flags"].items():
            L.append(c(f"  [{conf}] {f}", GREEN) + c(f"   <- {how}", DIM))
    else:
        L.append("  belum ada flag langsung")

    L += ["", "PERKIRAAN KATEGORI (GABUNGAN)"]
    for cat, pct in combined["cats"]:
        L.append(f"  {cat:<10} {pct}%")

    L += ["", "ALUR LANGKAH MANUAL (SATU urutan terpadu)"]
    for i, (jd, why, cmd, tools, ok) in enumerate(combined["steps"], 1):
        L += [f"  {i}. {jd}", f"     Kenapa : {why}"]
        if cmd and cmd != "-": L.append(f"     Perintah: {cmd}")
        if ok and ok != "-": L.append(f"     Berhasil jika: {ok}")

    L += ["", "TOOL RELEVAN (GABUNGAN, dedup)"]
    for tool in combined["tools"]:
        status = c("OK ", GREEN) if (tool.check != "-" and have(tool.check)) else c("-- ", RED)
        L.append(f"  {status}{tool.name:<26} {tool.when}")

    L += ["", "JIKA BUNTU",
          "  - Baca ulang deskripsi/judul soal, cari kata kunci tersembunyi",
          "  - Coba nama file/judul soal sebagai password",
          "  - Cek ulang header byte (xxd), mungkin sengaja dirusak",
          "  - Cari write-up soal serupa di ctftime.org atau GitHub"]
    return "\n".join(L)


def to_jsonable_combined(combined):
    return {
        "target": combined["target"],
        "url": combined.get("url"),
        "files": [{"path": fe["path"], **to_jsonable(fe["res"])} for fe in combined["files"]],
        "correlation": [{"level": f.level, "title": f.title, "detail": f.detail} for f in combined["correlation"]],
        "flags": [{"flag": f, "source": how, "confidence": conf} for f, (how, conf) in combined["flags"].items()],
        "categories": [{"category": c, "percent": p} for c, p in combined["cats"]],
        "steps": [{"step": jd, "why": why, "command": cmd, "tools": tools, "success": ok}
                   for jd, why, cmd, tools, ok in combined["steps"]],
    }


def write_json_combined(combined, outdir):
    with open(os.path.join(outdir, "laporan_gabungan.json"), "w", encoding="utf-8") as fh:
        json.dump(to_jsonable_combined(combined), fh, ensure_ascii=False, indent=2)


def writeup_combined(combined, outdir):
    if not combined.get("flags"): return None
    lines = ["# CTFScout writeup gabungan", "", "Writeup dibuat karena flag ditemukan pada kombinasi target/file.", "",
             "## Flag", "", "| Flag | Sumber | Confidence |", "|---|---|---|"]
    for flag, (source, confidence) in combined["flags"].items():
        lines.append(f"| `{flag}` | {source} | {confidence} |")
    lines += ["", "## Korelasi", ""]
    for finding in combined.get("correlation", []):
        lines += [f"- **{finding.title}** - {finding.detail}"]
    lines += ["", "## Urutan langkah", ""]
    for i, (title, why, command, tools, success) in enumerate(combined.get("steps", []), 1):
        lines += [f"{i}. **{title}**", f"   - Alasan: {why}", f"   - Command: `{command}`", f"   - Tool: {', '.join(tools)}", f"   - Indikator: {success}", ""]
    dest = os.path.join(outdir, "writeup_gabungan.md")
    with open(dest, "w", encoding="utf-8") as fh: fh.write("\n".join(lines))
    return dest


def selftest():
    import tempfile
    d = tempfile.mkdtemp()
    ok = {}

    # 1. PNG + trailing base64
    p = os.path.join(d, "soal.png")
    png = b"\x89PNG\r\n\x1a\n" + struct.pack(">I", 13) + b"IHDR" + b"\0" * 17 + b"\0\0\0\0IEND\xaeB`\x82"
    open(p, "wb").write(png + base64.b64encode(b"CTF{selftest_ok}"))
    ns = argparse.Namespace(flag=None, depth=3, hint="gambar hidden", no_run=True, out=os.path.join(d, "o1"), deep=False, json=False)
    res, _ = analyze(p, ns)
    ok["png+trailing"] = "CTF{selftest_ok}" in res["flags"]

    # 2. XOR
    p2 = os.path.join(d, "xor.txt")
    open(p2, "wb").write(bytes(b ^ 0x2a for b in b"CTF{xor_test}"))
    ns2 = argparse.Namespace(flag=None, depth=3, hint="", no_run=True, out=os.path.join(d, "o2"), deep=True, json=False)
    res2, _ = analyze(p2, ns2)
    ok["xor"] = "CTF{xor_test}" in res2["flags"]

    # 2b. ASCII-hex ciphertext lalu XOR satu-byte. Jalur ini mencakup chall.txt.
    p2b = os.path.join(d, "xor_hex.txt")
    plain2b = b"REDLIMIT{x0r_w1th_0n3_byt3_15_w34k}"
    open(p2b, "wb").write(binascii.hexlify(bytes(c ^ 0x5A for c in plain2b)))
    ns2b = argparse.Namespace(flag=None, depth=4, hint="xor", no_run=True, out=os.path.join(d, "o2b"), deep=True, json=False, no_repair=True)
    res2b, _ = analyze(p2b, ns2b)
    ok["hex_then_xor"] = "REDLIMIT{x0r_w1th_0n3_byt3_15_w34k}" in res2b["flags"]

    # 3. Vigenere (key "AB" panjang 2, crib "FLAG" panjang 4 - habis dibagi 2,
    #    jadi key asli bisa direkonstruksi penuh dan isi flag persis utuh)
    plain = b"HELLO FLAG{VIGENERE_TEST} BYE"
    key_arr = [0, 1]  # A,B
    cipher = bytearray(); ki = 0
    for c in plain:
        if 65 <= c <= 90: cipher.append(65 + (c - 65 + key_arr[ki % 2]) % 26); ki += 1
        elif 97 <= c <= 122: cipher.append(97 + (c - 97 + key_arr[ki % 2]) % 26); ki += 1
        else: cipher.append(c)
    p3 = os.path.join(d, "vig.txt"); open(p3, "wb").write(bytes(cipher))
    ns3 = argparse.Namespace(flag=None, depth=3, hint="", no_run=True, out=os.path.join(d, "o3"), deep=True, json=False)
    res3, _ = analyze(p3, ns3)
    ok["vigenere"] = "FLAG{VIGENERE_TEST}" in res3["flags"]

    # 3a. Jalur eksplisit yang tertulis pada soal harus mengalahkan heuristik.
    directed_cases = [
        (b"Data:\n595a585a5f535643\nFormat: picoCTF{PESAN_ASLI}\nHint: From Hex lalu Atbash", "picoCTF{BACA_HEX}"),
        (b"Vigenere dengan kunci BUKU\nData:\nLYVUT_JKAJ\nFormat: picoCTF{PESAN_ASLI}", "picoCTF{KELAS_PAGI}"),
        (b"Pemetaan plaintext ABCDEFGHIJKLMNOPQRSTUVWXYZ -> ciphertext QWERTYUIOPASDFGHJKLZXCVBNM\nData:\nAGRT_WXAX\nFormat: picoCTF{PESAN_ASLI}", "picoCTF{KODE_BUKU}"),
        (b"Data hex di-XOR dengan satu byte 0x2A.\nData:\n68637e75616f666b79\nFormat: picoCTF{PESAN_ASLI}", "picoCTF{BIT_KELAS}"),
    ]
    ok["directed_crypto_routes"] = all(
        expected in find_formatted_flags(blob, 4)[0] for blob, expected in directed_cases
    )

    # 3b. Cipher klasik tambahan dan tebakan key di metadata laporan.
    classic_plain = b"PESAN KLASIK FLAG{CLASSIC_TEST} DENGAN KATA UMUM THE AND KEY"
    p_caesar = os.path.join(d, "caesar.txt")
    open(p_caesar, "wb").write(bytes(65 + (c - 65 + 3) % 26 if 65 <= c <= 90 else
                                     97 + (c - 97 + 3) % 26 if 97 <= c <= 122 else c for c in classic_plain))
    rc, _ = analyze(p_caesar, ns3)
    ok["caesar_key_guess"] = any(x.get("cipher") == "Caesar" and x.get("key") == "shift=3" for x in rc.get("crypto", {}).get("candidates", []))
    p_atbash = os.path.join(d, "atbash.txt")
    open(p_atbash, "wb").write(_atbash(classic_plain))
    ra, _ = analyze(p_atbash, ns3)
    ok["atbash_key_guess"] = any(x.get("cipher") == "Atbash" for x in ra.get("crypto", {}).get("candidates", []))
    p_affine = os.path.join(d, "affine.txt")
    open(p_affine, "wb").write(bytes(65 + (5 * (c - 65) + 8) % 26 if 65 <= c <= 90 else
                                     97 + (5 * (c - 97) + 8) % 26 if 97 <= c <= 122 else c for c in classic_plain))
    rf, _ = analyze(p_affine, ns3)
    ok["affine_key_guess"] = any(x.get("cipher") == "Affine" and x.get("key") == "a=5, b=8" for x in rf.get("crypto", {}).get("candidates", []))
    p_sub = os.path.join(d, "substitution.txt")
    alpha, perm = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ", b"QWERTYUIOPASDFGHJKLZXCVBNM"
    mapping = dict(zip(alpha, perm))
    open(p_sub, "wb").write(bytes(mapping.get(c, mapping.get(c - 32, c)) if 65 <= c <= 90 else
                                  mapping.get(c - 32, c) + 32 if 97 <= c <= 122 else c for c in classic_plain))
    rs, _ = analyze(p_sub, ns3)
    ok["substitution_candidate"] = any(x.get("cipher") == "Substitution" for x in rs.get("crypto", {}).get("candidates", []))
    p_xor_rep = os.path.join(d, "xor_repeating.txt")
    xor_key = b"KEY"
    open(p_xor_rep, "wb").write(bytes(c ^ xor_key[i % len(xor_key)] for i, c in enumerate(classic_plain)))
    rx, _ = analyze(p_xor_rep, ns3)
    ok["xor_repeating_key_guess"] = any(x.get("cipher") == "XOR repeating-key" and x.get("key") == "hex:4b4559" for x in rx.get("crypto", {}).get("candidates", []))

    # 4. false-positive embedded fix: single-entry zip tidak boleh melaporkan "signature zip di tengah"
    p4 = os.path.join(d, "test.zip")
    with zipfile.ZipFile(p4, "w") as z: z.writestr("a.txt", "CTF{zip_ok}")
    ns4 = argparse.Namespace(flag=None, depth=3, hint="", no_run=True, out=os.path.join(d, "o4"), deep=False, json=False)
    res4, _ = analyze(p4, ns4)
    ok["zip_no_falsepos"] = ("CTF{zip_ok}" in res4["flags"]) and not any("zip ditemukan di tengah" in f.title for f in res4["findings"])

    # 5. PNG LSB manual (sisipkan flag di LSB kanal R bit0)
    import zlib as _zlib
    w, h = 16, 8  # 128 pixel -> cukup untuk 15 byte (120 bit) flag di bawah
    flag_bytes = b"CTF{lsb_manual}"
    bits = []
    for byte in flag_bytes:
        for i in range(7, -1, -1): bits.append((byte >> i) & 1)
    raw_rows = bytearray()
    bit_i = 0
    for y in range(h):
        row = bytearray([0])  # filter type 0
        for x in range(w):
            r = (200 & 0xFE) | (bits[bit_i] if bit_i < len(bits) else 0); bit_i += 1
            row += bytes([r, 100, 50])
        raw_rows += row
    idat = _zlib.compress(bytes(raw_rows))
    def chunk(tag, data_):
        import zlib as z2
        return struct.pack(">I", len(data_)) + tag + data_ + struct.pack(">I", z2.crc32(tag + data_) & 0xffffffff)
    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
    pngbytes = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")
    p5 = os.path.join(d, "lsb.png"); open(p5, "wb").write(pngbytes)
    ns5 = argparse.Namespace(flag=None, depth=3, hint="", no_run=True, out=os.path.join(d, "o5"), deep=False, json=False)
    res5, _ = analyze(p5, ns5)
    ok["lsb_manual"] = "CTF{lsb_manual}" in res5["flags"]

    # 5b. PNG VALID (dari test 5) TIDAK boleh ke-flag corrupt -> jaga agar tidak false-positive
    ok["corruption_png_no_falsepos"] = not any("kemungkinan corrupt" in f.title for f in res5["findings"])

    # 5c. PNG yang sengaja dirusak (CRC IDAT ditimpa) HARUS ke-flag corrupt + ada saran perbaikan
    corrupted = bytearray(pngbytes)
    idat_header_end = 8 + (8 + 13 + 4) + 8  # signature + chunk IHDR penuh + header chunk IDAT (len+type)
    corrupted[idat_header_end] ^= 0xFF       # ubah 1 byte DATA idat -> CRC jadi tidak cocok, tanpa ubah panjang
    p5c = os.path.join(d, "corrupt.png"); open(p5c, "wb").write(bytes(corrupted))
    ns5c = argparse.Namespace(flag=None, depth=2, hint="", no_run=True, out=os.path.join(d, "o5c"), deep=False, json=False)
    res5c, _ = analyze(p5c, ns5c)
    corrupt_finding = next((f for f in res5c["findings"] if "PNG kemungkinan corrupt" in f.title), None)
    ok["corruption_png_detected"] = corrupt_finding is not None
    ok["corruption_png_has_fix"] = bool(corrupt_finding) and "pngcheck" in corrupt_finding.detail
    ok["corruption_repair_step"] = any("Perbaiki file yang corrupt" in s[0] for s in res5c["steps"])

    # 5d. ZIP terpotong (EOCD dirusak/hilang) HARUS ke-flag corrupt + saran perbaikan
    p_zc = os.path.join(d, "corrupt.zip")
    with zipfile.ZipFile(p_zc, "w") as z: z.writestr("a.txt", "isi contoh, bukan flag")
    zdata = open(p_zc, "rb").read()
    open(p_zc, "wb").write(zdata[:-10])  # potong ekor supaya EOCD rusak/hilang
    ns_zc = argparse.Namespace(flag=None, depth=2, hint="", no_run=True, out=os.path.join(d, "ozc"), deep=False, json=False)
    res_zc, _ = analyze(p_zc, ns_zc)
    ok["corruption_zip_detected"] = any("ZIP kemungkinan corrupt" in f.title for f in res_zc["findings"])

    # 5e. tool baru (repair + tambahan CTF umum) harus benar-benar terdaftar di TOOLS_DB
    nama_tool_baru = {"pngcheck", "ImageMagick (convert)", "jpegtran", "ffmpeg", "zip (repair)",
                       "qpdf", "mutool", "hexedit", "rizin", "frida", "sage", "nmap"}
    nama_terdaftar = {t.name for t in TOOLS_DB}
    ok["tools_baru_terdaftar"] = nama_tool_baru.issubset(nama_terdaftar)

    # 5f. LOG web server (Apache/Nginx combined): endpoint langka + User-Agent base64 berisi flag
    lines = []
    for i in range(30):
        lines.append(f'10.0.0.{i%5} - - [20/Sep/2026:00:0{i%6}:00 +0700] "GET /home HTTP/1.1" 200 1234 "-" "curl/8.5.0"')
    ua_b64 = base64.b64encode(b"CTF{log_ua_test}").decode()
    lines.append(f'45.1.2.3 - - [20/Sep/2026:01:00:00 +0700] "GET /admin/secret.php HTTP/1.1" 403 100 "-" "{ua_b64}"')
    p_log = os.path.join(d, "access.log"); open(p_log, "w").write("\n".join(lines) + "\n")
    ns_log = argparse.Namespace(flag=None, depth=2, hint="", no_run=True, out=os.path.join(d, "olog"), deep=False, json=False)
    res_log, _ = analyze(p_log, ns_log)
    ok["log_kind_detected"] = res_log["summary"]["Tipe"] == "log"
    ok["log_flag_from_ua"] = "CTF{log_ua_test}" in res_log["flags"]
    ok["log_rare_endpoint"] = any("endpoint langka" in f.title for f in res_log["findings"])
    ok["log_suspicious_status"] = any("request mencurigakan" in f.title for f in res_log["findings"])
    ok["log_category_forensik"] = any(c == "forensik" for c, _ in res_log["cats"])
    nama_log_tools = {"lnav", "goaccess", "grep/awk/sed"}
    ok["log_tools_terdaftar"] = nama_log_tools.issubset({t.name for t in TOOLS_DB})

    # 5g. XML: parse element/attribute, hidden marker, and encoded flag provenance.
    p_xml = os.path.join(d, "challenge.xml")
    xml_flag = b"CTF{xml_manual_test}"
    xml_payload = base64.b64encode(xml_flag).decode()
    open(p_xml, "w", encoding="utf-8").write(
        f"<?xml version='1.0'?><root><item hidden='true' data='{xml_payload}'>text</item><!-- note --><![CDATA[body]]></root>"
    )
    ns_xml = argparse.Namespace(flag=None, depth=3, hint="xml", no_run=True, out=os.path.join(d, "oxml"), deep=False, json=True, no_repair=True)
    res_xml, _ = analyze(p_xml, ns_xml)
    ok["xml_kind_detected"] = res_xml["summary"]["Tipe"] == "xml"
    ok["xml_encoded_flag"] = "CTF{xml_manual_test}" in res_xml["flags"]
    ok["xml_hidden_finding"] = any("tersembunyi" in f.title.lower() for f in res_xml["findings"])
    xml_writeup = open(os.path.join(ns_xml.out, "writeup.md"), encoding="utf-8").read()
    ok["xml_manual_writeup"] = "xml.etree.ElementTree" in xml_writeup and "python3 ctfscout.py" not in xml_writeup.split("## 5. Reproduksi manual tanpa CTFScout", 1)[-1]

    # 6. parse_targets: nc + file gabungan
    t, u, files, unk = parse_targets(["nc", "127.0.0.1", "9999", p2])
    ok["parse_target_combo"] = (t == ("127.0.0.1", 9999) and files == [p2])

    # 7. banner classify
    ok["banner_ssh"] = classify_banner(b"SSH-2.0-OpenSSH_8.9") == "ssh"

    # 8. --json
    write_json(res, os.path.join(d, "o1"))
    ok["json_output"] = os.path.isfile(os.path.join(d, "o1", "laporan.json"))
    writeup_text = open(os.path.join(d, "o1", "writeup.md"), encoding="utf-8").read() if os.path.isfile(os.path.join(d, "o1", "writeup.md")) else ""
    ok["writeup_output"] = bool(writeup_text) and "CTF{selftest_ok}" in writeup_text
    manual_text = writeup_text.split("## 5. Reproduksi manual tanpa CTFScout", 1)[-1].split("## 6. Artefak output", 1)[0]
    ok["writeup_manual_section"] = "Reproduksi manual tanpa CTFScout" in writeup_text and "python3 ctfscout.py" not in manual_text

    # SQLite schema + ordered hex fragments.
    psql = os.path.join(d, "case.db")
    con = sqlite3.connect(psql)
    con.execute("create table events(case_id text, seq integer, payload text)")
    pieces = ["7069636f", "4354467b", "53514c495445", "5f54455354", "7d"]
    for i, piece in enumerate(pieces, 1): con.execute("insert into events values ('Q', ?, ?)", (i, piece))
    con.commit(); con.close()
    ns_sql = argparse.Namespace(flag=None, depth=4, hint="", no_run=True, out=os.path.join(d, "osql"), deep=True, json=False, no_repair=True)
    res_sql, _ = analyze(psql, ns_sql)
    ok["sqlite_fragments"] = "picoCTF{SQLITE_TEST}" in res_sql["flags"]

    # PCAP SMTP/MIME: reassembly -> MIME base64 -> labelled hex -> flag.
    def _pcap_test_frame(seq, payload):
        eth = b"\0" * 12 + b"\x08\0"
        src_ip, dst_ip = socket.inet_aton("192.0.2.10"), socket.inet_aton("198.51.100.20")
        tcp = struct.pack("!HHII BBHHH", 51102, 25, seq, 0, 0x50, 0x18, 65535, 0, 0) + payload
        ip_total = 20 + len(tcp)
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, ip_total, 1, 0, 64, 6, 0, src_ip, dst_ip) + tcp
        return eth + ip
    pcap_payload = (b"EHLO sender\r\nDATA\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"X\"\r\n\r\n"
                    b"--X\r\nContent-Type: application/octet-stream; name=\"report.txt\"\r\n"
                    b"Content-Transfer-Encoding: base64\r\n\r\n" +
                    base64.b64encode(b"encoding=hex\npayload=" + binascii.hexlify(b"CTF{pcap_mail}")) +
                    b"\r\n--X--\r\n.\r\nQUIT\r\n")
    pcap_blob = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for i in range(0, len(pcap_payload), 180):
        frame = _pcap_test_frame(1000 + i, pcap_payload[i:i + 180])
        pcap_blob += struct.pack("<IIII", 1, i, len(frame), len(frame)) + frame
    p_pcap = os.path.join(d, "mail.pcap"); open(p_pcap, "wb").write(pcap_blob)
    ns_pcap = argparse.Namespace(flag=None, depth=4, hint="network smtp", no_run=True,
                                 out=os.path.join(d, "opcap"), deep=False, json=False, no_repair=True)
    res_pcap, _ = analyze(p_pcap, ns_pcap)
    ok["pcap_smtp_mime"] = "CTF{pcap_mail}" in res_pcap["flags"]
    ok["pcap_provenance"] = any(e.get("transform") == "labelled hex" for e in res_pcap.get("evidence", []))

    # 8b. Banyak wrapper kompresi bergantian, seperti matryoshka.bin.
    nested_blob = b"CTF{nested_layers}"
    for fn in (gzip.compress, lzma.compress, bz2.compress, gzip.compress, lzma.compress, bz2.compress):
        nested_blob = fn(nested_blob)
    p_nested = os.path.join(d, "matryoshka.bin"); open(p_nested, "wb").write(nested_blob)
    ns_nested = argparse.Namespace(flag=None, depth=3, hint="nested", no_run=True,
                                   out=os.path.join(d, "onested"), deep=False, json=False,
                                   no_repair=True, max_nested_depth=16)
    res_nested, _ = analyze(p_nested, ns_nested)
    ok["nested_layers_flag"] = "CTF{nested_layers}" in res_nested["flags"]
    ok["nested_layers_count"] = res_nested.get("nested", {}).get("layers_found", 0) == 6

    # 9. MODE GABUNGAN: target pwn_menu (server TCP lokal palsu) + file ELF palsu + script
    #    Memverifikasi: render_combined() menghasilkan SATU laporan (bukan render()+render_target()
    #    terpisah), korelasi binary<->target terdeteksi, dan script dibaca sebelum langkah pwntools.
    import socketserver, threading

    class _Handler(socketserver.BaseRequestHandler):
        def handle(self):
            try: self.request.sendall(b"Menu:\n1) login\n2) quit\nname> ")
            except Exception: pass

    srv = socketserver.TCPServer(("127.0.0.1", 0), _Handler)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    host, port = srv.server_address

    p_elf = os.path.join(d, "chall")
    open(p_elf, "wb").write(b"\x7fELF" + b"\0" * 60)  # cukup untuk magic-bytes "elf", tak perlu valid penuh
    p_script = os.path.join(d, "enc.py")
    open(p_script, "w").write("# skema soal\nkey = 0x2a\nprint('xor dengan key di atas')\n")

    ns6 = argparse.Namespace(flag=None, depth=2, hint="", no_run=True, out=os.path.join(d, "o6"), deep=False, json=False)
    fe_elf, _ = analyze(p_elf, ns6)
    ns7 = argparse.Namespace(flag=None, depth=2, hint="", no_run=True, out=os.path.join(d, "o7"), deep=False, json=False)
    fe_script, _ = analyze(p_script, ns7)
    file_entries = [{"path": p_elf, "res": fe_elf, "outdir": os.path.join(d, "o6")},
                     {"path": p_script, "res": fe_script, "outdir": os.path.join(d, "o7")}]

    info6 = recon_target(host, port)
    svc6 = classify_banner(info6["banner"])
    tsteps6, banner_txt6 = target_steps(host, port, info6, svc6, True)
    a6 = argparse.Namespace(flag=None, depth=2, hint="", no_run=True, out=None, deep=False, json=True)
    combined = build_combined((host, port), info6, svc6, tsteps6, banner_txt6, None, file_entries, a6)
    text_combined = render_combined(combined, use_color=False)
    srv.shutdown()

    satu_laporan = text_combined.count("RINGKASAN GABUNGAN") == 1 and "TARGET: " not in text_combined
    korelasi_terdeteksi = any("binary service di atas" in f.title for f in combined["correlation"])
    script_dibahas = any("enc.py" in f.title and "logika enkripsi" in f.title for f in combined["correlation"])
    script_sebelum_pwntools = False
    step_titles = [s[0] for s in combined["steps"]]
    idx_script_step = next((i for i, t_ in enumerate(step_titles) if "enc.py" in t_ and "Baca isi" in t_), None)
    idx_pwntools_step = next((i for i, s in enumerate(combined["steps"]) if "pwntools" in s[3]), None)
    if idx_script_step is not None and idx_pwntools_step is not None:
        script_sebelum_pwntools = idx_script_step < idx_pwntools_step
    write_json_combined(combined, os.path.join(d, "o6"))
    json_gabungan_ok = os.path.isfile(os.path.join(d, "o6", "laporan_gabungan.json"))

    ok["combined_single_report"] = satu_laporan
    ok["combined_correlation_binary"] = korelasi_terdeteksi
    ok["combined_correlation_script"] = script_dibahas
    ok["combined_script_before_pwntools"] = script_sebelum_pwntools
    ok["combined_json"] = json_gabungan_ok

    # repair otomatis: dimensi IHDR diubah, signature JPEG/PNG rusak, XOR
    px = b"".join(b"\x00" + bytes((x * 7 + y * 3) % 256 for x in range(30)) for y in range(8))
    good = PNG_SIG + _chunk(b"IHDR", struct.pack(">IIBBBBB", 10, 8, 8, 2, 0, 0, 0)) + _chunk(b"IDAT", zlib.compress(px)) + _chunk(b"IEND", b"")
    bad_dim = good[:20] + struct.pack(">I", 3) + good[24:]
    for label, blob in (("dimensi", bad_dim), ("signature", b"\x00" * 8 + good[8:]), ("tanpa_iend", good[:-12]),
                        ("xor", bytes(c ^ 0x5A for c in good))):
        r = repair_image(blob, "png")
        ok["repair_png_" + label] = bool(r) and r["out"] == good
    ok["repair_png_valid_utuh"] = repair_image(good, "png")["status"] == "valid"

    for name, v in ok.items():
        print(f"SELFTEST {name:<28}: {'LULUS' if v else 'GAGAL'}")
    return 0 if all(ok.values()) else 1


def list_tools(category=None):
    cats = sorted({c for t in TOOLS_DB for c in t.categories}) if not category else [category]
    for cat in cats:
        print(f"\n== {cat.upper()} ==")
        for t in find_tools(categories=[cat]):
            status = "OK " if (t.check != "-" and have(t.check)) else "-- "
            print(f"  {status}{t.name:<26} {t.when}")
            if status == "-- " and t.install != "-": print(f"      instal: {t.install}")


def list_modes():
    print("Mode fokus yang tersedia")
    print("  auto       semua modul lama")
    print("  triage     identifikasi awal tanpa analisis lanjutan")
    for category in ("crypto", "stego", "forensik", "reverse", "pwn", "misc"):
        subs = sorted(mode.split(".", 1)[1] for mode in VALID_MODES if mode.startswith(category + "."))
        print(f"  {category:<10} {', '.join(subs)}")
    print("Contoh: --mode crypto:affine")
    print("         --mode crypto:caesar,crypto:vigenere")
    print("         --mode crypto,forensik")


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(description="ctfscout v2 - triase file & target CTF (kecuali web exploitation)")
    ap.add_argument("target", nargs="*", help="file, 'nc host port' / 'host:port' (boleh + file sekaligus), atau https://...")
    ap.add_argument("-f", "--flag"); ap.add_argument("-d", "--depth", type=int, default=4)
    ap.add_argument("--hint", default=""); ap.add_argument("--no-run", action="store_true")
    ap.add_argument("--deep", action="store_true")
    ap.add_argument("--mode", "--focus", dest="mode", action="append",
                    help="fokus modul. Pilih triage, crypto, stego, forensik, reverse, pwn, atau misc. Bisa diulang atau dipisah koma")
    ap.add_argument("--no-color", action="store_true"); ap.add_argument("-o", "--out")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--list-tools", action="store_true"); ap.add_argument("--category")
    ap.add_argument("--list-modes", action="store_true", help="tampilkan mode dan subkategori analisis")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--no-repair", action="store_true", help="matikan auto-repair PNG/JPG")
    ap.add_argument("--db-key", action="append", default=[], metavar="KEY",
                    help="key SQLCipher yang diizinkan; boleh diulang, gunakan hex:... untuk raw hex")
    ap.add_argument("--db-key-file", metavar="FILE",
                    help="file wordlist key SQLCipher, satu key per baris; tidak ditulis ke laporan")
    ap.add_argument("--db-key-env", metavar="VAR",
                    help="nama environment variable yang berisi key SQLCipher")
    ap.add_argument("--db-try-empty-key", action="store_true",
                    help="coba key kosong sekali untuk database SQLCipher challenge")
    ap.add_argument("--max-nested-depth", type=int, default=256,
                    help="batas maksimum lapisan kompresi/arsip bersarang (default 256)")
    a = ap.parse_args()

    if a.selftest: return selftest()
    if a.list_tools: list_tools(a.category); return 0
    if a.list_modes: list_modes(); return 0
    if not a.target: ap.error("berikan file, target remote, URL, --list-tools, atau --selftest")

    target, url, files, unknown = parse_targets(a.target)
    use_color = not a.no_color and sys.stdout.isatty()

    if not target and not url and not files:
        ap.error(f"tidak mengenali argumen: {a.target!r}. Pakai: file, 'nc host port', 'host:port', atau https://...")

    # ---- MODE GABUNGAN: target + >=1 file -> SATU render_combined(), bukan render()+render_target() ----
    if target and files:
        print(f"[+] Menghubungi {target[0]}:{target[1]} ...")
        info = recon_target(*target)
        if info["error"]:
            print(f"[!] Gagal konek: {info['error']}")
            svc, tsteps, banner_txt = None, [], ""
        else:
            svc = classify_banner(info["banner"])
            tsteps, banner_txt = target_steps(*target, info, svc, True)

        file_entries = []
        for fpath in files:
            print(f"[+] Menganalisis file: {fpath}")
            res, outdir = analyze(fpath, a)
            file_entries.append({"path": fpath, "res": res, "outdir": outdir})

        combined = build_combined(target, info, svc, tsteps, banner_txt, None, file_entries, a)
        text = render_combined(combined, use_color)
        print(text)
        outdir0 = file_entries[0]["outdir"]
        with open(os.path.join(outdir0, "laporan_gabungan.txt"), "w", encoding="utf-8") as fh:
            fh.write(re.sub(r"\033\[[0-9;]*m", "", text))
        writeup_combined(combined, outdir0)
        print(f"\nLaporan gabungan disimpan: {outdir0}/laporan_gabungan.txt" + (" (+ laporan_gabungan.json)" if a.json else ""))
        if a.json: write_json_combined(combined, outdir0)

        if url: handle_url(url, a, use_color)
        if unknown: print(f"[!] Argumen tidak dikenali/file tidak ditemukan, diabaikan: {unknown}")
        return 0

    # ---- mode satu-satunya seperti sebelumnya: hanya target, hanya file (>=1), atau hanya url ----
    if target:
        print(f"[+] Menghubungi {target[0]}:{target[1]} ...")
        info = recon_target(*target)
        if info["error"]:
            print(f"[!] Gagal konek: {info['error']}")
        else:
            svc = classify_banner(info["banner"])
            steps, banner_txt = target_steps(*target, info, svc, bool(files))
            print(render_target(*target, info, svc, steps, banner_txt, use_color))
        if files: print()

    for fpath in files:
        print(f"[+] Menganalisis file: {fpath}")
        res, outdir = analyze(fpath, a)
        text = render(res, use_color)
        print(text)
        with open(os.path.join(outdir, "laporan.txt"), "w", encoding="utf-8") as fh:
            fh.write(re.sub(r"\033\[[0-9;]*m", "", text))
        print(f"\nLaporan disimpan: {outdir}/laporan.txt" + (f" (+ laporan.json)" if a.json else ""))
        if res.get("flags"):
            print(f"Writeup otomatis disimpan: {outdir}/writeup.md")
        print()

    if url:
        handle_url(url, a, use_color)

    if unknown:
        print(f"[!] Argumen tidak dikenali/file tidak ditemukan, diabaikan: {unknown}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
