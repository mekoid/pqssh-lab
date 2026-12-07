# pqssh-lab

Uji coba Post-Quantum SSH (PQ-SSH).

Saya membuat proyek ini untuk memenuhi tugas penyusunan modul praktikum mata kuliah Administrasi Jaringan 1.

## Arsitektur

Topologi pada modul memakai dua kontainer Debian 13 di jaringan internal `pqssh-net`. Klien menghubungi `sshd` pada TCP port 22. Tidak ada port SSH yang diteruskan ke jaringan luar.

```mermaid
flowchart LR
    subgraph host[Host Podman atau Docker]
        subgraph jaringan[pqssh-net · 172.30.13.0/24 · internal]
            klien[SSH Client<br/>172.30.13.10]
            server[SSH Server<br/>172.30.13.20:22]
            klien -->|SSH / TCP 22| server
        end
    end
```

Data dalam direktori `hasil/` diambil saat dua proses SSH berjalan di satu kontainer terisolasi. Pembatasan sesi mencegah pembuatan bridge untuk topologi dua kontainer. Kedua alamat IP modul dipasang pada antarmuka `lo`, kemudian `tcpdump` merekam lalu lintas TCP port 22 di antarmuka tersebut. `analisis-pcap.py` membaca berkas PCAP melalui TShark.

```mermaid
flowchart LR
    subgraph kontainer[Kontainer Debian 13 · jaringan luar nonaktif]
        klien2[Proses ssh<br/>172.30.13.10] -->|lo · TCP 22| server2[Proses sshd<br/>172.30.13.20:22]
        server2 -->|rekaman paket| tcpdump[tcpdump di lo]
    end
    tcpdump --> pcap[Berkas PCAP di hasil/]
    pcap --> analisis[analisis-pcap.py<br/>TShark]
    analisis --> ukuran[pengukuran.tsv]
```

## Lingkungan pengujian

- Sistem operasi: Debian 13.8 dalam image `debian:13-slim`.
- OpenSSH: `10.0p2 Debian-7+deb13u4`.
- Alamat klien: `172.30.13.10/24`.
- Alamat server: `172.30.13.20/24`, TCP port 22.
- Autentikasi host: kunci ED25519 yang diverifikasi klien.
- Autentikasi pengguna: akun `mahasiswa` dengan kata sandi sementara yang dibuat khusus untuk setiap pengujian.

Pengujian memakai Podman. Berkas `compose.yaml` menyediakan topologi dua kontainer sesuai modul. Hasil yang ditampilkan di bawah berasal dari arsitektur pengujian pada diagram kedua.

## Hasil koneksi

| Algoritma pertukaran kunci | Sebelum pembatasan | Setelah server hanya menerima ML-KEM |
| --- | --- | --- |
| `curve25519-sha256` | Berhasil, kode keluar 0 | Gagal negosiasi KEX, kode keluar 255 |
| `sntrup761x25519-sha512` | Berhasil, kode keluar 0 | Gagal negosiasi KEX, kode keluar 255 |
| `mlkem768x25519-sha256` | Berhasil, kode keluar 0 | Berhasil, kode keluar 0 |

Konfigurasi efektif dan status setiap koneksi tercatat di [kebijakan.log](hasil/kebijakan.log) dan [koneksi.tsv](hasil/koneksi.tsv).

## Hasil analisis paket

Lima koneksi baru direkam untuk setiap algoritma, dengan urutan pengujian bergilir. Pengukuran dimulai pada pesan `SSH_MSG_KEXINIT` pertama dan berakhir pada `SSH_MSG_NEWKEYS` terakhir dari kedua arah. Jumlah byte merupakan total panjang **frame** pada interval tersebut. Waktu memasukkan kata sandi berada di luar interval pengukuran.

| Algoritma | Total frame pada interval | Median durasi | Rentang durasi |
| --- | ---: | ---: | ---: |
| `curve25519-sha256` | 3.226 byte | 10,318 ms | 9,647–12,867 ms |
| `sntrup761x25519-sha512` | 5.426 byte | 39,970 ms | 37,961–40,871 ms |
| `mlkem768x25519-sha256` | 5.498 byte | 11,636 ms | 11,214–12,867 ms |

Pada seluruh 15 rekaman, interval tersebut berada pada frame 8–12. Durasi mencakup pemrosesan OpenSSH dan penjadwalan lokal pada loopback.

Data setiap ulangan tersedia di [pengukuran.tsv](hasil/pengukuran.tsv). Capture pertama dapat dibuka di Wireshark melalui [classical.pcap](hasil/classical.pcap), [ntru.pcap](hasil/ntru.pcap), dan [mlkem.pcap](hasil/mlkem.pcap) dengan filter `tcp.port == 22`. Capture ulangan lain ada di direktori [hasil/ulangan](hasil/ulangan/).

## Pembahasan hasil

**Sebelum kebijakan ML-KEM diterapkan**, ketiga algoritma berhasil dinegosiasikan. Log klien menunjukkan nama algoritma yang dipilih, kecocokan kunci host ED25519, keberhasilan autentikasi akun `mahasiswa`, dan kode keluar `0` setelah perintah `true` selesai. Hal ini membuktikan bahwa klien dan server OpenSSH pada lingkungan uji mendukung ketiga metode tersebut.

**Setelah server dibatasi ke ML-KEM**, koneksi yang hanya menawarkan X25519 atau NTRU Prime berhenti saat negosiasi dengan pesan `no matching key exchange method found`. Koneksi ML-KEM tetap berhasil hingga perintah `true` selesai. Hasil ini menunjukkan bahwa direktif `KexAlgorithms` efektif dan klien yang tidak mendukung metode yang diizinkan server akan kehilangan akses SSH. Kegagalan dua koneksi tersebut terjadi sebelum autentikasi pengguna.

**Ukuran lalu lintas pertukaran kunci** pada X25519 adalah 3.226 byte frame. NTRU Prime memerlukan 5.426 byte, lebih besar 2.200 byte atau sekitar 68,2%. ML-KEM memerlukan 5.498 byte, lebih besar 2.272 byte atau sekitar 70,4%. Kedua metode hibrida mengirimkan data pertukaran kunci tambahan. Pada rekaman, frame 8 dan 9 membawa `SSH_MSG_KEXINIT`, frame 10 membawa pesan pertukaran kunci dari klien, frame 11 membawa balasan beserta `SSH_MSG_NEWKEYS` server, dan frame 12 membawa `SSH_MSG_NEWKEYS` klien.

**Durasi median pertukaran kunci** adalah 10,318 ms untuk X25519, 39,970 ms untuk NTRU Prime, dan 11,636 ms untuk ML-KEM. Dalam lima pengulangan di lingkungan loopback ini, NTRU Prime memerlukan waktu paling lama, sedangkan median ML-KEM mendekati X25519. Hasil waktu menggambarkan kondisi komputer dan implementasi OpenSSH yang diuji, sehingga perlu pengujian tambahan pada jaringan lain untuk membandingkan kinerja secara lebih umum.

**Kesimpulan:** hybrid ML-KEM berhasil digunakan pada SSH dan pembatasan server hanya menerima metode tersebut bekerja sesuai tujuan uji. Perlindungan pascakuantum yang dicoba di sini diterapkan pada pertukaran kunci. Autentikasi host masih menggunakan ED25519 dan autentikasi pengguna memakai kata sandi.

## Menjalankan ulang

Jalankan dari direktori proyek dengan Podman dan TShark terpasang. Perintah build kedua menjalankan pengujian dan mengekspor hasil ke direktori `hasil/`.

```bash
podman build -t pqssh:lab .
podman build --network none --cap-add NET_ADMIN --cap-add NET_RAW \
  --no-cache --output type=local,dest=./hasil -f lab.Containerfile .
python3 analisis-pcap.py
```

`uji-pqssh.sh` membuat host key dan kata sandi sementara, memverifikasi fingerprint host, menguji ketiga algoritma, merekam lima capture per algoritma, menerapkan kebijakan ML-KEM, lalu menguji kompatibilitas ulang. `analisis-pcap.py` membaca capture dengan TShark dan membuat ulang `hasil/pengukuran.tsv`.

Untuk mencoba topologi dua container pada host yang mengizinkan bridge internal, gunakan [compose.yaml](compose.yaml) setelah membangun image, lalu ikuti konfigurasi SSH pada Langkah 4–11 modul. Hasil yang ditampilkan di README ini berasal dari jalur pengujian Podman di atas.

## Berkas utama

| Berkas | Isi |
| --- | --- |
| [Dockerfile](Dockerfile) | Image Debian 13 dan perangkat lunak lab. |
| [lab.Containerfile](lab.Containerfile) | Menjalankan pengujian otomatis saat build. |
| [uji-pqssh.sh](uji-pqssh.sh) | Skenario pengujian koneksi, capture, dan kebijakan server. |
| [analisis-pcap.py](analisis-pcap.py) | Penghitungan byte frame dan durasi dari berkas PCAP. |
| [hasil/lingkungan.log](hasil/lingkungan.log) | Versi sistem, alamat, ping, port SSH, dan fingerprint host. |
| [hasil/sebelum-mlkem.log](hasil/sebelum-mlkem.log) dan [hasil/sesudah-mlkem.log](hasil/sesudah-mlkem.log) | Contoh debug koneksi ML-KEM sebelum dan sesudah pembatasan. |

## Rujukan

- [RFC 10042](https://www.rfc-editor.org/info/rfc10042/) menjelaskan pertukaran kunci SSH hibrida ML-KEM dan X25519.
- [RFC 9941](https://www.rfc-editor.org/info/rfc9941/) menjelaskan pertukaran kunci SSH hibrida NTRU Prime dan X25519.
- [OpenSSH Post-Quantum Cryptography](https://www.openssh.org/pq.html) menjelaskan dukungan algoritma pascakuantum pada OpenSSH.
- [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) menetapkan standar ML-KEM.
