# Analisis Forensik Artefak WireGuard melalui Bukti Disk, Status *Live*, Memori, dan PCAP

**Status: laporan hasil pilot pengembangan, 4 November 2026.** Eksperimen siklus hidup 30 run, studi Windows, dan penilaian akurasi formal belum selesai. Angka dalam laporan ini mendeskripsikan kasus laboratorium yang telah dikumpulkan; angka tersebut bukan estimasi persistensi atau tingkat keberhasilan tool.

## Abstrak

Penelitian ini menilai apa yang dapat dibuktikan dari artefak WireGuard pada disk, status sistem saat berjalan, citra memori, dan rekaman paket jaringan. Prototipe `wgforensic` menghubungkan konfigurasi publik dan paket PCAP, lalu menghasilkan temuan yang dapat ditelusuri ke sumbernya. Pilot Ubuntu menunjukkan jejak instalasi, konfigurasi laboratorium, paket *handshake*, trafik tunnel, serta status kedua peer yang sesuai dengan capture. Analisis terarah pada core memori memulihkan skalar privat statis efektif kedua peer dan memverifikasinya terhadap kunci publik yang tersimpan; kunci sesi dan isi trafik tidak dipulihkan. Pemeriksaan independen dengan TShark dan `journalctl` mendukung sebagian hasil parser. Namun, satu berkas journal gagal verifikasi struktur dan citra filesystem memiliki inkonsistensi yang belum diperbaiki. Pilot terpisah dengan Rosenpass v0.2.3 menunjukkan pemasangan PSK sebelum *handshake* WireGuard dan satu epoch PSK berikutnya. Penelitian utama mengenai ketahanan artefak setelah perubahan siklus hidup, akurasi tool, dan perbandingan sistem operasi masih memerlukan eksperimen terkontrol.

## 1. Pertanyaan dan batas pembuktian

Investigasi harus membedakan **perangkat lunak terpasang**, **tunnel dikonfigurasi**, **paket *handshake* terlihat**, **peer benar-benar berkomunikasi**, dan **aktivitas aplikasi**. Kelima pernyataan itu memerlukan bukti yang berbeda. Format paket dijelaskan dalam [spesifikasi WireGuard](https://www.wireguard.com/protocol/); kecocokan `mac1` dengan *public key* kandidat dapat dibuat dari informasi publik sehingga tidak mengautentikasi pengirim. [Batasan protokol](https://www.wireguard.com/known-limitations/) dan [aturan bukti penelitian](../docs/evidence-rules.md) menjadi dasar label interpretasi.

| Pertanyaan penelitian | Yang dapat dijawab dari pilot ini | Yang masih dibutuhkan |
| --- | --- | --- |
| RQ1: Artefak apa yang bertahan setelah tindakan siklus hidup? | Inventaris artefak pada satu checkpoint disk setelah pilot jaringan dan shutdown. | Snapshot sebelum/sesudah setiap tindakan, kontrol negatif, dan pengulangan. |
| RQ2: Apa tambahan nilai korelasi disk dan PCAP? | Contoh hubungan kunci publik, endpoint, paket *handshake*, status peer, dan berkas yang tersimpan pada disk. | Penilaian kasus tertutup untuk disk saja, PCAP saja, dan gabungan. |
| RQ3: Seberapa akurat dan efisien tool dibanding pemeriksaan manual? | Uji prototipe serta perbandingan paket dan journal yang terbatas. | Label independen, hitungan TP/FP/FN/TN, waktu pemeriksa, dan ukuran biaya komputasi. |
| RQ4: Bagaimana hasil Linux dibanding Windows? | Belum ada kasus Windows yang dianalisis. | Akuisisi Windows dengan skenario dan aturan penilaian yang sama. |

## 2. Rancangan penelitian dan data yang benar-benar tersedia

[Protokol lab](../docs/lab-protocol.md) merencanakan kondisi S0–S5b dan kontrol N0/N1, masing-masing dengan tiga pengulangan: **30 run Linux**. Setiap run yang akan dinilai harus dimulai dari baseline terdokumentasi, memiliki waktu dan tindakan yang dicatat secara independen, lalu dibandingkan dengan checkpoint sesudahnya. Aturan penilaian dan penyebut metrik ada dalam [aturan bukti](../docs/evidence-rules.md). [Register run](../results/run-register.csv) masih berisi 30 baris `planned`; tidak satu pun pilot di bawah ini masuk sebagai hasil matriks tersebut.

Data yang tersedia saat ini berasal dari percobaan pengembangan di VM Ubuntu 24.04. Capture jaringan dibuat di lingkungan *network namespace* pada VM yang sama dan catatan `ground-truth.json` dibuat oleh skrip pilot di guest. Catatan itu berguna untuk memeriksa urutan stimulus dan keluaran aplikasi, tetapi **belum merupakan label pengamat independen** untuk menghitung akurasi penelitian. Akuisisi *live*, core memori VirtualBox, dan salinan VDI dikumpulkan pada waktu berbeda yang dicatat dalam manifest; selisih jam host–guest belum diukur secara independen.

| Kasus | Bukti utama yang tersedia | Peran dalam laporan |
| --- | --- | --- |
| Triage instalasi, 26 Oktober | [APT/dpkg pilot](../results/ubuntu-pilot-20261026-234448/pilot-findings.md) | Menunjukkan pentingnya membatasi kesimpulan dari bukti instalasi saja. |
| Jaringan Ubuntu, 27 Oktober | [Pilot lengkap](../results/ubuntu-netlab-20261027-000106/pilot-findings.md) | Menguji alur *handshake*, HTTP, DNS, dan parser awal. Percobaan sebelumnya yang berhenti sebelum DNS dicatat sebagai [gagal/parsial](../results/ubuntu-netlab-partial-20261026-235754/pilot-findings.md). |
| Akuisisi terhubung, 30 Oktober | [Jaringan + status live + core](../results/ubuntu-active-20261030-223825/pilot-findings.md) dan [checkpoint VDI](../results/ubuntu-offline-disk-20261030-155319/pilot-findings.md) | Kasus Linux paling lengkap untuk menilai hubungan antarjenis bukti. |
| Rosenpass, 3 November | [Pilot S7](../results/rosenpass-20261103-234948/pilot-findings.md) | Contoh pengembangan tambahan; tidak memiliki pasangan core dan disk setelah run. |

## 3. Panduan artefak: file apa yang diperiksa dan mengapa?

Tabel ini membedakan **artefak asli sistem**, **berkas yang sengaja dibuat oleh eksperimen**, **hasil akuisisi**, dan **laporan turunan**. Pembedaan ini penting: berkas `ground-truth.json` yang dibuat skrip lab, misalnya, tidak boleh disajikan sebagai log WireGuard yang muncul secara alami.

### 3.1 File pada disk Ubuntu

| File atau kelompok file | Apa isinya / temuan pada kasus ini | Mengapa penting bagi pemeriksa | Batas interpretasi |
| --- | --- | --- | --- |
| [VDI Ubuntu](../vm-data/disk-images/ubuntu-offline-20261030-155319.vdi) dan [manifest akuisisi](../vm-data/disk-images/ubuntu-offline-20261030-155319.manifest.json) | Salinan disk 19.760.414.720 byte setelah VM dihentikan; hash sumber dan salinan cocok. | Titik awal pemeriksaan *post-mortem*. Manifest menghubungkan salinan dengan sumber, waktu, ukuran, dan SHA-256. | Hash membuktikan kesamaan byte yang diperiksa, bukan bahwa filesystem sehat atau semua artefak ada. |
| [Manifest tampilan root ext4](../vm-data/disk-images/ubuntu-offline-20261030-155319-root-lv.img.manifest.json) dan [direktori ekstraksi](../vm-data/disk-extract/ubuntu-offline-20261030-155319/) | Tampilan kerja turunan dari GPT/LVM; 132 sampel pemetaan cocok dengan VDI. Berkas `.img` dapat dibuat ulang dari VDI dan menjadi kandidat pembersihan penyimpanan. | Membuat file Linux dapat dibaca tanpa mengubah VDI yang dipertahankan. | Ekstraksi 7-Zip memberi `Headers Error`; pemetaan tersampel bukan verifikasi seluruh byte. |
| [APT `history.log`](../vm-data/disk-extract/ubuntu-offline-20261030-155319/var/log/apt/history.log) | Merekam perintah `apt install wireguard-tools ...` dan transaksi 15 Oktober 2026. | Memberi konteks **kapan dan melalui perintah apa** instalasi diminta. | Perintah saja tidak membuktikan paket akhirnya terpasang atau tunnel digunakan. |
| [`dpkg.log`](../vm-data/disk-extract/ubuntu-offline-20261030-155319/var/log/dpkg.log) | Merekam perubahan status hingga `wireguard-tools` berstatus `installed` pada 15 Oktober. | Memeriksa hasil transaksi dan waktunya dari log pengelola paket lain. | Log instalasi tidak mencatat keberhasilan *handshake*. |
| [Basis status `dpkg`](../vm-data/disk-extract/ubuntu-offline-20261030-155319/var/lib/dpkg/status) | Menyimpan status dan versi paket saat checkpoint disk. | Mengonfirmasi keadaan paket pada saat akuisisi, berbeda dari riwayat perubahan pada `dpkg.log`. | Status saat ini tidak menjelaskan seluruh periode sebelumnya. |
| [Daftar file `wireguard-tools`](../vm-data/disk-extract/ubuntu-offline-20261030-155319/var/lib/dpkg/info/wireguard-tools.list), [`wg`](../vm-data/disk-extract/ubuntu-offline-20261030-155319/usr/bin/wg), dan [`wg-quick`](../vm-data/disk-extract/ubuntu-offline-20261030-155319/usr/bin/wg-quick) | Daftar menunjukkan path yang disediakan paket; kedua binary ada pada ekstraksi. | Memeriksa bahwa utilitas pengelolaan WireGuard tersedia sebagai file, bukan sekadar nama dalam log. | Keberadaan binary tidak membuktikan binary dieksekusi. |
| [`/etc/wireguard/`](../vm-data/disk-extract/ubuntu-offline-20261030-155319/etc/wireguard/) dan [konfigurasi publik di `/tmp`](../vm-data/disk-extract/ubuntu-offline-20261030-155319/tmp/wg-netlab-20261030-223825/evidence/etc/wireguard/wg-lab.conf) | Direktori konfigurasi sistem kosong pada ekstraksi terpilih; `wg-lab.conf` berada di bawah direktori hasil pilot. | Memisahkan konfigurasi persisten sistem dari konfigurasi sintetis yang sengaja disimpan. Kunci publik dan endpoint pada file pilot dapat dicocokkan dengan PCAP. | Direktori kosong tidak meniadakan konfigurasi terdahulu atau lokasi lain. File pilot bukan bukti konfigurasi produksi. |
| [Journal sistem](../vm-data/disk-extract/ubuntu-offline-20261030-155319/var/log/journal/825a90c416e44700920474daac55bf6d/system.journal) dan arsip journal | 54 file terbaca; lima waktu pemuatan modul cocok dengan pembacaan native. Journal aktif mencatat permintaan power-off. | Memberi konteks waktu aktivitas kernel/service dan shutdown yang dapat dihubungkan dengan sumber lain. | Pemuatan modul bukan *handshake*. Satu journal historis gagal verifikasi struktur; beberapa field terkompresi belum didekode parser. |
| `/var/log/syslog` (inode 657894) | `debugfs` mengonfirmasi path file yang extents-nya dipermasalahkan oleh `e2fsck`. | Menunjuk file konkret untuk pemeriksaan lanjutan terhadap peringatan filesystem. | Isi file belum masuk ekstraksi terpilih dan belum dipakai dalam laporan disk otomatis; path yang diketahui tidak menyelesaikan inkonsistensi. |

### 3.2 Rekaman jaringan, status berjalan, dan berkas eksperimen

| File atau kelompok file | Apa isinya / temuan pada kasus ini | Mengapa penting bagi pemeriksa | Batas interpretasi |
| --- | --- | --- | --- |
| [PCAP WireGuard](../vm-data/wg-netlab-20261030-223825/traffic.pcap) | Paket UDP dengan alamat/port luar, waktu, ukuran, tipe *handshake*, indeks, dan trafik terenkripsi. | Merekonstruksi arah dan urutan paket; menguji kecocokan kandidat *public key* dengan `mac1`. | PCAP luar tidak memperlihatkan isi HTTP/DNS tunnel atau identitas orang; `mac1` bukan autentikasi pengirim. |
| [`wg-endpoints.txt`](../vm-data/wg-live-20261030-223905/netns-wf-c-cb2ac5d7/wg-endpoints.txt) dan [`wg-public-key.txt`](../vm-data/wg-live-20261030-223905/netns-wf-c-cb2ac5d7/wg-public-key.txt) | Peer dan endpoint luar yang dikonfigurasi, serta kunci publik interface klien saat akuisisi. | Mencocokkan identitas konfigurasi runtime dengan kunci kandidat dan arah paket pada PCAP. | Endpoint runtime dapat berubah; kunci publik tidak mengidentifikasi manusia. |
| [`wg-latest-handshakes.txt`](../vm-data/wg-live-20261030-223905/netns-wf-c-cb2ac5d7/wg-latest-handshakes.txt) dan [`wg-transfer.txt`](../vm-data/wg-live-20261030-223905/netns-wf-c-cb2ac5d7/wg-transfer.txt) | Timestamp *handshake* terakhir dan byte yang diterima/dikirim oleh klien; [berkas server](../vm-data/wg-live-20261030-223905/netns-wf-s-cb2ac5d7/) memberi pembanding. | Memeriksa apakah kedua endpoint melaporkan pertukaran yang konsisten dengan PCAP. | Counter kumulatif tidak menunjukkan isi atau waktu tiap paket dan hanya berlaku untuk snapshot tersebut. |
| [`interface-addresses.json`](../vm-data/wg-live-20261030-223905/netns-wf-c-cb2ac5d7/interface-addresses.json) dan [`routes.json`](../vm-data/wg-live-20261030-223905/netns-wf-c-cb2ac5d7/routes.json) | Alamat interface dan rute pada namespace klien saat pengambilan. | Memisahkan IP tunnel dari IP luar dan menjelaskan jalur paket di lab. | Topologi lab tidak menunjukkan IP publik Internet atau rute setelah namespace dibersihkan. |
| [Core memori dan manifest](../vm-data/vmcore-20261030-223841/manifest.json) | Core ELF VirtualBox 4.317.911.596 byte; ukuran, format, dan SHA-256 telah diperiksa. [Analisis terarah](../results/memory-analysis-20261030-223841/findings.md) memulihkan dua skalar privat statis efektif dan memverifikasi kunci publik turunannya. | Membuktikan bahwa identitas statis kedua peer berada dalam memori pada checkpoint pilot ini; offset dan alamat fisik memungkinkan pemeriksaan ulang. | Skalar efektif dapat berbeda pada bit *clamp* dari teks konfigurasi asal. Kunci sesi, PSK Rosenpass, dan isi paket tidak dipulihkan; berkas kunci rahasia tidak disertakan dalam laporan. |
| [Ground truth jaringan](../vm-data/wg-netlab-20261030-223825/ground-truth.json), [peristiwa DNS](../vm-data/wg-netlab-20261030-223825/dns-events.jsonl), dan [payload](../vm-data/wg-netlab-20261030-223825/workload.bin) | Catatan skrip dan aplikasi lab mengenai transfer 1.024 byte dan jawaban `pilot.test`. | Memeriksa bahwa stimulus dan keluaran aplikasi yang dikendalikan memang terjadi. | Dibuat di guest oleh percobaan; belum menjadi observasi independen dari target. |
| [Log klien](../vm-data/wg-rosenpass-20261103-234948/client.rosenpass.stdout.log), [log server](../vm-data/wg-rosenpass-20261103-234948/server.rosenpass.stdout.log), [kunci publik Rosenpass](../vm-data/wg-rosenpass-20261103-234948/client.rosenpass.public), dan [provenance tool](../vm-data/wg-rosenpass-20261103-234948/tool-provenance.json) | Notifikasi dua pertukaran per proses, identitas publik Rosenpass, versi, commit, dan hash binary/release. | Menunjukkan proses tambahan dan memungkinkan hasil pilot dihubungkan ke rilis Rosenpass yang dipakai. | PSK rahasia sengaja tidak diekspor; kesamaan PSK hanya didukung pemeriksaan terinstrumentasi di guest. |
| [Manifest live](../vm-data/wg-live-20261030-223905/manifest.json), [manifest Rosenpass](../vm-data/wg-rosenpass-20261103-234948/manifest.json), [case.json](../results/ubuntu-active-20261030-223825/case.json), dan [PDF tool](../results/ubuntu-active-20261030-223825/report.pdf) | Daftar hash/ukuran sumber dan keluaran analisis yang merangkum temuan. | Membantu verifikasi salinan dan penelusuran setiap temuan kembali ke file/offset/paket. | Laporan adalah interpretasi turunan, bukan sumber bukti baru. Integritas setelah akuisisi tidak menjamin kondisi sebelum akuisisi. |

**Contoh alur pembuktian:** `history.log` menunjukkan permintaan instalasi, `dpkg.log` dan status paket menunjukkan hasil instalasi, lalu konfigurasi pilot menunjukkan kunci publik serta endpoint yang dipakai dalam eksperimen. PCAP menempatkan paket *handshake* pada alamat dan waktu tertentu. Status `wg` di kedua peer menguatkan bahwa mereka benar-benar berkomunikasi, sedangkan log aplikasi lab mendukung klaim transfer HTTP/DNS. Tanpa sumber terakhir, paket terenkripsi tidak cukup untuk menyebut jenis aktivitas aplikasi.

## 4. Alamat IP dan waktu: membaca sumber dengan benar

Alamat **luar/underlay** pada PCAP berbeda dari alamat **tunnel** di dalam WireGuard dan alamat **LAN VM** yang dipakai untuk SSH. Satu peer juga dapat berganti endpoint karena NAT atau roaming, sehingga IP harus selalu dikaitkan dengan waktu dan sumber pengamatan.

| Peran alamat | Pilot WireGuard 30 Oktober | Pilot Rosenpass 3 November | Sumber dan arti |
| --- | --- | --- | --- |
| LAN VM untuk SSH | `192.168.1.34` | `192.168.1.22` | Alamat host VM pada saat masing-masing run; bukan sumber paket namespace dalam PCAP. |
| Sumber luar klien → server | `172.31.254.1:51821` → `172.31.254.2:51820` | Sama untuk WireGuard; Rosenpass memakai UDP `:9999` | Alamat/port yang terlihat pada capture namespace. Ini menjawab pertanyaan tentang **source IP paket** di lab. |
| IP tunnel klien → server | `10.239.0.1` → `10.239.0.2` | Sama | Alamat di dalam interface WireGuard, bukan IP asal paket terenkripsi di underlay. |
| IP publik Internet | Tidak diukur | Tidak diukur | Tidak boleh disimpulkan dari alamat privat VM atau namespace. |

Seluruh waktu di tabel hasil berikut adalah **UTC**; waktu Jakarta adalah UTC+7. Core dan log guest memakai sumber jam berbeda yang offset-nya belum diukur independen. Hubungan waktu lintas host dan guest karena itu harus dibaca sebagai perkiraan, sedangkan urutan peristiwa dalam sumber yang sama lebih kuat.

## 5. Hasil pilot dan maknanya

### 5.1 WireGuard biasa: jaringan, live, memori, dan disk

| Tahap | Pengamatan terverifikasi | Tafsir yang didukung |
| --- | --- | --- |
| Paket WG yang dibahas, `15:38:33`–`15:38:58`, 30 Oktober | Dua inisiasi, dua respons, tiga *keepalive*, 13 paket transport terenkripsi; TShark setuju pada field dan arah yang dibandingkan. | Paket *handshake* dan trafik tunnel terlihat. Empat kecocokan `mac1` hanya korelasi kunci penerima kandidat. |
| Status kedua peer, `15:39:13`–`15:39:14` | Kunci publik/endpoint saling cocok, counter transfer berpasangan, *latest handshake* sesuai pertukaran kedua pada resolusi detik. | Bukti endpoint mendukung bahwa kedua peer telah berkomunikasi dalam pilot; tidak mengidentifikasi pengguna atau isi trafik. |
| Aplikasi lab | HTTP memindahkan file 1.024 byte; DNS `pilot.test` menjawab `10.239.0.2`. | Keberhasilan aplikasi didukung catatan dan payload lab, bukan hasil dekripsi PCAP luar. |
| Core VirtualBox, `15:38:42`–`15:38:56` | Akuisisi terjadi selama jendela pilot; core berakhir sekitar dua detik sebelum *handshake* kedua. Analisis read-only menemukan satu salinan skalar privat statis klien dan dua salinan skalar privat statis server yang identik; setiap kandidat menghasilkan kunci publik yang diharapkan. | Identitas statis kedua peer dapat dipulihkan dari core ini. Core dan status live bukan snapshot kunci sesi yang serentak; hasil ini tidak membuktikan pemulihan kunci sesi atau dekripsi PCAP. |
| Disk setelah shutdown, `15:53:19`–`15:54:38` | Hash VDI cocok, 65 file bundle jaringan/live pada disk sama dengan salinan workstation, `/etc/wireguard` kosong, dan hasil pilot tetap ada di `/tmp`. | Disk mempertahankan **output yang sengaja disimpan oleh eksperimen**. Ini belum mengukur persistensi artefak WireGuard asli setelah siklus hidup. |

[Hasil pilot terhubung](../results/ubuntu-active-20261030-223825/pilot-findings.md), [hasil disk](../results/ubuntu-offline-disk-20261030-155319/pilot-findings.md), dan [laporan otomatis PDF](../results/ubuntu-active-20261030-223825/report.pdf) menyimpan detail peristiwa serta locator sumber. Laporan disk otomatis memuat 77 temuan inventaris/coverage dan 21 entri timeline; **77 bukan jumlah koneksi**.

### 5.2 Rosenpass: tambahan bukti dan batas perbandingan

| Pengamatan S7, 3 November | Hasil | Arti bagi pemeriksa |
| --- | --- | --- |
| Rilis dan bundle | Rosenpass v0.2.3; 16/16 ukuran dan hash file cocok. | Mengikat pengamatan ke binary/arsip dan salinan yang diperiksa. Digest arsip cocok dengan metadata GitHub yang sama sumbernya, bukan tanda tangan penerbit independen. |
| PSK awal dan *handshake* | Pemeriksaan guest mengonfirmasi PSK yang sama terpasang pada dua peer **sebelum** *handshake* WireGuard pertama. | Menghubungkan pertukaran Rosenpass dengan konfigurasi runtime WG pada run ini. Nilai PSK tidak tersedia dalam bundle publik untuk dihitung ulang. |
| Trafik | HTTP 1.024 byte dan DNS berhasil. TShark dan parser cocok: satu inisiasi, satu respons, dua *keepalive*, 13 paket transport WG; delapan datagram UDP pada port Rosenpass. | Menunjukkan dua jalur trafik lab: negosiasi pada UDP 9999 dan tunnel WG pada port 51821/51820. Parser tidak mendekode pesan Rosenpass. |
| Epoch berikutnya | PSK berbeda kedua terpasang di kedua peer sekitar 130,36 detik setelah pemeriksaan awal. | Menunjukkan perubahan konfigurasi runtime. *Latest handshake* WG masih merujuk pertukaran awal; belum terbukti sesi yang sudah berjalan memakai PSK baru. |

[Temuan S7 dan perbandingan dengan pilot biasa](../results/rosenpass-20261103-234948/pilot-findings.md) memuat rincian. Kedua run memakai beban HTTP/DNS dan alamat namespace yang sama, tetapi tanggal, jendela observasi (300 berbanding 180 detik), serta cakupan akuisisinya berbeda. Selisih jumlah paket bukan ukuran overhead, kinerja, atau efek kausal Rosenpass. Tidak ada core memori maupun checkpoint disk khusus S7.

## 6. Validasi independen dan masalah integritas

| Pemeriksaan | Hasil | Dampak terhadap kesimpulan |
| --- | --- | --- |
| [TShark pada PCAP WG biasa](../results/independent-pcap-20261103/comparison.json) dan [PCAP S7](../results/rosenpass-20261103-234948/tshark-comparison/comparison.json) | Field/timestamp *handshake* dan jumlah/aliran paket yang dibandingkan sesuai parser. | Mendukung pembacaan paket; tidak memvalidasi semua jenis temuan disk atau mengautentikasi peer. |
| [Native `journalctl`](../results/native-validation-20261103-155655/native-comparison.json) | 54/54 file diekspor; 65.659 entri dan lima timestamp modul cocok; hash file masukan tidak berubah. | Mendukung jumlah entri dan waktu terpilih. Parser tetap memiliki 32 peringatan untuk 61 objek DATA terkompresi yang belum didekode. |
| [`journalctl --verify`](../results/native-validation-20261103-155655/journal-10-verify.txt) | 53 journal lolos; satu `.journal~` historis gagal pemeriksaan hash internal walau 2.521 entrinya dapat dibaca. | Keterbacaan tidak sama dengan integritas penuh; file itu diberi catatan kegagalan, bukan dihapus. |
| [`e2fsck -f -n`](../results/native-validation-20261103-160254/e2fsck-read-only.txt) | Kode keluar 4; `needs_recovery`, masalah extent, orphan list, bitmap dan counter. Replay journal tidak dilakukan. | Keutuhan filesystem dan kelengkapan ekstraksi belum terbukti; penyebab tunggal `Headers Error` 7-Zip belum diketahui. |
| [Native `debugfs`](../results/native-validation-20261103-165330/findings.md) | Inode 657894 dipetakan ke `/var/log/syslog`; lima inode tanpa link tidak memiliki pathname yang pulih. | File terdampak extent diketahui, tetapi isinya belum diperiksa. Tampilan waktu penghapusan 1970 pada rantai orphan bukan waktu kejadian yang dapat diandalkan. |
| [Pemeriksaan salinan](../results/pilot-evaluation.md) | 59/59 ukuran/hash akuisisi terhubung, 65/65 file disk dibanding workstation, 132/132 sampel pemetaan VDI cocok. | Mendukung konsistensi byte pada sampel dan file yang diuji; bukan metrik *recovery rate* atau bukti tidak adanya artefak lain. |

Pemeriksaan filesystem hanya membaca salinan kerja. Tidak ada replay atau perbaikan pada VDI yang dipertahankan. [Ringkasan validasi](../results/independent-validation-20261103/findings.md) mencatat kegagalan dan hasil positif bersama-sama; statusnya **validasi parsial dengan kualifikasi integritas**, bukan lulus tanpa syarat.

## 7. Pembahasan, langkah penelitian berikutnya, dan kesimpulan

Kasus ini menunjukkan nilai gabungan sumber: paket memberi waktu dan arah pertukaran, status peer memberi konteks runtime, journal memberi konteks sistem, dan disk menyimpan sebagian riwayat serta keluaran eksperimen. Setiap sumber tetap memiliki batas. Tidak adanya konfigurasi di `/etc/wireguard` pada satu checkpoint tidak membuktikan tidak pernah ada tunnel; keberadaan paket terinstal tidak membuktikan pemakaian; paket terenkripsi tidak mengungkap aplikasi; dan kunci publik atau IP bukan identitas seseorang.

Untuk menjawab RQ1–RQ3 secara kuantitatif, penelitian masih harus menyiapkan baseline bersih, 30 run Linux dengan kontrol negatif, pasangan snapshot sebelum/sesudah, label pengamat independen, aturan skor yang dibekukan, dan waktu pemeriksaan manual. Windows memerlukan akuisisi dan validasi tersendiri. Analisis core untuk kunci sesi atau PSK dan eksperimen replay/repair filesystem, bila dilakukan, harus memakai metodologi dan salinan kerja yang terpisah. Langkah tersebut tercatat dalam [plan](../plan.md) dan [status evaluasi](../results/pilot-evaluation.md).

**Kesimpulan sementara:** prototipe dapat menghasilkan contoh korelasi WireGuard yang dapat ditelusuri, core Oktober memuat dua kunci privat statis efektif yang terverifikasi, dan pilot Rosenpass menunjukkan PSK terpasang sebelum tunnel bekerja. Bukti yang ada belum cukup untuk menyatakan tingkat persistensi artefak, precision/recall tool, pemulihan kunci sesi atau PSK dari memori, atau perbedaan Linux–Windows.
