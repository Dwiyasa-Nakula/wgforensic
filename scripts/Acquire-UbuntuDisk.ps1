<#
.SYNOPSIS
    Skrip akuisisi citra disk offline (VDI) untuk keperluan forensik digital.

.DESCRIPTION
    Skrip ini melakukan akuisisi forensik bit-stream/byte-level terhadap berkas disk virtual (.vdi) Ubuntu.
    Menjamin integritas barang bukti (evidence integrity) dan Chain of Custody melalui:
    - Penguncian berkas sumber secara eksklusif (FileShare.None) untuk memastikan VM dalam keadaan offline.
    - Penghitungan nilai hash SHA-256 secara langsung (on-the-fly) dari aliran data (stream) sumber.
    - Verifikasi hash SHA-256 independen pada berkas hasil salinan.
    - Preservasi metadata stempel waktu (LastWriteTimeUtc).
    - Pembuatan laporan manifest forensik (.manifest.json) otomatis.
    - Mekanisme pembersihan otomatis (rollback) jika akuisisi terganggu atau gagal.

.PARAMETER Source
    Jalur lengkap ke berkas disk virtual sumber (.vdi) yang akan diakuisisi.

.PARAMETER OutputDirectory
    Folder tujuan untuk menyimpan citra disk hasil akuisisi dan berkas manifest.

.PARAMETER BufferMiB
    Ukuran buffer memori (MiB) untuk operasi I/O stream (nilai antara 1 hingga 64).
#>

param(
    # Berkas VDI sumber yang akan diakuisisi
    [string]$Source = (Join-Path $env:USERPROFILE 'Downloads\Ubuntu_24.04_VB\Ubuntu_24.04_VB_LinuxVMImages.COM.vdi'),
    # Direktori tujuan penyimpanan citra bukti (default: vm-data\disk-images di root proyek)
    [string]$OutputDirectory = (Join-Path (Split-Path $PSScriptRoot -Parent) 'vm-data\disk-images'),
    # Ukuran buffer baca/tulis stream dalam MiB
    [int]$BufferMiB = 8
)

# Hentikan eksekusi skrip segera jika ditemukan kesalahan (error)
$ErrorActionPreference = 'Stop'

# Validasi 1: Ukuran buffer harus berada dalam rentang wajar (1 - 64 MiB)
if ($BufferMiB -lt 1 -or $BufferMiB -gt 64) { throw 'BufferMiB must be between 1 and 64.' }

# Validasi 2: Pastikan berkas sumber ada dan memiliki ekstensi .vdi
$sourceInfo = Get-Item -LiteralPath $Source -ErrorAction Stop
if ($sourceInfo.Extension -ne '.vdi') { throw 'Expected a VDI source file.' }
$sourcePath = $sourceInfo.FullName

# Validasi 3: Direktori output harus berada di dalam workspace proyek
$projectRoot = [IO.Path]::GetFullPath((Split-Path $PSScriptRoot -Parent))
$outputPath = [IO.Path]::GetFullPath($OutputDirectory)
$expectedPrefix = $projectRoot.TrimEnd('\') + '\'
if (-not $outputPath.StartsWith($expectedPrefix, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'OutputDirectory must be inside the project workspace.'
}

# Validasi 4: Direktori output tidak boleh berada di folder yang sama dengan sumber VM (mencegah kontaminasi data)
if ($outputPath.StartsWith(([IO.Path]::GetDirectoryName($sourcePath).TrimEnd('\') + '\'), [StringComparison]::OrdinalIgnoreCase)) {
    throw 'OutputDirectory must not be inside the source VM folder.'
}

# Validasi 5: Pastikan kapasitas drive tujuan mencukupi (ukuran file sumber + cadangan minimal 2 GiB)
$drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($outputPath))
if ($drive.AvailableFreeSpace -lt ($sourceInfo.Length + 2GB)) {
    throw "Insufficient free space. Need at least source size plus 2 GiB: $($sourceInfo.Length + 2GB) bytes."
}

# Membuat ID unik berbasis stempel waktu UTC (format: yyyyMMdd-HHmmss)
$runId = (Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmss')

# Buat folder output jika belum ada
New-Item -ItemType Directory -Path $outputPath -Force | Out-Null

# Jalur berkas hasil citra dan berkas manifest forensik
$destination = Join-Path $outputPath ("ubuntu-offline-$runId.vdi")
$manifestPath = Join-Path $outputPath ("ubuntu-offline-$runId.manifest.json")

# Inisialisasi variabel penanganan resource stream dan status akuisisi
$sourceStream = $null
$destinationStream = $null
$sourceHasher = $null
$copyFinished = $false

try {
    # Penguncian eksklusif sumber:
    # FileAccess.Read : Memastikan data bukti asli hanya dibaca dan tidak dimodifikasi.
    # FileShare.None  : Menolak pembukaan file jika VM sedang berjalan/ter-mount di VirtualBox.
    $sourceStream = [IO.FileStream]::new($sourcePath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None)
    $lockedInfo = Get-Item -LiteralPath $sourcePath

    # Stream berkas tujuan: FileMode.CreateNew memastikan tidak menimpa berkas yang sudah ada
    $destinationStream = [IO.FileStream]::new($destination, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)

    # Inisialisasi objek penghitung hash SHA-256 secara inkremental (on-the-fly)
    $sourceHasher = [Security.Cryptography.IncrementalHash]::CreateHash([Security.Cryptography.HashAlgorithmName]::SHA256)
    $buffer = [byte[]]::new($BufferMiB * 1MB)
    $startedUtc = (Get-Date).ToUniversalTime().ToString('o')
    $bytesCopied = [long]0

    # Loop penyalinan stream byte-demi-byte dan pembaruan hash secara langsung
    while (($count = $sourceStream.Read($buffer, 0, $buffer.Length)) -gt 0) {
        $destinationStream.Write($buffer, 0, $count)
        $sourceHasher.AppendData($buffer, 0, $count)
        $bytesCopied += $count

        # Cetak progres penyalinan ke konsol setiap 1 GiB data tersalin
        if (($bytesCopied % 1GB) -lt $count) {
            Write-Host ('Copied {0:N1} / {1:N1} GiB' -f ($bytesCopied / 1GB), ($lockedInfo.Length / 1GB))
        }
    }

    # Pastikan seluruh buffer tertulis ke media penyimpanan fisik dan tutup stream tujuan
    $destinationStream.Flush($true)
    $destinationStream.Dispose()
    $destinationStream = $null

    # Ambil nilai hash SHA-256 hasil pembacaan stream sumber
    $sourceSha256 = ([BitConverter]::ToString($sourceHasher.GetHashAndReset()) -replace '-', '').ToLowerInvariant()
    $sourceHasher.Dispose()
    $sourceHasher = $null

    # Tutup stream berkas sumber
    $sourceStream.Dispose()
    $sourceStream = $null

    # Verifikasi 1: Pastikan jumlah byte yang tersalin sama persis dengan ukuran sumber
    $copiedInfo = Get-Item -LiteralPath $destination
    if ($bytesCopied -ne $lockedInfo.Length -or $copiedInfo.Length -ne $lockedInfo.Length) {
        throw 'Source or destination length changed during acquisition.'
    }

    # Verifikasi 2: Hitung ulang hash SHA-256 dari berkas hasil salinan secara independen
    $destinationSha256 = (Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($sourceSha256 -ne $destinationSha256) { 
        throw 'Copied VDI SHA-256 differs from source stream SHA-256.' 
    }

    # Preservasi timestamp: Samakan waktu modifikasi terakhir (LastWriteTimeUtc) dengan berkas asli
    [IO.File]::SetLastWriteTimeUtc($destination, $lockedInfo.LastWriteTimeUtc)

    # Penyusunan manifest forensik (Chain of Custody & Metadata Bukti)
    $manifest = [ordered]@{
        acquisition_type           = 'offline_byte_copy_of_dynamic_vdi'
        acquisition_started_utc    = $startedUtc
        acquisition_completed_utc  = (Get-Date).ToUniversalTime().ToString('o')
        source_path                = $sourcePath
        source_length_bytes        = $lockedInfo.Length
        source_last_write_utc      = $lockedInfo.LastWriteTimeUtc.ToString('o')
        source_creation_utc        = $lockedInfo.CreationTimeUtc.ToString('o')
        source_exclusive_read_lock = $true
        source_sha256              = $sourceSha256
        destination_path           = $destination
        destination_length_bytes   = $copiedInfo.Length
        destination_sha256         = $destinationSha256
        note                       = 'VDI container copy; VM shutdown should be independently documented. This is not a raw partition image.'
    }

    # Simpan manifest ke file JSON berformat UTF-8
    $manifest | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $manifestPath -Encoding utf8
    $copyFinished = $true

    Write-Host "Verified disk copy: $destination"
    Write-Host "Manifest: $manifestPath"
} finally {
    # Pembersihan resource: Pastikan stream dan hasher selalu ditutup jika terjadi error
    if ($null -ne $sourceHasher) { $sourceHasher.Dispose() }
    if ($null -ne $destinationStream) { $destinationStream.Dispose() }
    if ($null -ne $sourceStream) { $sourceStream.Dispose() }

    # Mekanisme Rollback: Hapus file salinan jika akuisisi gagal/terputus di tengah jalan
    if (-not $copyFinished -and (Test-Path -LiteralPath $destination)) {
        Remove-Item -LiteralPath $destination -Force
    }
}
