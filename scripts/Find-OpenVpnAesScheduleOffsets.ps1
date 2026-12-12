param(
    [Parameter(Mandatory = $true)] [string]$Core,
    [Parameter(Mandatory = $true)] [string]$Ranges
)

$ErrorActionPreference = 'Stop'
$source = @'
using System;
using System.Collections.Generic;
using System.IO;

public static class OpenVpnAesScheduleOffsets
{
    public static IEnumerable<long> Find(FileStream core, long start, long end)
    {
        const int chunk = 8 * 1024 * 1024;
        const int lookAhead = 240;
        byte[] buffer = new byte[chunk + lookAhead];
        uint[] words = new uint[buffer.Length / sizeof(uint)];
        for (long position = start; position + lookAhead <= end; position += chunk)
        {
            int length = (int)Math.Min(buffer.Length, end - position);
            core.Position = position;
            int read = 0;
            while (read < length)
            {
                int next = core.Read(buffer, read, length - read);
                if (next == 0) throw new EndOfStreamException();
                read += next;
            }
            Buffer.BlockCopy(buffer, 0, words, 0, read);
            int stop = Math.Min(chunk, read - lookAhead + sizeof(uint)) / sizeof(uint);
            for (int i = 0; i < stop; i++)
            {
                // Successive words in each AES-256 round key follow this XOR relation.
                if (words[i + 9] != (words[i + 8] ^ words[i + 1])) continue;
                if ((words[i + 8] | words[i + 9] | words[i + 10] | words[i + 11]) == 0) continue;
                if (words[i + 10] != (words[i + 9] ^ words[i + 2]) ||
                    words[i + 11] != (words[i + 10] ^ words[i + 3]) ||
                    words[i + 13] != (words[i + 12] ^ words[i + 5]) ||
                    words[i + 14] != (words[i + 13] ^ words[i + 6]) ||
                    words[i + 15] != (words[i + 14] ^ words[i + 7])) continue;
                yield return position + i * sizeof(uint);
            }
        }
    }
}
'@

Add-Type -TypeDefinition $source
$extents = Get-Content -LiteralPath $Ranges -Raw | ConvertFrom-Json
$stream = [IO.File]::OpenRead($Core)
try {
    foreach ($extent in $extents) {
        $start = [long]$extent.start
        $end = [long]$extent.end
        if ($start -lt 0 -or $end -le $start -or $end -gt $stream.Length) {
            throw 'Invalid guest-memory extent.'
        }
        [OpenVpnAesScheduleOffsets]::Find($stream, $start, $end)
    }
} finally {
    $stream.Dispose()
}
