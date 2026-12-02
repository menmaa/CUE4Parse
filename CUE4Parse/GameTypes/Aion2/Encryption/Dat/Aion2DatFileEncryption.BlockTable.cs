using System.Buffers.Binary;
using CUE4Parse.UE4.Exceptions;
using K4os.Compression.LZ4;

namespace CUE4Parse.GameTypes.Aion2.Encryption.Aes;

public sealed partial class Aion2DatFileEncryption
{
    private const uint BlockTableMagic = 0x4B425441; // "ATBK"
    private const int BlockTableHeaderSize = 0x30;

    /// <summary>
    /// Newer clients store large tables as an "ATBK" block table after the id list:
    /// <code>
    /// "ATBK" | u32 version | u32 rowCount | u32 blockCount | u32 blockSize
    /// u64 indexOffset | u64 indexRawSize | u64 indexPackedSize | u32 hash
    /// LZ4 blocks of serialized rows, back to back
    /// LZ4 index at indexOffset: blockCount x (varint rows, u32 hash, varint packedSize), then a row lookup index
    /// </code>
    /// The rows themselves use the legacy serialization, so this rebuilds the legacy layout
    /// (version, ids, row count, rows) the table reader expects.
    /// </summary>
    private static byte[] UnpackBlockTable(byte[] data)
    {
        if (data.Length < 8)
            return data;

        var idsLength = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(4));
        var idsSize = idsLength >= 0 ? (long) idsLength : -(long) idsLength * sizeof(ushort);
        var blockStart = 8 + idsSize;
        if (blockStart + BlockTableHeaderSize > data.Length ||
            BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan((int) blockStart)) != BlockTableMagic)
            return data;

        var header = data.AsSpan((int) blockStart, BlockTableHeaderSize);
        var version = BinaryPrimitives.ReadInt32LittleEndian(header[4..]);
        var rowCount = BinaryPrimitives.ReadInt32LittleEndian(header[8..]);
        var blockCount = BinaryPrimitives.ReadInt32LittleEndian(header[12..]);
        var blockSize = BinaryPrimitives.ReadInt32LittleEndian(header[16..]);
        var indexOffset = BinaryPrimitives.ReadInt64LittleEndian(header[20..]);
        var indexRawSize = BinaryPrimitives.ReadInt64LittleEndian(header[28..]);
        var indexPackedSize = BinaryPrimitives.ReadInt64LittleEndian(header[36..]);

        var dataStart = blockStart + BlockTableHeaderSize;
        if (version != 1)
            throw new ParserException($"Unsupported AION2 block table version '{version}'");
        if (rowCount < 0 || blockCount < 0 || blockSize <= 0 || indexOffset < dataStart ||
            indexPackedSize <= 0 || indexRawSize <= 0 || indexRawSize > int.MaxValue ||
            indexOffset + indexPackedSize > data.Length)
            throw new ParserException("Invalid AION2 block table header");

        var index = new byte[indexRawSize];
        if (LZ4Codec.Decode(data.AsSpan((int) indexOffset, (int) indexPackedSize), index) != index.Length)
            throw new ParserException("AION2 block table index LZ4 decode failed");

        var blocks = new (int Rows, int PackedSize)[blockCount];
        var indexPos = 0;
        long totalRows = 0, totalPacked = 0;
        for (var i = 0; i < blockCount; i++)
        {
            var rows = ReadVarInt(index, ref indexPos);
            indexPos += sizeof(uint); // block hash
            var packedSize = ReadVarInt(index, ref indexPos);
            blocks[i] = (rows, packedSize);
            totalRows += rows;
            totalPacked += packedSize;
        }

        if (totalRows != rowCount || dataStart + totalPacked != indexOffset)
            throw new ParserException("AION2 block table index does not match its header");

        using var output = new MemoryStream((int) Math.Min(int.MaxValue, blockStart + 4 + (long) blockCount * blockSize));
        output.Write(data, 0, (int) blockStart);
        Span<byte> rowCountBytes = stackalloc byte[sizeof(int)];
        BinaryPrimitives.WriteInt32LittleEndian(rowCountBytes, rowCount);
        output.Write(rowCountBytes);

        // Blocks are cut on row boundaries, so a single large row can exceed the nominal block size.
        var buffer = new byte[blockSize * 2];
        var position = (int) dataStart;
        foreach (var (_, packedSize) in blocks)
        {
            var packed = data.AsSpan(position, packedSize);
            int written;
            while ((written = LZ4Codec.Decode(packed, buffer)) < 0)
            {
                if (buffer.Length >= int.MaxValue / 2 || buffer.Length / 256 > packedSize)
                    throw new ParserException("AION2 block table LZ4 decode failed");
                buffer = new byte[buffer.Length * 2];
            }

            output.Write(buffer, 0, written);
            position += packedSize;
        }

        return output.ToArray();
    }

    private static int ReadVarInt(byte[] data, ref int position)
    {
        var value = 0;
        for (var shift = 0; shift < 35; shift += 7)
        {
            if (position >= data.Length)
                throw new ParserException("Unexpected end of AION2 block table index");

            var b = data[position++];
            value |= (b & 0x7F) << shift;
            if (b < 0x80)
                return value;
        }

        throw new ParserException("Invalid varint in AION2 block table index");
    }
}
