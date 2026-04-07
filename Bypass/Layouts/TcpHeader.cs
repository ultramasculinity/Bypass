using System.Buffers.Binary;
using System.Runtime.InteropServices;

namespace Bypass.Layouts
{
    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    public struct TcpHeader
    {
        public ushort SourcePort;      // Big-Endian
        public ushort DestPort;        // Big-Endian
        public uint SequenceNumber;    // Big-Endian
        public uint AckNumber;         // Big-Endian

        // Byte 12: [Offset (4b)][Reserved (3b)][NS (1b)]
        // Byte 13: [CWR][ECE][URG][ACK][PSH][RST][SYN][FIN]
        private ushort _offsetAndFlags;

        public ushort WindowSize;      // Big-Endian
        public ushort Checksum;
        public ushort UrgentPointer;

        // --- HELPER PROPERTIES ---

        public ushort PortSrc => BinaryPrimitives.ReverseEndianness(SourcePort);
        public ushort PortDst => BinaryPrimitives.ReverseEndianness(DestPort);

        public uint Seq => BinaryPrimitives.ReverseEndianness(SequenceNumber);
        public uint Ack => BinaryPrimitives.ReverseEndianness(AckNumber);

        /// <summary>
        /// Total length of the TCP Header in bytes (Data Offset * 4).
        /// </summary>
        public int HeaderLength
        {
            get
            {
                // The offset is the high 4 bits of the first byte of this 16-bit field.
                // In a Big-Endian wire, Byte 12 is the "High" byte.
                byte offsetByte = (byte)(_offsetAndFlags & 0xFF);
                return (offsetByte >> 4) * 4;
            }
        }

        public bool IsRst => (BinaryPrimitives.ReverseEndianness(_offsetAndFlags) & 0x0004) != 0;
        public bool IsAck => (BinaryPrimitives.ReverseEndianness(_offsetAndFlags) & 0x0010) != 0;
        public bool IsSyn => (BinaryPrimitives.ReverseEndianness(_offsetAndFlags) & 0x0002) != 0;
    }
}