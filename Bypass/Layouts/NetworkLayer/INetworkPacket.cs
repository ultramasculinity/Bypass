namespace Bypass.Layouts.NetworkLayer
{
    public unsafe interface INetworkPacket
    {
        public void Initialize(byte* buffer, uint claimedLength, bool lengthChek = false);

        public byte* GetAddress();

        public string GetSource();

        public string GetDestination();

        public Span<byte> GetPayload();

        public void SetPayloadLength(ushort length);

        public int GetHeaderLength();

        public byte HopLimits { get; set; }

        public byte[] Capture();
    }
}