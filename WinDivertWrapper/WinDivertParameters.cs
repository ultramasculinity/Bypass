namespace WinDivertWrapper
{
    public ref struct WinDivertParameters
    {
        public uint PacketLength;
        public IntPtr Handle;
        public IntPtr PacketBuffer;
        public ref WinDivertAddress Address;
    }
}