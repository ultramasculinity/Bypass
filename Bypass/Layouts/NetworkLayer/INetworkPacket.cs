namespace Bypass.Layouts.NetworkLayer
{
    public interface INetworkPacket
    {
        public string GetSource();

        public string GetDestination();

        public Span<byte> GetPayload();
    }
}
