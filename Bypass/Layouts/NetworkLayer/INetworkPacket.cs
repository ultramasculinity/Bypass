using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace Bypass.Layouts.NetworkLayer
{
    public interface INetworkPacket
    {
        public string GetSource();

        public string GetDestination();

        public Span<byte> GetPayload();
    }
}
