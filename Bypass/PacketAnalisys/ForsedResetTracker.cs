using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace Bypass.PacketAnalisys
{
    internal class ForsedResetTracker
    {
        public HashSet<string> _resetedDomains;

        public ForsedResetTracker()
        {
            this._resetedDomains = [];
        }



    }
}
