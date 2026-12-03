using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace Bypass
{
    internal static class Assertion
    {
        public static void True(bool expression, string errorString)
        {
            if (!expression)
            {
                errorString.Alert();
                throw new InvalidOperationException(errorString);
            }
        }
    }
}
