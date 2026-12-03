using Bypass.Layouts;
using Bypass.Layouts.NetworkLayer;
using System.Collections.Concurrent;

namespace Bypass
{
    public static class Logging
    {
        public static ConcurrentQueue<(ConsoleColor color, string log)> _logs = new();

        public static string LogPayload(this string load)
        {
            _logs.Enqueue((ConsoleColor.Yellow, load));
            return load;
        }
        public static void Alert(this string log)
        {
            _logs.Enqueue((ConsoleColor.Red, log));
        }

        public static void Info(this string log)
        {
            _logs.Enqueue((ConsoleColor.Green, log));
        }
    }
}
