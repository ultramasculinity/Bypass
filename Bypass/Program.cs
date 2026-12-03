using Bypass;
using Bypass.ChainOfResp;
using Bypass.ChainOfResp.TCP;
using Bypass.MachineStackConfiguration;

unsafe class Program
{

    static void Main(string[] args)
    {
        Console.Title = "TLS SHUFFLE v1.0";
        Console.WriteLine("--- TLS SNI SHUFFLE (v4/v6) ---");
        StartLogging();

        new NetworkConfigurationUtils().EnsureDoh();

        Thread tcpThread = new(() =>
        {
            TCPOutboundHandler<ShuffleSNI<StandardSender>> handler = new(new ShuffleSNI<StandardSender>(new StandardSender(default)));
            handler.Run();
        });
        tcpThread.Start();
        tcpThread.Join();
    }

    private static void StartLogging()
    {
        ThreadPool.QueueUserWorkItem(a =>
        {
            while (true)
            {
                while (Logging._logs.TryDequeue(out (ConsoleColor color, string log) item))
                {
                    Console.ForegroundColor = item.color;
                    Console.WriteLine(item.log);
                    Console.WriteLine();
                }
                Thread.Yield();
            }
        });
    }
}